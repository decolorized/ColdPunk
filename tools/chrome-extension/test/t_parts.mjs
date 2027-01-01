// More outputs than the device takes at once (2700, or MOST=5400 with firmware 0.3.89 and ROOM=524288): several syncs, each with
// its own confirmation, a refusal in the middle, then a payment.
// Usage: CHROME=... DEVSIM=... [PAGE=file|http://…|file:///....html] node test/t_parts.mjs [shots folder]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync, spawn } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js';
import { makeNode } from './fakenode.mjs'; const { CHROME, DEVSIM, PAGE } = process.env, shots = process.argv[2], dist = path.resolve('dist');
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), B = ed25519.Point.BASE;
const X = 1000000000000n, MANY = 5600, ALL = MANY + 4, MOST = +(process.env.MOST ?? 2700), cut = (from, all = ALL) => Array.from({ length: Math.ceil((all - from) / MOST) }, (_, i) => `${Math.min(MOST, all - from - i * MOST)}@${from + i * MOST}`), named = n => n < 2 ? '' : Array.from({ length: n }, (_, i) => `${i + 1} / ${n}`).join(', '), N = cut(0).length, R = cut(MOST - 200), TOTAL = BigInt(MANY) * X + 2750000000000n;
const node = makeNode({ spendPub: B.multiply(BigInt('0x' + Buffer.from(sp, 'hex').reverse().toString('hex'))).toBytes(), viewSec: Buffer.from(vw, 'hex'), blocks: 320, extra: Object.fromEntries(Array.from({ length: Math.ceil(MANY / 30) }, (_, i) => [i + 41, Array(Math.min(30, MANY - 30 * i)).fill(X)])), log: console.log });
await new Promise(r => node.srv.listen(0, '127.0.0.1', r)); const url = 'http://127.0.0.1:' + node.srv.address().port;
const prof = fs.mkdtempSync('/tmp/cpa-'), T = Date.now(), step = s => console.log(`ok ${s}  +${((Date.now() - T) / 1000).toFixed(1)}s`);
const ctx = await chromium.launchPersistentContext(prof, { executablePath: CHROME, headless: true, viewport: { width: 900, height: 900 }, args: ['--headless=new', ...(PAGE ? [] : [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`])] });
const page = await ctx.newPage(), log = []; page.on('pageerror', e => console.log('PAGE ERROR', e.message));
const dev = spawn(DEVSIM, ['--hid'], { env: { ...process.env, KI_DECLINE: '2' } }); let buf = Buffer.alloc(0), q = Promise.resolve();
dev.stdout.on('data', x => { buf = Buffer.concat([buf, x]); const n = buf.length - buf.length % 63, s = buf.toString('hex', 0, n); buf = buf.subarray(n); if (s) q = q.then(() => page.evaluate(s => window.__in(s), s)).catch(() => {}); });
dev.stderr.on('data', x => log.push(x.toString()));
await ctx.exposeBinding('__out', (_, h) => { dev.stdin.write(Buffer.from(h, 'hex')); });
await ctx.addInitScript(() => {
  const un = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16)); let q = Promise.resolve(), granted = false;
  const d = new EventTarget(); Object.assign(d, { opened: false, vendorId: 0x303a, productId: 0x4024, collections: [{ usagePage: 0xff00 }], open: async () => { d.opened = true; }, close: async () => { d.opened = false; }, sendReport: (id, b) => { const h = Array.from(new Uint8Array(b.buffer ?? b), x => x.toString(16).padStart(2, '0')).join(''); return q = q.then(() => window.__out(h)); } });
  window.__in = s => { const b = un(s); for (let i = 0; i < b.length; i += 63) { const e = new Event('inputreport'); e.data = new DataView(b.buffer, i, 63); d.dispatchEvent(e); } };
  Object.defineProperty(navigator, 'hid', { value: Object.assign(new EventTarget(), { getDevices: async () => granted ? [d] : [], requestDevice: async () => { granted = true; return [d]; } }) });
});
try {
  const click = n => page.getByRole('button', { name: n, exact: true }).first().click({ timeout: 30000 }), text = (s, timeout = 90000) => page.getByText(s).first().waitFor({ timeout });
  const shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png` }); };
  const asked = () => log.join('').match(/DEV key images count=\d+ offset=\d+/g)?.map(x => x.match(/\d+/g).join('@')) ?? [], cache = () => log.join('').match(/DEV cache .*/g).at(-1);
  await page.addInitScript(() => { window.__parts = []; setInterval(() => { const s = document.querySelector('dialog')?.innerText.match(/Sync (\d+ \/ \d+)/)?.[1]; if (s && window.__parts.at(-1) !== s) window.__parts.push(s); }, 50); });
  const parts = () => page.evaluate(() => window.__parts.splice(0).join(', '));
  await page.goto(PAGE === 'file' ? `file://${dist}/index.html` : PAGE || `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`);
  await click('Connect by USB'); await text('Protect the wallet');
  for (const i of [0, 1]) await page.locator('input[type=password]').nth(i).fill('correct horse');
  await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill(url);
  await click('Create'); await text('Up to date'); await text(`Outputs not checked yet: ${ALL}`); step(ALL + ' outputs found');

  await click('Sync key images'); await text(`Sync 2 / ${N}.`); await shot('part2'); await text(`Synced before that: 1 of ${N}`); await page.waitForTimeout(1500); await text(`Synced before that: 1 of ${N}`, 100); await shot('refused');
  assert.equal(await parts(), named(N).split(', ').slice(0, 2).join(', ')); assert.deepEqual(asked(), [`${MOST}@0`]); await text(`Outputs not checked yet: ${ALL - MOST}`); step('the second one refused: the first is kept');
  await click('Sync key images'); await text(`Key images received: ${ALL - MOST + 200}`); assert.equal(await parts(), named(R.length)); assert.deepEqual(asked().slice(1), R);
  assert.match(cache(), new RegExp(`count=${ALL} balance=${TOTAL} outputs=${ALL} unknown=0 .*whole=1`)); await page.waitForFunction(() => !document.body.innerText.includes('Outputs not checked yet'), null, { timeout: 30000 }); assert.match(await page.locator('.big').innerText(), /^5,?602\.75/); step('goes on with the rest: the device and the page have the same balance');
  assert.equal(log.join('').match(/DEV chain/g).length, 2); step('the block of the first payment goes with the first part only');

  await click('Send'); await page.locator('textarea').fill('888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H'); await page.locator('.amount input').fill('0.5'); await click('Continue'); await text('Check the payment');
  await click('Sign on the device'); await text('Send this payment?'); await click('Confirm and send'); await text('The payment is in the network'); step('a payment');
  node.mine(); node.mine([X]); for (let i = 0; i < 12; i++) node.mine(); if (await page.getByRole('button', { name: '← Back' }).count()) await click('← Back'); await click('Refresh'); await text('Outputs not checked yet: 1.'); await click('Sync key images'); await text('Key images received: 202');
  assert.equal(await parts(), ''); assert.equal(asked().at(-1), `202@${ALL - 200 + 0}`); const left = (await page.locator('.big').innerText()).match(/[\d.,]+/)[0].replace(/,/g, ''); const [w, f = ''] = left.split('.'); assert.match(cache(), new RegExp(`balance=${BigInt(w + f.padEnd(12, '0'))} `)); step('a new payment: one sync without numbers, the same balance ' + left);
  await click('Sync key images'); await text(`Key images received: ${ALL + 2}`); assert.equal(await parts(), named(cut(0, ALL + 2).length)); step('nothing new: everything once more');
  await page.evaluate(() => document.querySelector('.toast')?.remove()); console.log('  ', cache());
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 1500), await page.locator('.error, .toast').allInnerTexts().catch(() => ''), log.join('').slice(-900)); process.exitCode = 1; await page.screenshot({ path: '/tmp/partsfail.png', fullPage: true }).catch(() => {}); }
finally { await ctx.close(); dev.kill(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
