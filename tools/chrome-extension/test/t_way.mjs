// The stages of a payment, sent and received, and the whole addresses in the
// list of addresses to receive at.
// Usage: CHROME=... DEVSIM=... [PAGE=file|http://…|file:///....html] node test/t_way.mjs [shots folder]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync, spawn } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js';
import { makeNode } from './fakenode.mjs'; const { CHROME, DEVSIM, PAGE } = process.env, shots = process.argv[2], dist = path.resolve('dist');
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), B = ed25519.Point.BASE;
const X = 1000000000000n;
const node = makeNode({ spendPub: B.multiply(BigInt('0x' + Buffer.from(sp, 'hex').reverse().toString('hex'))).toBytes(), viewSec: Buffer.from(vw, 'hex'), blocks: 120, log: console.log });
await new Promise(r => node.srv.listen(0, '127.0.0.1', r)); const url = 'http://127.0.0.1:' + node.srv.address().port;
const prof = fs.mkdtempSync('/tmp/cpa-'), T = Date.now(), step = s => console.log(`ok ${s}  +${((Date.now() - T) / 1000).toFixed(1)}s`);
const ctx = await chromium.launchPersistentContext(prof, { executablePath: CHROME, headless: true, viewport: { width: 900, height: 900 }, args: ['--headless=new', ...(PAGE ? [] : [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`])] });
const page = await ctx.newPage(), log = []; page.on('pageerror', e => console.log('PAGE ERROR', e.message));
const dev = spawn(DEVSIM, ['--hid']); let buf = Buffer.alloc(0), q = Promise.resolve();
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
  const click = n => page.getByRole('button', { name: n, exact: true }).first().click({ timeout: 30000 }), text = (s, timeout = 60000) => page.getByText(s).first().waitFor({ timeout });
  const shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png` }); };
  const way = (sel, i) => page.locator(sel).evaluate((ol, i) => [...ol.children].map(li => ({ done: '+', now: '>' }[li.className] ?? '-') + li.innerText), i);
  await page.goto(PAGE === 'file' ? `file://${dist}/index.html` : PAGE || `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`);
  await click('Connect by USB'); await text('Protect the wallet');
  for (const i of [0, 1]) await page.locator('input[type=password]').nth(i).fill('correct horse');
  await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill(url);
  await click('Create'); await text('Up to date'); const DONATE = /const DONATE = '(\w{95})'/.exec(fs.readFileSync('src/app.js', 'utf8'))[1], give = page.locator('button.give');
  await give.click(); await text('Sync key images first'); assert.equal(await page.locator('form.card textarea').count(), 0); await click('Sync key images'); await text('Key images received');

  await click('Receive'); await click('New address'); await page.locator('.recv h2', { hasText: 'Address 1' }).waitFor();
  const full = (await page.locator('.recv .addr').innerText()).trim(), lines = await page.locator('.line .addr').allInnerTexts(); assert(lines.length >= 2 && lines.every(a => /^\w{95}$/.test(a.trim())) && lines.some(a => a.trim() === full), lines.join()); assert(!(await page.locator('main').innerText()).includes('…'));
  for (const width of [320, 390, 900]) { await page.setViewportSize({ width, height: 900 }); assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'addresses ' + width); await shot('receive-' + width); } step('whole addresses in the list: ' + lines.length);

  // A donation: the address is filled in, the amount is not.
  await click('Settings'); await give.click(); assert.equal(await page.locator('form.card textarea').inputValue(), DONATE); await click('← Back'); await click('Send'); assert.equal(await page.locator('form.card textarea').inputValue(), ''); await click('← Back');
  await give.click(); assert.equal(await page.locator('form.card textarea').inputValue(), DONATE); assert.equal(await page.locator('.amount input').inputValue(), ''); await shot('donate'); await page.locator('.amount input').fill('0.5'); await click('Continue'); await text('Check the payment'); assert.equal((await page.locator('dd .addr').first().innerText()).trim(), DONATE);
  await click('Sign on the device'); await text('Send this payment?'); await click('Confirm and send'); await text('The payment is in the network'); await page.locator('#way .now').waitFor();
  assert.deepEqual(await way('#way .stages'), ['+Sent to the node', '+In the mempool', '>Waiting for a block, usually about 2 minutes', '-Confirmations: 0 of 10', '-Completed, the change can be spent']); await shot('sent'); step('sent: in the mempool');
  node.mine(); await page.locator('#way', { hasText: 'In block' }).waitFor({ timeout: 70000 }); const a = await way('#way .stages'); assert.match(a[2], /^\+In block 120$/); assert.match(a[3], /^>Confirmations: 1 of 10$/); await shot('block'); step('the page after sending goes on by itself: ' + a[3]);
  node.mine([X]); node.mine(); await click('← Back'); await click('Refresh'); await text('3 of 10 confirmations'); await page.locator('.list summary', { hasText: 'Sent' }).click(); await page.locator('.list summary', { hasText: '2 of 60 confirmations' }).click();
  const mined = await way('.list li:has(summary:has-text("2 of 60")) .stages'); assert.deepEqual(mined, ['+Seen in the network', '+In block 121', '>Confirmations: 2 of 60', '-Can be spent']); await shot('list'); await page.setViewportSize({ width: 390, height: 900 }); await shot('list-390'); step('received: ' + mined.join(', '));
  for (let i = 0; i < 9; i++) node.mine(); await click('Refresh'); await page.locator('.list li:has(summary:has-text("Sent")) .stages .done').nth(4).waitFor(); assert.equal(await page.locator('.list li:has(summary:has-text("Sent")) .way').count(), 0); step('completed');
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 1500), await page.locator('.error, .toast').allInnerTexts().catch(() => ''), log.join('').slice(-900)); process.exitCode = 1; await page.screenshot({ path: '/tmp/wayfail.png', fullPage: true }).catch(() => {}); }
finally { await ctx.close(); dev.kill(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
