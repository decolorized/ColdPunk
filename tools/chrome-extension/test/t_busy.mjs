// Every long wait shows what is going on. The library and the device are made
// slow here: each call named below takes SLOW ms more.
// Usage: CHROME=... DEVSIM=... [PAGE=file|file:///....html] node test/t_busy.mjs [shots folder]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync, spawn } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js';
import { makeNode } from './fakenode.mjs'; const { CHROME, DEVSIM, PAGE } = process.env, shots = process.argv[2], dist = path.resolve('dist');
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), B = ed25519.Point.BASE;
const X = 1000000000000n;
const node = makeNode({ spendPub: B.multiply(BigInt('0x' + Buffer.from(sp, 'hex').reverse().toString('hex'))).toBytes(), viewSec: Buffer.from(vw, 'hex'), log: console.log });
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
const SLOW = 2600;
await ctx.addInitScript(SLOW => {
  const slow = ['createWalletFull', 'createWalletFromKeys', 'openWalletData', 'exportOutputs', 'importKeyImages', 'createTxs', 'submitTxs', 'getData', 'createSubaddress'], post = Worker.prototype.postMessage;
  window.__calls = []; let last = Promise.resolve();
  Worker.prototype.postMessage = function (m, ...a) { const hit = Array.isArray(m) && slow.includes(m[1]); if (Array.isArray(m)) window.__calls.push(m[1]); last = last.then(() => hit ? new Promise(r => setTimeout(r, SLOW)) : 0).then(() => post.call(this, m, ...a)); };
  window.__seen = []; const look = () => { for (const e of document.querySelectorAll('.doing')) { const s = e.innerText.replace(/\n+/g, ' | '); if (s && window.__seen.at(-1) !== s) window.__seen.push(s); } }; setInterval(look, 60);
}, SLOW);
try {
  const click = n => page.getByRole('button', { name: n, exact: true }).first().click({ timeout: 30000 }), text = (s, timeout = 60000) => page.getByText(s).first().waitFor({ timeout });
  const shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); }, seen = async () => { const s = await page.evaluate(() => window.__seen.splice(0)); return s; };
  const has = (s, ...want) => { for (const w of want) assert(s.some(x => w.test(x)), `${w} in\n${s.join('\n')}`); };
  await page.goto(PAGE === 'file' ? `file://${dist}/index.html` : PAGE || `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`);
  await click('Connect by USB'); await text('Protect the wallet');
  for (const i of [0, 1]) await page.locator('input[type=password]').nth(i).fill('correct horse');
  await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill(url);
  await click('Create'); await text(/Computing addresses: 10,000/); await page.waitForTimeout(1800); await shot('b1-open'); await text('Up to date'); let s = await seen();
  has(s, /Computing addresses: 10,000….*s so far/, /Computing addresses: 10,000 · [\d.]+ s .*Encrypting and saving…/); assert.equal(await page.locator('.doing').count(), 0); step('opening');
  await click('Sync key images'); await text(/Preparing the outputs for the device: \d+/); await page.locator('dialog h2', { hasText: 'One moment' }).waitFor(); await page.waitForTimeout(1200); await shot('b2-outputs'); await page.locator('dialog h2', { hasText: 'Confirm on the device' }).waitFor(); await shot('b3-device'); await text('Key images received'); s = await seen();
  has(s, /Preparing the outputs.*s so far/, /Checking key images with the node: \d+/, /Encrypting and saving….*Last time it took/); assert.equal(await page.locator('.doing').count(), 0); step('key images');
  await click('Receive'); await click('New address'); await page.waitForTimeout(5500); has(await seen(), /Creating an address/); await click('← Back'); step('new address');
  await click('Send'); await page.locator('textarea').fill('888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H'); await page.locator('.amount input').fill('0.5'); await click('Continue'); await text(/Building the payment/); await page.waitForTimeout(1500); await shot('b4-build'); await text('Check the payment');
  await click('Sign on the device'); await text('Send this payment?'); await click('Confirm and send'); await text(/Sending to the network…/); await text('The payment is in the network'); s = await seen(); has(s, /Reading the coins of the wallet/, /Sending to the network….*s so far/); step('payment');
  await page.reload(); await page.locator('input[type=password]').first().fill('correct horse'); await click('Unlock'); await text('Up to date'); s = await seen(); has(s, /Reading the saved scan/); console.log('  ', s.slice(-6).join('\n   ')); step('opened again');
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 1500), await page.locator('.error, .toast').allInnerTexts().catch(() => ''), await page.evaluate(() => [...new Set(window.__calls)].join(' ')).catch(() => '')); process.exitCode = 1; await page.screenshot({ path: '/tmp/busyfail.png', fullPage: true }).catch(() => {}); }
finally { await ctx.close(); dev.kill(); node.srv.closeAllConnections(); node.srv.close(); }
