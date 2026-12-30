// Dollars next to XMR: off until asked for, the price from a fake exchange, an
// amount typed in dollars, payments at the price of their day; and the message
// of a browser that has Bluetooth switched off (Brave).
// Usage: CHROME=... DEVSIM=... [PAGE=file|file:///....html] node test/t_usd.mjs [shots folder]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync, spawn } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js';
import { makeNode } from './fakenode.mjs'; import { candles, fromUsd, toUsd } from '../src/rates.js';
const { CHROME, DEVSIM, PAGE } = process.env, shots = process.argv[2], dist = path.resolve('dist');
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
const day = 86400, today = Math.floor(Date.now() / 1000 / day) * day, row = (t, p) => [t, '1', '1', '1', String(p), '1', '5', 9];
let price = 200, asked = [], down = false;
const answer = u => ({ error: [], result: { XXMRZUSD: +u.searchParams.get('interval') === 1440 ? Array.from({ length: 720 }, (_, i) => row(today - (719 - i) * day, i === 719 ? price : 100)) : [row(today - 1400 * day, 40), row(today - 1393 * day, 50)], last: today } });
await ctx.route('https://api.kraken.com/**', r => { const u = new URL(r.request().url()); asked.push(u.search); return down ? r.abort() : r.fulfill({ json: answer(u), headers: { 'access-control-allow-origin': '*' } }); });
await ctx.addInitScript(() => Object.defineProperty(navigator, 'bluetooth', { value: { getAvailability: async () => true, requestDevice: async () => { throw new DOMException('Web Bluetooth API globally disabled.', 'NotFoundError'); } } }));
try {
  assert.equal(fromUsd(50n * X, 200), X / 4n); assert.equal(fromUsd(X, 3), 333333000000n); assert.equal(toUsd(X / 2n, 172.05), 86.025); assert.throws(() => candles({ error: ['EQuery'], result: {} })); assert.throws(() => candles(null)); step('arithmetic');
  const click = n => page.getByRole('button', { name: n, exact: true }).first().click({ timeout: 15000 }), text = s => page.getByText(s).first().waitFor({ timeout: 25000 });
  const shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); }, hint = () => page.locator('.amount > small').innerText(), am = page.locator('.amount input'), usdLine = () => page.locator('.usd').innerText();
  await page.goto(PAGE === 'file' ? `file://${dist}/index.html` : PAGE || `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`);
  await click('Connect by Bluetooth'); await text('The browser has Bluetooth switched off'); await page.locator('dialog', { hasText: 'brave://flags/#brave-web-bluetooth-api' }).waitFor(); await shot('u0-brave'); await click('Close'); await page.locator('.error', { hasText: 'brave://flags' }).waitFor(); step('Bluetooth off is explained');
  await click('Connect by USB'); await text('Protect the wallet');
  for (const i of [0, 1]) await page.locator('input[type=password]').nth(i).fill('correct horse');
  await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill(url);
  const box = page.getByLabel('Show amounts in US dollars'); assert(!await box.isChecked()); await shot('u1-setup');
  await click('Create'); await text('Up to date'); assert.equal(await page.getByText('$').count(), 0); await click('Sync key images'); await text('Key images received'); assert.equal(asked.length, 0); step('off: nothing is asked for');
  await click('Send'); assert.equal(await page.getByLabel('Currency').count(), 0); await click('← Back');
  down = true; await click('Settings'); await box.check(); await text('The price could not be read'); down = false; await box.uncheck(); await box.check(); await text('1 XMR = $200.00'); await shot('u2-settings'); assert(asked.every(q => /^\?pair=XMRUSD&interval=(1440|10080)$/.test(q))); console.log('  ', asked); step('turned on in Settings');
  await click('← Back'); const xmr = +(await page.locator('.big').innerText()).replace(' XMR', ''); assert.equal((await usdLine()).replace(/,/g, ''), `≈ $${(xmr * 200).toFixed(2)} · 1 XMR = $200.00`);
  const rows = await page.locator('.list summary').evaluateAll(l => l.map(s => s.querySelector('b').innerText.replace('\n', ' '))); console.log('  ', rows); for (const r of rows) { const [, a, d] = r.match(/^\+([\d.]+) ≈ \$([\d,.]+)$/); assert([100, 200].includes(Math.round(+d.replace(',', '') / a)), r); } await shot('u3-home'); step('balance and history');
  const to = '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H';
  await click('Send'); await page.locator('textarea').fill(to); await am.fill('0.5'); assert((await hint()).startsWith('≈ $100.00')); const unit = page.getByLabel('Currency'); await unit.selectOption('usd'); assert.equal(await am.inputValue(), '100.00'); await am.fill('33,33'); assert((await hint()).startsWith('= 0.16665 XMR · 1 XMR = $200.00')); await shot('u4-send');
  await click('All'); assert.equal(await am.inputValue(), (xmr * 200).toFixed(2)); await am.fill('75.5'); await click('Continue'); await text('Check the payment'); assert.match(await page.locator('.sum').innerText(), /^0\.3775\s+≈ \$75\.50$/); await shot('u5-review');
  await click('Back'); assert.equal(await unit.inputValue(), 'usd'); assert.equal(await am.inputValue(), '75.50'); price = 210; await click('Continue'); await text('Check the payment');
  await click('Sign on the device'); await text('Send this payment?'); await click('Confirm and send'); await text('The payment is in the network'); assert(log.join('').includes('amount=377500000000')); step('paid $75.50 as 0.3775 XMR');
  await click('← Back'); await click('Lock'); await page.locator('input[type=password]').first().fill('correct horse'); await click('Unlock'); await page.locator('.usd').waitFor(); step('still on after the lock');
  await click('Settings'); await page.locator('.card select').nth(2).selectOption('ru'); await page.getByText('Показывать суммы в долларах').waitFor(); await shot('u6-ru'); await page.getByLabel('Показывать суммы').uncheck(); const n = asked.length; await click('← Назад'); await page.locator('.big').waitFor(); assert.equal(await page.getByText('$').count(), 0); await page.reload(); await page.locator('input[type=password]').first().fill('correct horse'); await click('Разблокировать'); await page.locator('.big').waitFor(); await page.waitForTimeout(1500); assert.equal(asked.length, n); step('off again: nothing is asked for'); console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900), await page.locator('.error, .toast').allInnerTexts().catch(() => '')); process.exitCode = 1; await page.screenshot({ path: '/tmp/usdfail.png', fullPage: true }).catch(() => {}); }
finally { await ctx.close(); dev.kill(); node.srv.closeAllConnections(); node.srv.close(); }
