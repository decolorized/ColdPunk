// An iPhone, as far as Chromium can play one: Safari's rule that the screen may
// be held only after a tap, Bluefy's own switch, the offer to install Bluefy,
// and what is shown while the addresses are computed.
// Usage: CHROME=… DEVSIM=… [PAGE=http://…|file:///….html] node test/t_phone.mjs [shots folder]
import assert from 'node:assert'; import path from 'node:path'; import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js'; import { keccak_256 } from '@noble/hashes/sha3.js';
import { makeNode } from './fakenode.mjs';
const { CHROME, DEVSIM, PAGE } = process.env, shots = process.argv[2], B = ed25519.Point.BASE;
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), pub = k => Buffer.from(B.multiply(BigInt('0x' + Buffer.from(k, 'hex').reverse().toString('hex'))).toBytes());
const body = Buffer.concat([Buffer.from([18]), pub(sp), pub(vw)]), raw = Buffer.concat([body, Buffer.from(keccak_256(body)).subarray(0, 4)]);
const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz', SIZE = [0, 2, 3, 5, 6, 7, 9, 10, 11];
let address = ''; for (let i = 0; i < raw.length; i += 8) { const b = raw.subarray(i, i + 8); let n = BigInt('0x' + b.toString('hex')), s = ''; for (let k = 0; k < SIZE[b.length]; k++) { s = A[Number(n % 58n)] + s; n /= 58n; } address += s; }
const node = makeNode({ spendPub: pub(sp), viewSec: Buffer.from(vw, 'hex'), blocks: 2500, delay: 700 });
await new Promise(r => node.srv.listen(0, '127.0.0.1', r)); const T = Date.now(), step = s => console.log(`ok ${s}  +${((Date.now() - T) / 1000).toFixed(1)}s`);
const br = await chromium.launch({ executablePath: CHROME, headless: true, args: ['--headless=new'] });
const open = async kind => {
  const ctx = await br.newContext({ userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1', viewport: { width: 390, height: 844 }, hasTouch: true, permissions: ['clipboard-read', 'clipboard-write'] });
  const page = await ctx.newPage(); page.on('pageerror', e => { console.log('PAGE ERROR', e.message); process.exitCode = 1; });
  await page.addInitScript(kind => {
    for (const k of ['hid', 'serial', 'usb', 'bluetooth']) Object.defineProperty(navigator, k, { value: undefined, configurable: true });
    window.__held = 0; window.__log = []; let known = false;
    const wakeLock = { request: async () => { if (kind !== 'safari' || !known && !navigator.userActivation.isActive) { window.__log.push('refused'); throw new DOMException('no tap', 'NotAllowedError'); } known = true; window.__held++; window.__log.push('on'); const l = new EventTarget(); let on = true; l.release = async () => { if (on) { on = false; window.__held--; window.__log.push('off'); l.dispatchEvent(new Event('release')); } }; return window.__lock = l; } };
    Object.defineProperty(navigator, 'wakeLock', { value: wakeLock });
    if (kind === 'bluefy') Object.defineProperty(navigator, 'bluetooth', { value: { getAvailability: async () => true, requestDevice: async () => { throw new DOMException('', 'NotFoundError'); }, setScreenDimEnabled: v => { window.__held = +v; window.__log.push(v); } } });
  }, kind);
  await page.goto(PAGE || `file://${path.resolve('dist')}/index.html`); return page;
};
try {
  for (const kind of ['safari', 'bluefy']) {
    const page = await open(kind), click = n => page.getByRole('button', { name: n, exact: true }).first().click(), text = s => page.getByText(s).first().waitFor({ timeout: 40000 }), shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${kind}-${n}.png`, fullPage: true }); };
    await page.locator('main .card').first().waitFor(); const shop = page.getByRole('link', { name: 'Bluefy in the App Store' });
    assert.equal(await shop.count(), kind === 'safari' ? 1 : 0); assert.equal(await page.getByRole('button', { name: 'Connect by Bluetooth' }).count(), kind === 'safari' ? 0 : 1); await shot('welcome');
    const go = page.getByRole('link', { name: 'Open in Bluefy' }); assert.equal(await go.count(), kind === 'safari' ? 1 : 0);
    if (kind === 'safari') { const to = PAGE?.startsWith('http') ? PAGE : PAGE ? 'https://monerocoldwallet.diy/wallet/' : null, href = await go.getAttribute('href'); assert.match(href, /^bluefy:\/\/open\?url=http/); if (to) assert.equal(href, 'bluefy://open?url=' + encodeURIComponent(to)); /* Chromium asks about such links in a window that takes all clicks */ await page.evaluate(() => addEventListener('click', e => { if (e.target.href?.startsWith('bluefy:')) e.preventDefault(); })); await go.click(); await text('Bluefy did not open?'); await shot('missing'); }
    if (kind === 'safari') { assert.equal(await shop.getAttribute('href'), 'https://apps.apple.com/app/id1492822055'); const copy = page.getByRole('button', { name: 'Copy the address of this page' }); if (PAGE?.startsWith('http')) { await copy.click(); assert.equal(await page.evaluate(() => navigator.clipboard.readText()), PAGE); } }
    await page.locator('summary').first().click(); await click('Type the data by hand');
    await page.locator('textarea').first().fill(address); await page.getByLabel('Private view key').fill(vw); for (const i of [0, 1]) await page.locator('input[autocomplete=new-password]').nth(i).fill('correct horse');
    await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill('http://127.0.0.1:' + node.srv.address().port);
    await page.locator('summary', { hasText: 'Accounts and subaddresses' }).click(); await text('On an iPhone 50 and 200'); await page.getByLabel('Accounts to scan').fill('100'); await page.getByLabel('Subaddresses in each').fill('1000'); await shot('setup');
    await click('Create'); await text('Opening the wallet'); assert.equal(await page.evaluate(() => window.__held), 1); await text('Computing addresses: 100,000'); await shot('opening'); step(kind + ': screen held while the wallet is made');
    await page.waitForTimeout(0); await page.waitForFunction(() => /block [\d,]+ of/.test(document.getElementById('status')?.innerText), null, { timeout: 60000 }); assert.equal(await page.evaluate(() => window.__held), 1); await text('The screen stays on meanwhile'); await shot('scan'); step(kind + ': and while it scans');
    if (kind === 'safari') { await page.evaluate(() => window.__lock.release()); await text('Tap this page once'); await page.locator('main').click({ position: { x: 3, y: 3 } }); await text('The screen stays on meanwhile'); assert.equal(await page.evaluate(() => window.__held), 1); step('lost, a tap brings it back'); }
    await page.getByText('Up to date').first().waitFor({ timeout: 90000 }); await page.waitForTimeout(500); assert.equal(await page.evaluate(() => window.__held), 0, await page.evaluate(() => window.__log.join())); step(kind + ': let go at the end, ' + await page.evaluate(() => window.__log.join(' ')));
    // Later scans. The page comes back after a break: more blocks, less than a thousand.
    const held = () => page.evaluate(() => window.__held), see = v => page.evaluate(v => { Object.defineProperty(document, 'visibilityState', { value: v, configurable: true }); Object.defineProperty(document, 'hidden', { value: v !== 'visible', configurable: true }); if (v !== 'visible') window.__lock?.release(); document.dispatchEvent(new Event('visibilitychange')); }, v), wait = v => page.waitForFunction(v => window.__held === v, v, { timeout: 60000 });
    await page.waitForTimeout(3000); assert.equal(await held(), 0); await see('hidden'); await page.evaluate(() => { const n = Date.now; Date.now = () => n() + 72e4; }); for (let i = 0; i < 300; i++) node.mine();
    await see('visible'); await wait(1); step(kind + ': held again after a break'); await wait(0); await text('Up to date'); step(kind + ': and let go');
    // Loaded again in the middle of a scan, then locked, then the wallet scanned again.
    await click('Settings'); await page.locator('summary', { hasText: 'Scan again' }).click(); await page.locator('details[open] input[type=number]').first().fill('0'); await page.locator('details[open] button').last().click(); await wait(1); await page.waitForFunction(() => /block [\d,]+ of/.test(document.getElementById('status')?.innerText), null, { timeout: 60000 }); assert.equal(await held(), 1); step(kind + ': held while scanned again');
    await click('Lock'); await text('The scan goes on while the wallet is locked'); await page.waitForTimeout(1500); assert.equal(await held(), 1); step(kind + ': and behind the lock');
    await page.reload(); await page.locator('input[type=password]').first().fill('correct horse'); await click('Unlock'); await wait(1); await page.waitForTimeout(4000); assert.equal(await held(), 1); step(kind + ': and after the page was loaded again'); await page.getByText('Up to date').first().waitFor({ timeout: 120000 }); await wait(0);
    await click('Settings'); await text(/Last opening: engine .* first block/); assert.equal(await shop.count(), kind === 'safari' ? 1 : 0); await shot('settings');
    await page.context().close();
  }
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900)); process.exitCode = 1; const p = br.contexts().at(-1)?.pages()[0]; await p?.screenshot({ path: '/tmp/phonefail.png' }).catch(() => {}); console.log(await p?.evaluate(() => window.__log.join()).catch(() => '')); }
finally { await br.close(); node.srv.closeAllConnections(); node.srv.close(); }
