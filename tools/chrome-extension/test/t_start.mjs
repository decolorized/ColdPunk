// The device names another creation block for a wallet that is already added:
// later than the start of the scan, earlier, or later than a payment.
// Usage: CHROME=… DEVSIM=… [PAGE=file|http://…|file:///….html] node test/t_start.mjs [shots folder]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js'; import { keccak_256 } from '@noble/hashes/sha3.js';
import { makeNode } from './fakenode.mjs';
const { CHROME, DEVSIM, PAGE } = process.env, shots = process.argv[2], B = ed25519.Point.BASE, dist = path.resolve('dist');
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), pub = k => Buffer.from(B.multiply(BigInt('0x' + Buffer.from(k, 'hex').reverse().toString('hex'))).toBytes());
const body = Buffer.concat([Buffer.from([18]), pub(sp), pub(vw)]), raw = Buffer.concat([body, Buffer.from(keccak_256(body)).subarray(0, 4)]);
const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz', SIZE = [0, 2, 3, 5, 6, 7, 9, 10, 11];
let address = ''; for (let i = 0; i < raw.length; i += 8) { const b = raw.subarray(i, i + 8); let n = BigInt('0x' + b.toString('hex')), s = ''; for (let k = 0; k < SIZE[b.length]; k++) { s = A[Number(n % 58n)] + s; n /= 58n; } address += s; }
const node = makeNode({ spendPub: pub(sp), viewSec: Buffer.from(vw, 'hex'), blocks: 6000, delay: 700 });
await new Promise(r => node.srv.listen(0, '127.0.0.1', r)); const T = Date.now(), step = s => console.log(`ok ${s}  +${((Date.now() - T) / 1000).toFixed(1)}s`);
const prof = fs.mkdtempSync('/tmp/cpw-'), ctx = await chromium.launchPersistentContext(prof, { executablePath: CHROME, headless: true, viewport: { width: 700, height: 800 }, args: ['--headless=new', ...(PAGE ? [] : [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`])] });
const url = PAGE === 'file' ? `file://${dist}/index.html` : PAGE || `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`;
const on = page => ({ page, click: n => page.getByRole('button', { name: n, exact: true }).first().click(), text: s => page.getByText(s).first().waitFor({ timeout: 40000 }), shot: async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); } });
const open = async (to = url) => { const page = await ctx.newPage(); page.on('pageerror', e => { console.log('PAGE ERROR', e.message); process.exitCode = 1; }); await page.goto(to).catch(e => { if (PAGE) throw e; }); return on(page); };
const height = async page => { const s = await page.evaluate(() => document.getElementById('status')?.innerText ?? ''); return +(s.match(/block ([\d,]+) of/)?.[1] ?? '0').replace(/,/g, ''); };
try {
  const a = await open(), { page } = a, file = async h => { const w = page.waitForEvent('filechooser'); await a.click('Open the file'); await (await w).setFiles({ name: 'w_view_only.txt', mimeType: 'text/plain', buffer: Buffer.from(`Wallet: Savings\nAddress: ${address}\nPrivate view key: ${vw}\nRestore height: ${h}\n`) }); };
  const again = async h => { await page.evaluate(() => document.querySelectorAll('.toast').forEach(x => x.remove())); await page.locator('.wallets').first().selectOption(''); await page.locator('summary').first().click(); await file(h); };
  await page.locator('summary').first().click(); await file(3700000); await a.text('About June 2026'); await a.shot('setup'); step('the month next to the block');
  await page.locator('input[type=number]').first().fill('500'); for (const i of [0, 1]) await page.locator('input[autocomplete=new-password]').nth(i).fill('correct horse');
  await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill('http://127.0.0.1:' + node.srv.address().port);
  await a.click('Create'); await page.waitForFunction(() => /block [\d,]+ of/.test(document.getElementById('status')?.innerText), null, { timeout: 60000 }); assert(await height(page) < 3000);
  await again(4000); await a.text('has not reached it'); await a.shot('skip'); await a.click('Leave as it is'); await page.waitForTimeout(500); assert(await height(page) < 4000); step('later, not reached: asked, left as it is');
  await again(4000); await a.text('has not reached it'); await a.click('Scan from the block of the device'); await page.waitForFunction(() => +(document.getElementById('status')?.innerText.match(/block ([\d,]+) of/)?.[1] ?? '0').replace(/,/g, '') >= 4000, null, { timeout: 25000 }); step('and skipped to it: block ' + await height(page));
  await again(4000); await a.text('This wallet is already here'); step('the same block: nothing to do');
  await page.getByText('Up to date').first().waitFor({ timeout: 90000 }); await again(4100); await a.text('is saved: 4,100'); step('later, already passed: saved');
  await again(3500); await a.text('names an earlier creation block'); await a.shot('back'); await a.click('Scan from the block of the device'); await page.waitForFunction(() => { const n = +(document.getElementById('status')?.innerText.match(/block ([\d,]+) of/)?.[1] ?? '0').replace(/,/g, ''); return n >= 3500 && n < 4000; }, null, { timeout: 30000 }); step('earlier: scanned again from it');
  await page.getByText('Up to date').first().waitFor({ timeout: 90000 }); node.mine([10000000000n]); await a.click('Refresh'); await page.locator('.big', { hasText: /0\.01/ }).waitFor({ timeout: 30000 }); for (let i = 0; i < 30; i++) node.mine(); await again(6020); await a.text('There is a payment here from block'); step('later than a payment: refused');
  await a.click('Settings'); await page.locator('summary', { hasText: 'Scan again' }).click(); assert.equal(await page.locator('details[open] input[type=number]').first().inputValue(), '3500'); await a.shot('settings');
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900)); process.exitCode = 1; let i = 0; for (const p of ctx.pages()) console.log(i, p.url().slice(0, 50), await p.title().catch(() => ''), (await p.evaluate(() => document.body.innerText).catch(() => '')).slice(0, 300), await p.screenshot({ path: `/tmp/startfail${i++}.png` }).then(() => '', () => '')); }
finally { await ctx.close(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
