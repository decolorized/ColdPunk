// A long scan with the wallet locked, the node lost and the tab in the
// background. Usage: CHROME=… DEVSIM=… [PAGE=file|file:///….html|….svg] node test/t_scan.mjs [picture]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js'; import { keccak_256 } from '@noble/hashes/sha3.js';
import { makeNode } from './fakenode.mjs';
const { CHROME, DEVSIM, PAGE } = process.env, dist = path.resolve('dist'), B = ed25519.Point.BASE;
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), pub = k => Buffer.from(B.multiply(BigInt('0x' + Buffer.from(k, 'hex').reverse().toString('hex'))).toBytes());
const body = Buffer.concat([Buffer.from([18]), pub(sp), pub(vw)]), raw = Buffer.concat([body, Buffer.from(keccak_256(body)).subarray(0, 4)]);
const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz', SIZE = [0, 2, 3, 5, 6, 7, 9, 10, 11];
let address = ''; for (let i = 0; i < raw.length; i += 8) { const b = raw.subarray(i, i + 8); let n = BigInt('0x' + b.toString('hex')), s = ''; for (let k = 0; k < SIZE[b.length]; k++) { s = A[Number(n % 58n)] + s; n /= 58n; } address += s; }
const node = makeNode({ spendPub: pub(sp), viewSec: Buffer.from(vw, 'hex'), blocks: 10000, delay: 900 });
await new Promise(r => node.srv.listen(0, '127.0.0.1', r)); const { port } = node.srv.address();
const prof = fs.mkdtempSync('/tmp/cps-'), T = Date.now(), step = s => console.log(`ok ${s}  +${((Date.now() - T) / 1000).toFixed(1)}s`);
const ctx = await chromium.launchPersistentContext(prof, { executablePath: CHROME, headless: true, args: ['--headless=new', ...(PAGE ? [] : [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`])] });
try {
  const url = PAGE === 'file' ? `file://${dist}/index.html` : PAGE || `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`;
  const top = await ctx.newPage(); top.on('pageerror', e => console.log('PAGE ERROR', e.message));
  await top.addInitScript(() => { window.__hold = []; const w = navigator.wakeLock; if (w) { const f = w.request.bind(w); w.request = async k => { window.__hold.push('on'); const l = await f(k); l.addEventListener('release', () => window.__hold.push('off')); return l; }; } });
  await top.addInitScript(() => { if (globalThis.chrome?.power) { const p = chrome.power; chrome.power = { requestKeepAwake: k => { window.__hold.push(k); p.requestKeepAwake(k); }, releaseKeepAwake: () => { window.__hold.push('off'); p.releaseKeepAwake(); } }; } });
  await top.goto(url); const page = top.frames().at(-1), click = n => page.getByRole('button', { name: n, exact: true }).first().click(), text = (s, timeout = 20000) => page.getByText(s).first().waitFor({ timeout });
  const block = async id => { await page.waitForFunction(i => /block [\d,]+ of/.test(document.getElementById(i)?.innerText), id, { timeout: 45000 }); return +(await page.locator('#' + id).innerText()).match(/block ([\d,]+)/)[1].replace(/,/g, ''); };
  const pw = async s => { await page.locator('input[type=password]').first().fill(s); await click('Unlock'); };
  await page.getByText('No USB?').click(); await click('Type the data by hand');
  await page.locator('textarea').first().fill(address); await page.getByLabel('Private view key').fill(vw); for (const i of [0, 1]) await page.locator('input[autocomplete=new-password]').nth(i).fill('correct horse');
  const ago = n => { const d = new Date(Date.now() - n * 864e5); return [d.getFullYear(), d.getMonth() + 1, d.getDate()].map(x => String(x).padStart(2, '0')).join('-'); };
  const begins = n => node.chain.findLastIndex(c => c.time <= Date.parse(ago(n) + 'T00:00') / 1000 - 86400), first = begins(7);
  await page.locator('input[type=date]').fill(ago(7)); assert(await page.locator('input[type=number]').first().isDisabled()); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill('http://127.0.0.1:' + port); await click('Create');
  const a = await block('status'); assert(!PAGE || (await page.evaluate(() => window.__hold)).length); assert.match(await page.title(), /^\d+% · /); step(`scanning, block ${a}`);
  if (!PAGE) assert.equal((await page.evaluate(async () => (await chrome.tabs.getCurrent()).autoDiscardable)), false);
  // A question to the library in the middle of a scan: it is answered soon and the scan goes on.
  { const t0 = Date.now(); await click('Receive'); await click('New address'); await page.locator('.recv h2', { hasText: 'Address 1' }).waitFor({ timeout: 25000 }); const ms = Date.now() - t0; await click('← Back'); const x = await block('status'); await page.waitForTimeout(3000); const y = await block('status'); assert(y > x, `${x} ${y}`); step(`a new address in ${ms} ms during the scan, which goes on: ${x} -> ${y}`); }
  await click('Lock'); await text('The scan goes on while the wallet is locked'); const b = await block('behind'); await page.waitForTimeout(2500); const c = await block('behind'); assert(c > b && b >= a, `${a} ${b} ${c}`); if (process.argv[2]) await top.screenshot({ path: process.argv[2] });
  assert.equal(await page.locator('.big').count(), 0); await pw('wrong password'); await text('Wrong password'); assert.equal(await page.locator('.big').count(), 0); assert(c > first - 32 && c < first + 1200, `${c} ${first}`); step(`locked, goes on: ${b} -> ${c}, the day before the date begins at ${first}`);
  const other = await ctx.newPage(); await other.goto('about:blank'); await other.bringToFront(); await page.waitForTimeout(3000); const d = await block('behind'); assert(d > c); step(`in the background: ${d}`);
  await other.close(); await pw('correct horse'); const e = await block('status'); assert(e >= d); step(`unlocked, the same scan: ${e}`);
  await click('Lock'); await text('The scan goes on');
  node.srv.closeAllConnections(); await new Promise(r => { node.srv.close(r); node.srv.closeAllConnections(); }); await page.waitForTimeout(4000); await new Promise(r => node.srv.listen(port, '127.0.0.1', r)); step('node lost and back');
  const f = await block('behind'); assert(f >= e - 300, `${e} ${f}`); step(`goes on by itself: ${f}`);
  await page.waitForFunction(() => !document.getElementById('behind').childElementCount, null, { timeout: 60000 }); assert.equal(await page.title(), 'ColdPunk Wallet'); const held = await page.evaluate(() => window.__hold); assert.equal(held.at(-1), 'off', held.join()); step(`finished behind the lock, ${held.join(' ')}`);
  await pw('correct horse'); await text('Up to date', 30000); assert.match(await page.locator('#status').innerText(), /10,0\d\d/); step('opened, no second scan');
  await click('Settings'); await page.locator('summary', { hasText: 'Scan again' }).click(); if (process.argv[3]) await top.screenshot({ path: process.argv[3], fullPage: true }); await page.locator('input[type=date]').fill(ago(1)); await page.locator('details[open] button').last().click(); const late = begins(1); await page.waitForFunction(n => +(document.getElementById('status')?.innerText.match(/block ([\d,]+) of/)?.[1] ?? '0').replace(/,/g, '') >= n, late - 32, { timeout: 45000 }); const g = await block('status'); assert(g <= late + 400, `${g} ${late}`); step(`scan again from a date: ${g}`); console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900)); process.exitCode = 1; const p = ctx.pages().at(-1); await p.screenshot({ path: '/tmp/scanfail.png' }).catch(() => {}); }
finally { await ctx.close(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
