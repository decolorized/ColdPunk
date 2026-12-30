// A slow phone: every answer with blocks takes long, and the page is loaded again
// soon after the first ones. The next one goes on from there.
// Usage: CHROME=… DEVSIM=… [PAGE=file|file:///….html|….svg] [SLOW=ms] node test/t_slow.mjs
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js'; import { keccak_256 } from '@noble/hashes/sha3.js';
import { makeNode } from './fakenode.mjs';
const { CHROME, DEVSIM, PAGE } = process.env, dist = path.resolve('dist'), B = ed25519.Point.BASE;
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), pub = k => Buffer.from(B.multiply(BigInt('0x' + Buffer.from(k, 'hex').reverse().toString('hex'))).toBytes());
const body = Buffer.concat([Buffer.from([18]), pub(sp), pub(vw)]), raw = Buffer.concat([body, Buffer.from(keccak_256(body)).subarray(0, 4)]);
const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz', SIZE = [0, 2, 3, 5, 6, 7, 9, 10, 11];
let address = ''; for (let i = 0; i < raw.length; i += 8) { const b = raw.subarray(i, i + 8); let n = BigInt('0x' + b.toString('hex')), s = ''; for (let k = 0; k < SIZE[b.length]; k++) { s = A[Number(n % 58n)] + s; n /= 58n; } address += s; }
const node = makeNode({ spendPub: pub(sp), viewSec: Buffer.from(vw, 'hex'), blocks: 10000, delay: +(process.env.SLOW ?? 12000) });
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
  await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill('http://127.0.0.1:' + port); await click('Create');
  const at = async (p, min) => { await p.waitForFunction(n => +(document.getElementById('status')?.innerText.match(/block ([\d,]+) of/)?.[1] ?? '0').replace(/,/g, '') >= n, min, { timeout: 60000 }); return +(await p.locator('#status').innerText()).match(/block ([\d,]+)/)[1].replace(/,/g, ''); };
  await at(page, 100); step('scanning');
  const reopen = async () => { const n = await ctx.newPage(); await n.goto(url); const f = n.frames().at(-1); await f.locator('input[type=password]').first().fill('correct horse'); await f.getByRole('button', { name: 'Unlock', exact: true }).click(); return [n, f]; };
  // A slow phone: the blocks take long to come, and the page is loaded again soon after the first ones.
  await page.waitForTimeout(+(process.env.WAIT ?? 45000)); const a = await at(page, 1); console.log('  ', await page.locator('#status').innerText()); await top.close({ runBeforeUnload: false }); const [n, f] = await reopen(); await f.locator('#status').waitFor(); await f.waitForTimeout(1500); console.log('   again:', await f.locator('#status').innerText());
  const b = await at(f, 2); console.log(`closed at ${a}, goes on from ${b}`); assert(b >= a - 100 && b > 200, `${a} ${b}`); step('goes on');
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900)); process.exitCode = 1; const p = ctx.pages().at(-1); await p.screenshot({ path: '/tmp/scanfail.png' }).catch(() => {}); }
finally { await ctx.close(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
