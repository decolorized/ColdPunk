// The wallet opened a second time. The extension goes to the tab that has it
// and closes the new one; a page marks the other tab and can take the wallet over.
// Usage: CHROME=… DEVSIM=… [PAGE=file|http://…|file:///….html] node test/t_tabs.mjs [shots folder]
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
const LEAD = 'The wallet is already open in another tab';
try {
  let a = await open(); await a.page.locator('summary').first().click(); await a.click('Type the data by hand');
  await a.page.locator('textarea').first().fill(address); await a.page.getByLabel('Private view key').fill(vw); for (const i of [0, 1]) await a.page.locator('input[autocomplete=new-password]').nth(i).fill('correct horse');
  await a.page.locator('input[type=number]').first().fill('0'); await a.page.locator('form select').selectOption(''); await a.page.getByRole('textbox', { name: 'Another node' }).fill('http://127.0.0.1:' + node.srv.address().port);
  await a.click('Create'); await a.page.waitForFunction(() => /block [\d,]+ of/.test(document.getElementById('status')?.innerText), null, { timeout: 60000 }); step('wallet open, scanning');
  if (!PAGE) {
    const wins = async () => (await ctx.serviceWorkers()[0].evaluate(async () => (await chrome.runtime.getContexts({ contextTypes: ['TAB'] })).length));
    for (const [what, to] of [['the same address', url], ['an address with an ending', url + '?a=1#x']]) {
      const other = await ctx.newPage(); await other.bringToFront(); assert.equal(await wins(), 1);
      const p = await ctx.newPage(), gone = p.waitForEvent('close', { timeout: 15000 }); p.goto(to).catch(() => {}); await gone;
      await new Promise(r => setTimeout(r, 400)); const active = await ctx.serviceWorkers()[0].evaluate(async () => (await chrome.tabs.query({ active: true })).map(t => t.id)), id = await a.page.evaluate(async () => (await chrome.tabs.getCurrent()).id);
      assert(active.includes(id), 'the first tab is in front'); assert.equal(await wins(), 1); await other.close(); step(what + ': the open tab comes forward, the new one closes');
    }
    await ctx.serviceWorkers()[0].evaluate(u => chrome.windows.create({ url: u }), url); await new Promise(r => setTimeout(r, 2500)); assert.equal(await wins(), 1); step('a second window closes too');
    await ctx.serviceWorkers()[0].evaluate(() => chrome.action.onClicked.dispatch()); await new Promise(r => setTimeout(r, 800)); assert.equal(await wins(), 1); step('the icon in the toolbar opens no second one');
    await a.page.reload(); await a.page.locator('#behind').waitFor({ state: 'attached', timeout: 15000 }); assert.equal(await wins(), 1); step('loading the tab again keeps it');
  } else {
    let b = await open(); await b.text(LEAD); await b.text('The title of that tab now begins with'); await a.page.waitForFunction(() => document.title.startsWith('👉'), null, { timeout: 5000 }); await b.shot('other'); step('the first tab is marked: ' + await a.page.title());
    // Something is going on in the first tab: it keeps the wallet.
    await a.page.evaluate(() => { const d = document.createElement('dialog'); d.id = 'x'; document.body.append(d); }); await b.click('Open the wallet here'); await b.text('The other tab is busy'); await b.shot('busy'); await a.page.evaluate(() => document.getElementById('x').remove()); step('a busy tab keeps it');
    await a.page.waitForFunction(() => +(document.getElementById('status')?.innerText.match(/block ([\d,]+) of/)?.[1] ?? '0').replace(/,/g, '') > 1500, null, { timeout: 60000, polling: 200 }); const was = await height(a.page);
    await b.click('Open the wallet here'); await b.page.locator('#behind').waitFor({ state: 'attached', timeout: 20000 }); await a.text(LEAD); step('moved, the first tab has let go at block ' + was);
    await b.page.locator('input[type=password]').first().fill('correct horse'); await b.click('Unlock'); await b.page.waitForFunction(() => /block [\d,]+ of/.test(document.getElementById('status')?.innerText), null, { timeout: 60000 }); const now = await height(b.page); assert(now >= was * .8, `${now} after ${was}`); step('goes on at block ' + now);
    await a.click('Open the wallet here'); await a.page.locator('#behind').waitFor({ state: 'attached', timeout: 20000 }); await b.text(LEAD); step('and back');
    // Behind a lock screen there is nothing to lose: no question.
    const c = await open(); await c.page.locator('#behind').waitFor({ state: 'attached', timeout: 15000 }); await a.text(LEAD); step('a locked wallet moves by itself');
    await new Promise(r => setTimeout(r, 1000)); await c.page.locator('#behind').waitFor({ state: 'attached', timeout: 100 }); assert.equal(await b.page.locator('#behind').count(), 0);
    await c.page.locator('input[type=password]').first().fill('corr'); const d = await open(); await d.text(LEAD); await new Promise(r => setTimeout(r, 500)); assert.equal(await d.page.locator('#behind').count(), 0); await c.page.close(); step('not while the password is typed');
    await d.click('Open the wallet here'); await d.page.locator('#behind').waitFor({ state: 'attached', timeout: 15000 }); step('the other tab is gone: opens');
  }
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900)); process.exitCode = 1; let i = 0; for (const p of ctx.pages()) console.log(i, p.url().slice(0, 50), await p.title().catch(() => ''), (await p.evaluate(() => document.body.innerText).catch(() => '')).slice(0, 300), await p.screenshot({ path: `/tmp/tabfail${i++}.png` }).then(() => '', () => '')); }
finally { await ctx.close(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
