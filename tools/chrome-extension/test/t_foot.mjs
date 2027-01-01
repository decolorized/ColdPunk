// The line in the head of the pages: the link to the flasher and the donation to the project.
// Usage: CHROME=… DEVSIM=… [PAGE=file|http://…|file:///….html] node test/t_foot.mjs [shots folder]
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
const DONATE = fs.readFileSync('src/app.js', 'utf8').match(/const DONATE = '(\w{95})'/)[1], FLASH = /^http/.test(PAGE ?? '') ? new URL('../flash/', PAGE).href : 'https://monerocoldwallet.diy/flash/';
try {
  if (/^http/.test(PAGE ?? '')) await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(PAGE).origin }); else await ctx.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
  const a = await open(), { page } = a;
  const check = async (where, ru) => {
    const foot = page.locator('.top'); await foot.waitFor({ timeout: 40000 }); assert.equal(await foot.count(), 1); assert(await page.evaluate(() => document.querySelector('header').nextElementSibling.matches('.top') && document.querySelector('.top').getBoundingClientRect().bottom < 260), 'in the head');
    const link = foot.getByRole('link', { name: ru ? 'Прошить или обновить устройство' : 'Flash or update a device' });
    assert.deepEqual(await link.evaluate(e => [e.href, e.target, e.rel]), [FLASH, '_blank', 'noopener noreferrer']);
    assert.match(await foot.innerText(), ru ? /Донат проекту ColdPunk:/ : /Donate to the ColdPunk project:/);
    await page.evaluate(() => { document.querySelector('.toast')?.remove(); }); await foot.getByRole('button', { name: ru ? 'Копировать адрес для донатов' : 'Copy the donation address' }).click(); await page.locator('.toast').waitFor();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), DONATE);
    // The whole address; a click on it copies it, or says why nothing can be sent yet.
    const give = foot.locator('button.give'); assert.equal((await give.innerText()).trim(), DONATE); await page.evaluate(() => { document.querySelector('.toast').remove(); return navigator.clipboard.writeText('-'); }); await give.click();
    const say = await page.locator('.toast').innerText(), open = /main|settings/.test(where); assert.match(say, open ? /no coins to send|пока нет монет/ : /Address copied\. Open|Адрес скопирован\. Чтобы/, where); assert.equal(await page.evaluate(() => navigator.clipboard.readText()), open ? '-' : DONATE);
    for (const width of [320, 390, 700, 1280]) { await page.setViewportSize({ width, height: 800 }); assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), where + ' ' + width); await a.shot(`${where}-${width}`); }
    step(where);
  };
  await check('start');
  const w = page.waitForEvent('filechooser'); await page.locator('summary').first().click(); await a.click('Open the file'); await (await w).setFiles({ name: 'w_view_only.txt', mimeType: 'text/plain', buffer: Buffer.from(`Wallet: Savings\nAddress: ${address}\nPrivate view key: ${vw}\nRestore height: 5900\n`) });
  await page.locator('input[type=number]').first().fill('5900'); for (const i of [0, 1]) await page.locator('input[autocomplete=new-password]').nth(i).fill('correct horse');
  assert.equal(await page.locator('.top').count(), 0, 'not where the keys are typed');
  await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill('http://127.0.0.1:' + node.srv.address().port);
  await a.click('Create'); await a.text('Up to date'); await check('main');
  await a.click('Receive'); await page.locator('.qr').waitFor(); assert.equal(await page.locator('.top').count(), 0); assert(!(await page.content()).includes(DONATE)); step('no donation next to the addresses to receive');
  await a.click('Settings'); await check('settings'); await page.getByLabel('Language').selectOption('ru'); await page.getByText('Версия').first().waitFor(); await check('settings-ru', true);
  const tab = ctx.waitForEvent('page'); await page.locator('.top a').click(); await (await tab).close(); assert(await page.getByText('Версия').first().isVisible()); step('the flasher opens in a new tab, the wallet stays open');
  await page.reload(); await page.locator('input[autocomplete=current-password]').waitFor(); await check('lock-ru', true);
  console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900)); process.exitCode = 1; let i = 0; for (const p of ctx.pages()) console.log(i, p.url().slice(0, 50), await p.title().catch(() => ''), (await p.evaluate(() => document.body.innerText).catch(() => '')).slice(0, 300), await p.screenshot({ path: `/tmp/footfail${i++}.png` }).then(() => '', () => '')); }
finally { await ctx.close(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
