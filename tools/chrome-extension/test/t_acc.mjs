// Several accounts: money of each on its own, how far the scan looks, a payment
// from the second one signed by the firmware code, a new account and address.
// Usage: CHROME=… DEVSIM=… [PAGE=file|file:///….html] node test/t_acc.mjs [shots folder]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path'; import { execFileSync, spawn } from 'node:child_process';
import { chromium } from 'playwright-core'; import { ed25519 } from '@noble/curves/ed25519.js';
import { makeNode } from './fakenode.mjs';
const { CHROME, DEVSIM, PAGE } = process.env, shots = process.argv[2], dist = path.resolve('dist');
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n'), B = ed25519.Point.BASE;
const X = 1000000000000n;
const node = makeNode({ spendPub: B.multiply(BigInt('0x' + Buffer.from(sp, 'hex').reverse().toString('hex'))).toBytes(), viewSec: Buffer.from(vw, 'hex'), log: console.log,
  // The last two are further than 4 accounts and 6 addresses; the one before them is not.
  extra: { 45: [{ a: 5n * X, to: [2, 3] }], 46: [{ a: 4n * X, to: [2, 0] }], 47: [{ a: X / 2n, to: [0, 5] }], 50: [{ a: 7n * X, to: [9, 1] }], 52: [{ a: 3n * X, to: [2, 40] }] } });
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
  page.on('console', m => m.text().includes('close:') && console.log('  !!', m.text()));
  const click = n => page.getByRole('button', { name: n, exact: true }).first().click({ timeout: 15000 }), text = s => page.getByText(s).first().waitFor({ timeout: 25000 });
  const acc = page.getByLabel('Account', { exact: true }), names = () => acc.locator('option').allInnerTexts(), big = s => page.waitForFunction(s => document.querySelector('.big')?.innerText.replace(' XMR', '').trim() === s, s, { timeout: 15000 });
  const shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); };
  await page.goto(PAGE === 'file' ? `file://${dist}/index.html` : PAGE || `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`);
  await click('Connect by USB'); await text('Protect the wallet');
  for (const i of [0, 1]) await page.locator('input[type=password]').nth(i).fill('correct horse');
  await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill(url);
  const look = async (a, s) => { await page.getByLabel('Accounts to scan').fill(String(a)); await page.getByLabel('Subaddresses in each').fill(String(s)); };
  await page.locator('summary', { hasText: 'Accounts and subaddresses' }).click(); assert.equal(await page.getByLabel('Accounts to scan').inputValue(), '50'); assert.equal(await page.getByLabel('Subaddresses in each').inputValue(), '200');
  await look(1000, 200); await shot('a1-setup'); await click('Create'); await text('must not exceed'); step('too many refused');
  await look(4, 6); await click('Create'); await text('Up to date'); let n = await names(); console.log('  ', n); await big('≈ 3.25');
  assert.deepEqual(n, ['Main account · ≈ 3.25 XMR', 'Account 1 · 0 XMR', 'Account 2 · ≈ 9 XMR', '+ New account']); step('4 x 6: near ones found, each account on its own');
  await click('Settings'); await page.locator('summary', { hasText: 'Scan again' }).click(); assert.equal(await page.getByLabel('Accounts to scan').inputValue(), '4'); await look(12, 60); await shot('a2-rescan'); await page.locator('details[open] button').last().click();
  await page.locator('.big').waitFor(); await text('Up to date'); await page.waitForTimeout(600); n = await names(); console.log('  ', n); assert.equal(n.length, 11); assert.equal(n[2], 'Account 2 · ≈ 12 XMR'); assert.equal(n[9], 'Account 9 · ≈ 7 XMR'); step('12 x 60: the far ones too');
  await acc.selectOption('2'); await big('≈ 12'); assert.equal(await page.locator('.list > li').count(), 3);
  // Where a payment came to, before and after the check with the device.
  const lists = () => page.locator('main').evaluate(m => [...m.querySelectorAll('ul.list')].map(u => u.previousElementSibling.innerText + ': ' + [...u.children].map(l => l.querySelector('span').firstChild.data + (l.querySelector(':scope > * > b') ? ' ' + l.querySelector(':scope > * > b').innerText : '')).join(', ')));
  const came = await page.locator('.list > li small:first-of-type').allInnerTexts(); console.log('  ', came); for (const [i, k] of [40, 0, 3].entries()) assert(came[i].includes(`Address ${k}`));
  await page.locator('.list summary').first().click(); await text('Received at'); const at40 = (await page.locator('.list details[open] .at .addr').innerText()).replace(/\s/g, ''); assert(at40.startsWith('8')); await shot('a2b-payment');
  await click('Receive'); await page.locator('.recv').waitFor(); let l = await lists(); console.log('  ', l[0]); assert.equal(l[0], 'Addresses with coins: Address 0 ≈ 4, Address 3 ≈ 5, Address 40 ≈ 3'); assert(l[1].startsWith('Addresses without coins: Address 1, Address 2, Address 4'));
  await page.locator('.line', { hasText: 'Address 40' }).click(); await text('Coins here: ≈ 3 XMR'); assert.equal((await page.locator('.recv .addr').innerText()).replace(/\s/g, ''), at40); await shot('a2c-addresses'); await click('← Back'); step('the address of a payment, addresses with coins');
  await click('Sync key images'); await text('Key images received: 9'); await big('12'); await shot('a3-home'); await acc.selectOption('9'); await big('7'); assert.equal(await page.locator('.list > li').count(), 1); await acc.selectOption('2'); step('key images of all accounts at once');
  const to = '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H';
  const pay = async (sum, addr = to) => { await click('Send'); await page.locator('textarea').fill(addr); if (sum) await page.locator('.amount input').fill(sum); else await click('All'); await click('Continue'); };
  const sign = async () => { await click('Sign on the device'); await text('Send this payment?'); await click('Confirm and send'); await text('The payment is in the network'); };
  await pay('12.5'); await text('Not enough'); await click('← Back'); step('money of other accounts is not used');
  await pay('8.5'); await text('Check the payment'); await text('Account 2'); await shot('a4-review'); await sign(); assert.equal(node.sent.length, 1); assert.equal(node.sent[0].images.length >= 2, true); assert(log.join('').includes('amount=8500000000000')); step(`paid from account 2, ${node.sent[0].images.length} inputs`);
  const settle = async f => { for (let i = 0; i < 12; i++) node.mine(); await click('← Back'); for (let k = 0; ; k++) { await click('Refresh'); await text('Up to date'); try { await page.waitForFunction(f, null, { timeout: 4000 }); break; } catch (e) { if (k > 9) throw e; } } };
  await settle(() => /^(≈ )?3\.4/.test(document.querySelector('.big').innerText)); n = await names(); console.log('  ', n); assert(n[0].endsWith(' 3.25 XMR')); assert(n[9].endsWith(' 7 XMR')); step('the change is in account 2, others untouched');
  // An own address of another account: the payment is in both histories.
  if (await page.getByRole('button', { name: 'Sync key images', exact: true }).count()) { await click('Sync key images'); await text('Key images received'); }
  await acc.selectOption('new'); await page.waitForFunction(() => document.querySelector('.pick select:nth-child(2)')?.value === '10'); await big('0'); assert.equal(await page.locator('.list > li').count(), 0); step('new account 10');
  await click('Receive'); await text('Address 0'); const own = (await page.locator('.recv .addr').innerText()).replace(/\s/g, ''); assert(own.startsWith('8')); await click('New address'); await text('Address 1'); await text('No coins on this address'); await shot('a5-receive'); await click('← Back');
  await acc.selectOption('9'); await big('7'); await pay('', own); await text('Check the payment'); await sign(); assert.equal(node.sent.length, 2);
  await settle(() => { const o = [...document.querySelectorAll('.pick select:nth-child(2) option')].map(x => x.innerText); return / 0 XMR/.test(o[9]) && / 6\.9/.test(o[10]); }); assert.equal(await page.locator('.list > li').count(), 2); await acc.selectOption('10'); await page.waitForFunction(() => document.querySelectorAll('.list > li').length === 1); step('all of account 9 to account 10');
  await page.locator('.toast').waitFor({ state: 'detached' }); await click('Sync key images'); await text('Key images received');
  await acc.selectOption('0'); await big('3.25'); await pay('', to); await text('Check the payment'); await sign(); assert.equal(node.sent.length, 3); await page.getByText('888tNk').first().waitFor(); step('all of the main account to a stranger');
  await settle(() => / 0 XMR/.test(document.querySelector('.pick select:nth-child(2) option').innerText)); await acc.selectOption('10');
  await click('Lock'); await page.locator('input[type=password]').first().fill('correct horse'); await click('Unlock'); await page.locator('.big').waitFor(); assert.equal(await acc.inputValue(), '10'); await text('Up to date'); step('the same account after the lock');
  // What the user made stays after a scan that looks at little.
  await click('Settings'); await page.locator('summary', { hasText: 'Scan again' }).click(); await look(1, 1); await page.locator('details[open] button').last().click(); await page.locator('.big').waitFor(); await text('Up to date'); await page.waitForTimeout(600); n = await names(); console.log('  ', n); assert.equal(n.length, 12); step('1 x 1: the made accounts are still here'); console.log('ALL OK');
} catch (e) { console.log('FAILED', e.stack.slice(0, 900), await page.locator('.error, .toast').allInnerTexts().catch(() => '')); process.exitCode = 1; await page.screenshot({ path: '/tmp/accfail.png', fullPage: true }).catch(() => {}); }
finally { await ctx.close(); dev.kill(); node.srv.closeAllConnections(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
