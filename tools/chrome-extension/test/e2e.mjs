// The built extension in a real Chromium, against the firmware's own code
// (devsim) behind a mocked navigator.hid / navigator.serial and a fake node.
// Usage: CHROME=... DEVSIM=... [NODE=https://…] [PAGE=site|file|http://…/wallet/] node test/e2e.mjs [hid|serial|ble] [shots folder]
// PAGE: not as an extension but as a page of a web site or a file of a folder.
import { chromium } from 'playwright-core';
import { spawn, execFileSync } from 'node:child_process';
import { ed25519 } from '@noble/curves/ed25519.js';
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import assert from 'node:assert';
import { build, cobsEncode, cobsDecode, parse as parseMsg } from '../src/link.js';
import { makeNode } from './fakenode.mjs';
import qrcode from 'qrcode-generator'; import decodeQR from 'qr/decode.js'; import { encode, Decoder } from '../src/ur.js';
qrcode.stringToBytes = s => [...new TextEncoder().encode(s)];
const { CHROME, DEVSIM, PAGE } = process.env, kind = process.argv[2] || 'hid', shots = process.argv[3], dist = path.resolve('dist');
const le = b => Buffer.from(b, 'hex').reduceRight((n, x) => n * 256n + BigInt(x), 0n);
const [sp, vw] = execFileSync(DEVSIM, ['--keys']).toString().trim().split('\n');
const node = makeNode({ spendPub: ed25519.Point.BASE.multiply(le(sp)).toBytes(), viewSec: Buffer.from(vw, 'hex'), log: console.log });
await new Promise(r => node.srv.listen(0, '127.0.0.1', r));
const nodeUrl = 'http://127.0.0.1:' + node.srv.address().port;
const prof = fs.mkdtempSync('/tmp/cpw-');
const ctx = await chromium.launchPersistentContext(prof, { executablePath: CHROME, headless: true, locale: 'ru-RU', viewport: { width: 900, height: 900 }, acceptDownloads: true, ...(process.env.NODE && process.env.HTTPS_PROXY ? { proxy: { server: process.env.HTTPS_PROXY, bypass: '127.0.0.1' } } : {}), args: ['--headless=new', ...(PAGE ? [] : [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`])] });
let dev, devLog = [], flags = [];
// The SVG file shows the wallet in a frame: what is looked for is there.
const top = await ctx.newPage(), INSIDE = ['evaluate', 'getByLabel', 'getByRole', 'getByText', 'locator', 'waitForFunction'];
const page = !PAGE?.endsWith('.svg') ? top : new Proxy(top, { get: (t, k) => { const o = INSIDE.includes(k) ? t.frames()[1] : t; return typeof o[k] === 'function' ? o[k].bind(o) : o[k]; } });
const startDev = () => {
  dev?.kill(); dev = spawn(DEVSIM, [...(kind === 'hid' ? ['--hid'] : kind === 'ble' ? ['--ble', '--pair'] : []), ...flags]);
  const d = dev; let buf = Buffer.alloc(0), q = Promise.resolve();
  d.stdout.on('data', x => {
    buf = Buffer.concat([buf, x]);
    if (kind === 'ble') {
      for (let n; buf.length > 2 && buf.length >= (n = 3 + buf.readUInt16LE(1)); buf = buf.subarray(n)) { const t = String.fromCharCode(buf[0]), h = buf.toString('hex', 3, n); q = q.then(() => page.evaluate(([t, h]) => window.__in(t, h), [t, h])).catch(() => {}); }
      return;
    }
    const n = kind === 'hid' ? buf.length - buf.length % 63 : buf.length; const s = buf.subarray(0, n).toString('hex'); buf = buf.subarray(n); if (s) q = q.then(() => page.evaluate(s => window.__in(s), s)).catch(() => {}); });
  d.stderr.on('data', x => { devLog.push(...x.toString().trim().split('\n')); });
};
startDev();
await ctx.exposeBinding('__out', (_, hex) => { dev.stdin.write(Buffer.from(hex, 'hex')); });
await ctx.addInitScript(kind => {
  const hex = b => Array.from(new Uint8Array(b.buffer ?? b), x => x.toString(16).padStart(2, '0')).join(''), un = h => Uint8Array.from((h.match(/../g) ?? []), x => parseInt(x, 16));
  let q = Promise.resolve(); const out = b => (q = q.then(() => window.__out(hex(b))));
  if (kind === 'hid') {
    const d = new EventTarget(); Object.assign(d, { opened: false, vendorId: 0x303a, productId: 0x4024, collections: [{ usagePage: 0xff00 }], open: async () => { d.opened = true; }, close: async () => { d.opened = false; }, sendReport: async (id, b) => { if (id !== 1 || b.length !== 63) throw Error('report'); await out(b); } });
    window.__in = s => { const b = un(s); for (let i = 0; i < b.length; i += 63) { const e = new Event('inputreport'); e.data = new DataView(b.buffer, i, 63); d.dispatchEvent(e); } };
    const hid = new EventTarget(); let granted = false; Object.assign(hid, { getDevices: async () => granted ? [d] : [], requestDevice: async () => { granted = true; return [d]; } });
    Object.defineProperty(navigator, 'hid', { value: hid });
  } else if (kind === 'ble') {
    // A GATT server like the one of Chrome: one operation at a time, events after it.
    let cb, busy = false; const ev = (t, b = new Uint8Array(0)) => { const m = new Uint8Array(3 + b.length); m[0] = t.charCodeAt(0); m[1] = b.length & 255; m[2] = b.length >> 8; m.set(b, 3); return out(m); };
    const op = async f => { if (!gatt.connected) throw new DOMException('GATT Server is disconnected.', 'NetworkError'); if (busy) throw new DOMException('GATT operation already in progress.', 'NetworkError'); busy = true; try { await new Promise(r => setTimeout(r)); return await f(); } finally { busy = false; } };
    const d = new EventTarget(), name = 'ColdPunk 1A2B-3C4D'; d.name = name; window.__bt = { asked: 0, longest: 0 };
    const off = () => { if (gatt.connected) { gatt.connected = false; cb = null; d.dispatchEvent(new Event('gattserverdisconnected')); } };
    const tx = () => { const c = new EventTarget(); c.startNotifications = () => op(async () => { cb = b => { c.value = new DataView(b.buffer); c.dispatchEvent(new Event('characteristicvaluechanged')); }; await ev('S'); }); return c; };
    const info = un('4350423102020300 10f70012'.replace(' ', '') + hex(new TextEncoder().encode(name)));
    const service = { getCharacteristic: u => op(async () => u.endsWith('a') ? tx() : u.endsWith('b') ? { readValue: () => op(async () => new DataView(info.buffer)) } : { writeValueWithoutResponse: b => op(async () => { window.__bt.longest = Math.max(window.__bt.longest, b.length); await ev('W', b); }) }) };
    const gatt = d.gatt = { device: d, connected: false, connect: async () => { await new Promise(r => setTimeout(r, 50)); gatt.connected = true; await ev('C'); return gatt; }, disconnect: () => { if (gatt.connected) { ev('D'); off(); } }, getPrimaryService: () => op(async () => service) };
    window.__in = (t, h) => { if (t === 'D') off(); else cb?.(un(h)); };
    window.__bt.lose = () => { ev('D'); off(); };
    Object.defineProperty(navigator, 'bluetooth', { value: { getAvailability: async () => true, requestDevice: async () => { window.__bt.asked++; return d; } } });
  } else {
    let c; window.__in = s => c?.enqueue(un(s));
    const p = { getInfo: () => ({ usbVendorId: 0x303a, usbProductId: 0x4025 }), open: async () => { p.readable = new ReadableStream({ start(x) { c = x; } }); p.writable = new WritableStream({ write: out }); }, close: async () => { c = null; } };
    Object.defineProperty(navigator, 'serial', { value: { getPorts: async () => [], requestPort: async () => p } });
  }
}, kind);
page.on('pageerror', e => console.log('PAGE ERROR', e.message)); page.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') console.log('  console', m.text().slice(0, process.env.TRACE ? 1500 : 300)); });
const site = PAGE === 'site' && http.createServer((q, s) => {
  const f = path.join(dist, q.url === '/' ? 'index.html' : q.url), type = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png' }[path.extname(f)];
  if (!type || !fs.existsSync(f)) { s.statusCode = 404; return s.end(); }
  s.setHeader('Content-Type', type); s.end(fs.readFileSync(f));
});
if (site) await new Promise(r => site.listen(0, '127.0.0.1', r));
const url = PAGE === 'site' ? `http://127.0.0.1:${site.address().port}/` : PAGE === 'file' ? `file://${dist}/index.html` : PAGE ? PAGE
  : `chrome-extension://${new URL((ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker')).url()).host}/index.html`;
const shot = async n => { if (shots) await page.screenshot({ path: `${shots}/${n}.png` }); };
const click = (n, o) => page.getByRole('button', { name: n, exact: true }).first().click({ timeout: 15000, ...o });
// wallet2 remembers the height of the node for 30 s: a block just made may need one more look.
const until = async f => { for (let k = 0; ; k++) { await click('Refresh'); await text('Up to date'); try { return await f(4000); } catch (e) { if (k > 9) throw e; } } };
const check = 'Sync key images', agree = async () => { await text('Send this payment?'); await click('Confirm and send'); };
const text = s => page.getByText(s).first().waitFor({ timeout: 25000 });
const big = () => page.locator('.big').innerText();
// The camera: a canvas with the codes given to show(), one after another.
await page.addInitScript(() => {
  const c = Object.assign(document.createElement('canvas'), { width: 1280, height: 720 }), g = c.getContext('2d'); let list = [], k = 0; window.__camOn = 0;
  setInterval(() => { g.fillStyle = '#555'; g.fillRect(0, 0, 1280, 720); const m = list.length && list[k++ % list.length]; if (!m) return; const n = m.length + 8, s = Math.floor(640 / n), x0 = 300, y0 = 30;
    g.fillStyle = '#eee'; g.fillRect(x0, y0, n * s, n * s); g.fillStyle = '#111'; m.forEach((r, y) => [...r].forEach((v, x) => v === '1' && g.fillRect(x0 + (x + 4) * s, y0 + (y + 4) * s, s, s))); }, 80);
  window.__cam = l => { list = l; k = 0; };
  navigator.mediaDevices.getUserMedia = async () => { if (window.__camErr) throw new DOMException('', window.__camErr); const s = c.captureStream(25); window.__camOn++; for (const t of s.getTracks()) { const stop = t.stop.bind(t); t.stop = () => { if (t.readyState === 'live') window.__camOn--; stop(); }; } return s; };
});
const camera = async (...texts) => page.evaluate(l => window.__cam(l), texts.map(s => { const q = qrcode(0, 'M'); q.addData(s); q.make(); const n = q.getModuleCount(); return Array.from({ length: n }, (_, y) => Array.from({ length: n }, (_, x) => +q.isDark(y, x)).join('')); }));
const camOff = async () => { await page.waitForFunction(() => window.__camOn === 0, null, { timeout: 3000 }); await camera(); };
// What the camera of the device sees in the window with the changing code.
const readCodes = async () => {
  for (const d = new Decoder(), end = Date.now() + 90000; Date.now() < end;) {
    const [box, path] = await page.locator('dialog .qr').evaluate(s => [s.getAttribute('viewBox'), s.querySelector('path').getAttribute('d')]), n = +box.split(' ')[2], z = 4, w = n * z, data = new Uint8Array(w * w * 4).fill(255);
    for (const [, x, y] of path.matchAll(/M(\d+) (\d+)/g)) for (let j = 0; j < z; j++) for (let i = 0; i < z; i++) data.fill(0, ((y * z + j) * w + x * z + i) * 4, ((y * z + j) * w + x * z + i) * 4 + 3);
    assert(d.add(decodeQR({ width: w, height: w, data }))); if (d.file) return [d.type, Buffer.from(d.file)];
    await page.waitForTimeout(90);
  }
  throw new Error('codes not read');
};
const step = n => console.log(`ok ${n}  +${((Date.now() - T) / 1000).toFixed(1)}s`), T = Date.now();
try {
  await page.goto(url); await text('sign every payment'); await shot('1-welcome');
  if (kind === 'serial') {
    // The first wallet from two codes on the device screen, no connection at all.
    await page.getByText('No USB?').click(); await page.evaluate(() => { window.__camErr = 'NotAllowedError'; }); await click('Scan QR'); await text('not allowed to use the camera'); await page.locator('dialog').getByRole('button', { name: 'Cancel' }).click(); await page.evaluate(() => { window.__camErr = ''; });
    await click('Connect through a COM port'); await text('Protect the wallet'); const address = (await page.locator('.addr').innerText()).replace(/\s/g, ''); await click('Back'); await page.getByText('No USB?').click();
    await click('Scan QR'); await camera('https://example.org/'); await text('neither the address nor'); await camera(vw); await text('The view key is read'); await camera(address.slice(0, -1) + (address.endsWith('1') ? '2' : '1')); await text('neither the address nor'); await shot('1c-scan'); await camera(address);
    await text('Protect the wallet'); await camOff(); assert.equal((await page.locator('.addr').innerText()).replace(/\s/g, ''), address); step('address and view key by camera, camera switched off'); await click('Back');
    // One code with everything (firmware 0.3.74, the one of Feather).
    await page.getByText('No USB?').click(); await click('Scan QR'); await camera('{"primaryAddress":"' + address + '"}'); await text('neither the address nor'); await camera(JSON.stringify({ primaryAddress: address, privateViewKey: vw, restoreHeight: 3599000, walletName: 'Копилка' }));
    await text('Protect the wallet'); await camOff(); assert.equal(await page.locator('input[type=number]').first().inputValue(), '3599000'); assert.equal(await page.locator('input[type=text]').first().inputValue(), 'Копилка'); step('one code: address, view key, creation block, name'); await click('Back');
  }
  await click({ hid: 'Connect by USB', serial: 'Connect through a COM port', ble: 'Connect by Bluetooth' }[kind]);
  const code = async () => { await page.locator('input.code').waitFor(); await page.waitForTimeout(100); return devLog.join('\n').match(/CODE \d{6}/g).at(-1).slice(5); };
  if (kind === 'ble') {
    const c = await code(); await page.locator('input.code').fill(c === '000000' ? '000001' : '000000'); await click('Continue');
    await text('attempt 2 of 3'); await shot('1b-code'); const c2 = await code(); assert.notEqual(c2, c); await page.locator('input.code').fill(c2.slice(0, 3) + ' ' + c2.slice(3)); await click('Continue'); step('wrong code refused, right code accepted');
  }
  await text('Protect the wallet'); step('view key from the device');
  await page.locator('input[type=password]').nth(0).fill('correct horse'); await page.locator('input[type=password]').nth(1).fill('correct horse');
  // NODE=https://… : only scan the last blocks of the real network through that node.
  if (process.env.NODE) {
    const tip = await page.evaluate(async u => (await (await fetch(u + '/get_info')).json()).height, process.env.NODE);
    await page.locator('input[type=number]').first().fill(String(tip - 300)); await page.locator('form select').selectOption(process.env.NODE); await click('Create');
    await page.getByText('Up to date').waitFor({ timeout: 90000 }); await shot('real'); console.log('  ', await page.locator('#status').innerText(), '| tip was', tip, '|', await big()); step('real network'); throw 'done';
  }
  await page.locator('input[type=number]').first().fill('0'); await page.locator('form select').selectOption(''); await page.getByRole('textbox', { name: 'Another node' }).fill(nodeUrl); await shot('2-setup');
  await click('Create'); await text('Check the balance with the device'); assert.match(await big(), /^≈ 2\.75/); await text('Up to date'); await shot('3-unsynced');
  assert(await page.getByRole('button', { name: 'Send', exact: true }).isDisabled()); step('scan, balance marked as unsure, sending off');
  assert.equal(await page.locator('.mark').count(), 4 - 1); await click(check); await text('Key images received: 4'); await page.getByText('Check the balance with the device').waitFor({ state: 'detached' }); assert.match(await big(), /^2\.75/); assert.equal(await page.locator('.mark').count(), 0); await shot('4-home'); { const c = devLog.map(l => /DEV chain tip=(\d+) from=(\d+) first=(\d+)/.exec(l)).find(Boolean); assert(c, 'the device was told of the chain'); assert.equal(+c[2], 1); assert(+c[3] > 1 && +c[1] >= +c[3], c[0]); console.log('  ', c[0]); } step('key images, the marks are gone');
  await click('Settings'); await page.locator('summary', { hasText: 'Scan again' }).click(); await click('Take the block from the device'); await text('The creation block from the device is saved: 1 '); await text('Settings'); await page.locator('summary', { hasText: 'Scan again' }).click(); await click('Take the block from the device'); await text('already the one of the device'); await click('← Back'); step('the creation block from the device, for a wallet that is already here');
  await click('Receive'); await text('Main address'); await shot('5-receive'); await click('New address'); await text('Address 1'); await click('← Back');
  const to = '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H';
  const pay = async (addr, sum, note = '') => { await click('Send'); await page.getByLabel('Comment').fill(note); await page.locator('textarea').fill(addr); await page.locator('.amount input').fill(sum); await click('Continue'); };
  await pay(to.slice(0, -1) + 'J', '1'); await text('not a Monero address'); step('bad address refused'); await click('← Back');
  await pay(to, '99'); await text('Not enough'); step('too much refused'); await click('← Back');
  if (kind === 'hid') {
    await click('Send'); await click('Scan QR'); await camera('bitcoin:bc1qxy'); await text('not a Monero address'); await camera(`monero:${to}?tx_amount=0.75&tx_description=${encodeURIComponent('заказ 7')}`);
    await page.locator('dialog').waitFor({ state: 'detached' }); await camOff(); assert.equal(await page.locator('textarea').inputValue(), to); assert.equal(await page.locator('.amount input').inputValue(), '0.75'); assert.equal(await page.getByLabel('Comment').inputValue(), 'заказ 7'); await shot('5c-scanned');
    await click('Scan QR'); await page.waitForFunction(() => window.__camOn === 1); await page.locator('dialog').getByRole('button', { name: 'Cancel' }).click(); await camOff();
    const png = Buffer.from(await page.evaluate(async t => { const c = document.createElement('canvas'), m = t; c.width = c.height = m.length * 5 + 40; const g = c.getContext('2d'); m.forEach((r, y) => [...r].forEach((v, x) => v === '1' && g.fillRect(20 + x * 5, 20 + y * 5, 5, 5))); return c.toDataURL().split(',')[1]; }, (() => { const q = qrcode(0, 'M'); q.addData(to); q.make(); const n = q.getModuleCount(); return Array.from({ length: n }, (_, y) => Array.from({ length: n }, (_, x) => +q.isDark(y, x)).join('')); })()), 'base64');
    const picture = async buffer => { const w = page.waitForEvent('filechooser'); await click('Open a picture'); await (await w).setFiles({ name: 'code.png', mimeType: 'image/png', buffer }); };
    await page.locator('textarea').fill(''); await page.evaluate(() => { window.__camErr = 'NotFoundError'; }); await click('Scan QR'); await text('No camera found'); await picture(Buffer.from('nonsense')); await text('No QR code found'); await picture(png); await page.locator('dialog').waitFor({ state: 'detached' }); assert.equal(await page.locator('textarea').inputValue(), to); await page.evaluate(() => { window.__camErr = ''; });
    step('address, amount and comment by camera, address from a picture'); await click('← Back');
    await pay(to, '0.5'); await click('Sign on the device'); await text('Send this payment?'); await click('Do not send'); await page.locator('dialog').getByRole('button', { name: 'Do not send' }).click();
    await page.locator('.big').waitFor(); assert.equal(node.sent.length, 0); step('signed, then not sent');
  }
  if (kind !== 'ble') {
    // The device is on a screen that takes no files over USB, such as its Bluetooth screen.
    const reviews = () => devLog.filter(l => l.includes('REVIEW')).length, was = reviews();
    await pay(to, '0.4'); dev.kill('SIGUSR2'); await click('Sign on the device'); await text('has not opened it'); await page.waitForTimeout(8000); await shot('5b-waiting'); await click('Cancel'); await text('Cancelled here');
    await click('Sign on the device'); await text('has not opened it'); dev.kill('SIGUSR2'); await page.evaluate(() => 0); await text('Send this payment?', 15000); assert.equal(reviews(), was + 1);
    await click('Do not send'); await page.locator('dialog').getByRole('button', { name: 'Do not send' }).click(); await page.locator('.big').waitFor(); step('waits for the device, the same file is not sent twice');
    await pay(to, '0.3'); dev.kill('SIGUSR2'); await click('Sign on the device'); await text('has not opened it'); await click('Cancel'); await text('Cancelled here'); await click('← Back');
    await pay(to, '0.2'); await click('Sign on the device'); await text('An earlier request is still on the device'); dev.kill('SIGUSR2'); await text('still holds an earlier signed payment'); await click('Discard and go on'); await text('Send this payment?', 15000);
    assert.match(await page.locator('.card').innerText(), /0\.2/); await click('Do not send'); await page.locator('dialog').getByRole('button', { name: 'Do not send' }).click(); await page.locator('.big').waitFor(); step('an earlier request is answered first');
  }
  await pay(to, '1.6', 'за ноутбук'); await text('Check the payment'); await shot('6-review'); step('unsigned payment');
  assert.equal(node.sent.length, 0);
  await click('Sign on the device'); await text('Send this payment?'); await page.waitForTimeout(300); assert.equal(node.sent.length, 0); await shot('6b-confirm'); assert.match(await page.locator('.card').innerText(), new RegExp(to + '[^]*1\\.6[^]*за ноутбук')); await click('Confirm and send'); await text('The payment is in the network'); await shot('7-sent');
  const rv = devLog.join('').split('\n').findLast(l => l.includes('REVIEW')); console.log('  ' + rv); assert(rv.includes(to) && rv.includes('amount=1600000000000'));
  assert.equal(node.sent.length, 1); assert(node.sent[0].images.length >= 2); step(`signed by the firmware code, accepted (${node.sent[0].blob.length} bytes, ${node.sent[0].images.length} inputs)`);
  fs.writeFileSync('/tmp/signed_tx.bin', node.sent[0].blob);
  for (let i = 0; i < 12; i++) node.mine();
  await click('← Back'); await until(timeout => page.waitForFunction(() => /^1\.1/.test(document.querySelector('.big')?.innerText) && !document.querySelector('.list').innerText.includes('waiting for a block'), null, { timeout })); await text('Sent');
  await page.locator('.note', { hasText: 'за ноутбук' }).click(); await click('Change the comment'); await page.locator('dialog input').fill('ноутбук, возврат до 15 января'); await click('Save'); await page.locator('.note', { hasText: 'возврат' }).waitFor(); await shot('7b-note'); step('comment kept and changed');
  if (kind === 'ble') {
    const drop = () => page.evaluate(() => { document.querySelectorAll('.toast').forEach(x => x.remove()); window.__bt.lose(); }), use = async () => { await click('Settings'); await click('← Back'); node.mine([100000000000n]); await click('Refresh'); await click(check); };
    assert(devLog.join('').includes('DEV remembered'));
    await drop(); await use(); await text('Key images received'); assert.equal(await page.evaluate(() => window.__bt.asked), 2); step('paired: no code after a lost connection');
    await page.evaluate(() => document.querySelectorAll('.toast').forEach(x => x.remove())); await click('Lock'); await page.locator('input[type=password]').first().fill('correct horse'); await click('Unlock'); await text('Up to date'); await use(); await text('Key images received'); step('paired: no code after the lock');
    dev.kill('SIGUSR1'); await drop(); await use(); await page.locator('input.code').fill(await code()); await click('Continue'); await text('Key images received'); step('forgotten by the device: code again');
    console.log('  longest frame', await page.evaluate(() => window.__bt.longest));
  }
  await page.waitForTimeout(500); await shot('8-after'); console.log('  balance', await big(), '| needs check:', await page.getByText('Check the balance with the device').count()); step('change came back');
  // The same through files: receive, check, pay, with the device reached outside the page.
  if (kind === 'serial') {
    node.mine([400000000000n]); await until(timeout => page.getByText('Outputs not checked yet: 1').waitFor({ timeout }));
    const d = dev, sd = async (file, out) => {
      let acc = Buffer.alloc(0), got; const on = x => { acc = Buffer.concat([acc, x]); for (let z; (z = acc.indexOf(0)) >= 0; acc = acc.subarray(z + 1)) { const m = z && parseMsg(cobsDecode(acc.subarray(0, z))); if (m && m.cmd !== 0x90) got?.(m); } };
      d.stdout.on('data', on); const call = (...a) => new Promise(r => { got = r; d.stdin.write(Buffer.concat([cobsEncode(build(...a)), Buffer.from([0])])); });
      await call(3, 0xfe, file); await call(5); const r = await call(4, out); await call(6, out); d.stdout.off('data', on); assert.equal(r.cmd, 0x84); return Buffer.from(r.payload);
    };
    const save = async () => { const w = page.waitForEvent('download'); await click('Save file'); const f = await w; return [f.suggestedFilename(), fs.readFileSync(await f.path())]; };
    const load = async (name, buffer) => { const w = page.waitForEvent('filechooser'); await click('Open the file'); await (await w).setFiles({ name, mimeType: 'application/octet-stream', buffer }); };
    await page.getByText('With files on the SD card').click(); let [n, f] = await save(); assert.match(n, /_outputs$/);
    await load('x_keyImages', await sd(f, 1)); await text('Key images received: 6'); await page.getByText('Outputs not checked yet').waitFor({ state: 'detached' }); step('key images with files');
    // The same by codes: a board with a camera.
    node.mine([10000000000n]); await until(timeout => page.getByText('Outputs not checked yet: 1').waitFor({ timeout }));
    const codes = (type, file, n) => { const g = encode(type, file, 90); return Array.from({ length: n }, () => g.next().value.text); };
    const exchange = async (out, type, answer) => {
      await click('Show the code'); await shot('12-code-' + type); const [ty, file] = await readCodes(); assert.equal(ty, type); const back = await sd(file, out); await page.locator('dialog').getByRole('button', { name: 'Scan the answer' }).click();
      await camera(to); await text('not the code with the device'); const l = codes(answer, back, Math.ceil(back.length / 40)); await camera(...l.slice(9), ...l.slice(0, 9)); await page.waitForTimeout(700); await shot('12-answer-' + type); console.log('  ', type, file.length, 'bytes,', answer, back.length, 'bytes');
    };
    await page.getByText('With QR codes').click(); await page.evaluate(() => document.querySelectorAll('.toast').forEach(x => x.remove())); await exchange(1, 'xmr-output', 'xmr-keyimage'); await text('Key images received: 7'); await camOff(); await page.getByText('Outputs not checked yet').waitFor({ state: 'detached' }); step('key images by QR codes');
    for (let i = 0; i < 65; i++) node.mine(); await until(timeout => page.waitForFunction(() => /block 3\d\d/.test(document.querySelector('#status')?.innerText) && !document.querySelector('#status progress'), null, { timeout }));
    await pay(to, '0.2'); await text('Check the payment'); await page.getByText('Sign with files').click(); [n, f] = await save(); assert.match(n, /_unsigned_monero_tx$/);
    const signed = await sd(f, 3); await load('bad', f); await text('another kind of file'); await click('← Back');
    await pay(to, '0.2'); await text('Check the payment'); await page.getByText('Sign with QR codes').click(); await exchange(3, 'xmr-txunsigned', 'xmr-txsigned'); await text('Send this payment?'); await camOff(); assert.match(await page.locator('.card').innerText(), new RegExp(to + '[^]*0\\.2'));
    await click('Do not send'); await page.locator('dialog').getByRole('button', { name: 'Do not send' }).click(); await page.locator('.big').waitFor(); step('signed by QR codes');
    assert.equal(node.sent.length, 1); await pay(to, '0.2'); await text('Check the payment'); await page.getByText('Sign with files').click(); await load('ok_signed_monero_tx', signed); await agree(); await text('The payment is in the network'); assert.equal(node.sent.length, 2); step('payment with files');
    for (let i = 0; i < 12; i++) node.mine(); await click('← Back'); await click('Refresh'); await page.waitForFunction(() => /^1\.359/.test(document.querySelector('.big')?.innerText), null, { timeout: 20000 });
  }
  await click('Send'); await page.locator('textarea').fill(to); await click('All'); await click('Continue'); await text('Check the payment'); step('all funds');
  if (kind === 'ble') await page.evaluate(() => window.__bt.lose()); dev.kill(); flags = ['--seed2']; startDev(); await click('Sign on the device'); if (kind === 'ble') { await page.waitForTimeout(1500); await page.locator('input.code').fill(await code()); await click('Continue'); } await page.locator('.error').waitFor({ timeout: 15000 }); console.log('  other wallet on the device:', await page.locator('.error').innerText()); assert.equal(node.sent.length, kind === 'serial' ? 2 : 1); assert.match(await page.locator('.error').innerText(), /Another wallet is open/); step('wrong wallet: nothing sent');
  // A second wallet next to the first one.
  await click('← Back'); const first = await page.locator('.wallets').first().inputValue(), had = await big();
  await page.locator('.wallets').first().selectOption(''); await text('Open the other wallet on the device first'); await shot('10-add');
  await click({ hid: 'Connect by USB', serial: 'Connect through a COM port', ble: 'Connect by Bluetooth' }[kind]); await text('Compare this address'); assert.equal(await page.locator('input[type=password]').count(), 0);
  await page.getByLabel('Wallet name').fill('Savings'); await page.locator('input[type=number]').first().fill('0'); await click('Create');
  await page.locator('.big', { hasText: /^0 XMR$/ }).waitFor({ timeout: 20000 }); await text('Up to date'); await text('No payments yet'); assert.equal(await page.locator('.wallets:first-child option').count(), 3); await shot('11-second'); step('second wallet added');
  await page.locator('.wallets').first().selectOption(first); await page.locator('.big', { hasText: had.trim().slice(0, 6) }).waitFor({ timeout: 20000 }); await page.locator('.note', { hasText: 'возврат' }).waitFor(); await text('Up to date'); step('back to the first one, history and comment in place');
  if (kind === 'serial') {
    // The storage of version 0.2 (one wallet in "meta" and "cache") opens with the same password.
    await page.locator('.wallets').first().selectOption({ label: 'Savings' }); await page.locator('.big', { hasText: /^0 XMR$/ }).waitFor({ timeout: 20000 }); await click('Settings'); await page.getByText('Remove this wallet').click(); await click('Remove'); await page.locator('dialog').getByRole('button', { name: 'Remove' }).click();
    await page.locator('.big', { hasText: had.trim().slice(0, 6) }).waitFor({ timeout: 20000 }); assert.equal(await page.locator('.wallets:first-child option').count(), 2); step('second wallet removed, the first one stays');
    await text('Up to date'); await click('Lock');
    await page.evaluate(async () => {
      const enc = new TextEncoder(), db = await new Promise(r => { const q = indexedDB.open('coldpunk'); q.onsuccess = () => r(q.result); });
      const run = (m, f) => new Promise(ok => { const t = db.transaction('kv', m), q = f(t.objectStore('kv')); t.oncomplete = () => ok(q?.result); }), get = k => run('readonly', s => s.get(k));
      const v = await get('vault'), base = await crypto.subtle.importKey('raw', enc.encode('correct horse'), 'PBKDF2', false, ['deriveKey']);
      const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: v.salt, iterations: 600000 }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const move = async (box, from, to) => { const iv = crypto.getRandomValues(new Uint8Array(12)); return { iv, data: await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(to) }, key, await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: enc.encode(from) }, key, box.data)) }; };
      const id = (await run('readonly', s => s.getAllKeys())).find(k => k.startsWith('meta:')).slice(5), c = await get('cache:' + id);
      const meta = { v: 1, salt: v.salt, ...await move(await get('meta:' + id), 'meta:' + id, 'meta') }, cache = { keys: await move(c.keys, 'keys:' + id, 'keys'), cache: await move(c.cache, 'cache:' + id, 'cache') };
      await run('readwrite', s => { s.clear(); s.put(meta, 'meta'); s.put(cache, 'cache'); });
    });
    await page.reload(); await page.locator('input[type=password]').first().fill('correct horse'); await click('Unlock'); await page.locator('.big', { hasText: had.trim().slice(0, 6) }).waitFor({ timeout: 20000 }); assert.equal(await page.locator('.unsure').count(), 0); step('data of version 0.2 opened, no new scan');
    await click('Settings'); await page.getByText('Change password').click(); for (const [k, x] of [[0, 'correct horse'], [1, 'battery staple'], [2, 'battery staple']]) await page.locator('input[type=password]').nth(k).fill(x);
    await page.locator('details form').getByRole('button').click(); await text('Saved'); await click('Lock'); await page.locator('input[type=password]').first().fill('battery staple'); await click('Unlock'); await page.locator('.big', { hasText: had.trim().slice(0, 6) }).waitFor({ timeout: 20000 }); assert.equal(await page.locator('.unsure').count(), 0); step('password changed');
    await page.getByText('Saved', { exact: true }).waitFor({ state: 'detached' }); await click('Settings'); await page.getByText('Change password').click(); for (const [k, x] of [[0, 'battery staple'], [1, 'correct horse'], [2, 'correct horse']]) await page.locator('input[type=password]').nth(k).fill(x);
    await page.locator('details form').getByRole('button').click(); await text('Saved'); await click('← Back');
  }
  await click('Lock'); await text('Forgot the password');
  await page.locator('input[type=password]').first().fill('wrong password'); await click('Unlock'); await text('Wrong password');
  await page.locator('input[type=password]').first().fill('correct horse'); await click('Unlock'); await page.waitForFunction(() => /^1\.[134]/.test(document.querySelector('.big')?.innerText), null, { timeout: 20000 }); step('lock and unlock keep the data');
  await click('Settings'); await page.locator('.card select').nth(2).selectOption('ru'); await text('Настройки'); await shot('9-settings-ru'); step('Russian');
  const p2 = await ctx.newPage(); if (!PAGE) { const gone = p2.waitForEvent('close', { timeout: 15000 }); p2.goto(url).catch(() => {}); await gone; console.log('  second tab: closed'); } else { await p2.goto(url); const f2 = p2.frames().at(-1); await f2.locator('.lead').waitFor(); console.log('  second tab:', await f2.locator('.lead').innerText()); await p2.close(); }
  const dump = await page.evaluate(async () => { const db = await new Promise(r => { const q = indexedDB.open('coldpunk'); q.onsuccess = () => r(q.result); }); const s = db.transaction('kv').objectStore('kv'); const all = await new Promise(r => { const q = s.getAll(); q.onsuccess = () => r(q.result); }); const out = []; const walk = v => { if (v instanceof ArrayBuffer) out.push(new TextDecoder('latin1').decode(v)); else if (v && typeof v === 'object') Object.values(v).forEach(walk); }; all.forEach(walk); return out.join('|') + JSON.stringify(globalThis.chrome?.storage ? await chrome.storage.local.get() : { ...localStorage }); });
  assert(!dump.includes(vw) && !dump.includes(Buffer.from(vw, 'hex').toString('latin1'))); step('view key is not stored in the clear');
  console.log('ALL OK');
} catch (e) { if (e === 'done') console.log('ALL OK'); else { console.log('FAILED', e.message.slice(0, 600)); console.log(devLog.slice(-8).join('\n')); if (shots) await page.screenshot({ path: `${shots}/fail.png` }); process.exitCode = 1; } }
finally { dev?.kill(); if (site) site.close(); await ctx.close(); node.srv.close(); fs.rmSync(prof, { recursive: true, force: true }); }
