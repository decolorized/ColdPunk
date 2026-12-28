// The Bluetooth button against Chromium's own Web Bluetooth with an emulated
// peripheral (CDP BluetoothEmulation), without a mock: chooser, connection,
// INFO, subscription and the first frames. The emulation cannot send
// notifications, so the rest is in e2e.mjs ble.
// Usage: CHROME=... node test/webbt.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright-core';
const dist = path.resolve('dist'), prof = fs.mkdtempSync('/tmp/cpw-');
const ctx = await chromium.launchPersistentContext(prof, { executablePath: process.env.CHROME, headless: true, locale: 'en-US', args: ['--headless=new', '--enable-features=WebBluetooth', '--enable-experimental-web-platform-features', `--disable-extensions-except=${dist}`, `--load-extension=${dist}`] });
try {
  const sw = ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker'), page = await ctx.newPage();
  page.on('console', m => console.log('  console', m.text().slice(0, 300)));
  const bt = await ctx.browser().newBrowserCDPSession(), dev = await ctx.newCDPSession(page);
  const S = 'ac44b99c-f74b-4a07-8bda-81662550edd', name = 'ColdPunk 1A2B-3C4D', address = 'C0:11:22:33:44:55', frames = [], ops = [];
  await bt.send('BluetoothEmulation.enable', { state: 'powered-on', leSupported: true });
  await bt.send('BluetoothEmulation.simulatePreconnectedPeripheral', { address, name, manufacturerData: [], knownServiceUuids: [S + '8'] });
  const { serviceId } = await bt.send('BluetoothEmulation.addService', { address, serviceUuid: S + '8' });
  const add = async (x, properties) => (await bt.send('BluetoothEmulation.addCharacteristic', { serviceId, characteristicUuid: S + x, properties })).characteristicId;
  await add('9', { write: true, writeWithoutResponse: true }); const tx = await add('a', { notify: true }); await add('b', { read: true });
  await bt.send('BluetoothEmulation.addDescriptor', { characteristicId: tx, descriptorUuid: '00002902-0000-1000-8000-00805f9b34fb' });
  const info = Buffer.concat([Buffer.from('4350423102020300 10f70012'.replace(' ', ''), 'hex'), Buffer.from(name)]);
  const quiet = () => {};
  bt.on('BluetoothEmulation.gattOperationReceived', e => { ops.push(e.type); bt.send('BluetoothEmulation.simulateGATTOperationResponse', { address, type: e.type, code: 0 }).catch(quiet); });
  bt.on('BluetoothEmulation.characteristicOperationReceived', e => {
    ops.push(e.type); if (e.type === 'write') { assert.equal(e.writeType, 'write-without-response'); frames.push(Buffer.from(e.data, 'base64')); }
    bt.send('BluetoothEmulation.simulateCharacteristicOperationResponse', { characteristicId: e.characteristicId, type: e.type, code: 0, ...(e.type === 'read' ? { data: info.toString('base64') } : {}) }).catch(quiet);
  });
  bt.on('BluetoothEmulation.descriptorOperationReceived', e => bt.send('BluetoothEmulation.simulateDescriptorOperationResponse', { descriptorId: e.descriptorId, type: e.type, code: 0 }).catch(quiet));
  let chosen = false; await dev.send('DeviceAccess.enable');
  dev.on('DeviceAccess.deviceRequestPrompted', e => { if (e.devices.length && !chosen) { chosen = true; dev.send('DeviceAccess.selectPrompt', { id: e.id, deviceId: e.devices[0].id }); } });
  await page.goto(`chrome-extension://${new URL(sw.url()).host}/index.html`);
  await page.getByRole('button', { name: 'Connect by Bluetooth' }).click();
  await page.locator('input.code').waitFor({ timeout: 15000 }).catch(async e => { console.log(ops, await page.locator('.error').allInnerTexts()); throw e; });
  assert.equal(frames[0].toString('hex'), '0200000000' + Buffer.from(Uint32Array.of(300064).buffer).toString('hex'));
  await page.locator('input.code').fill('123456'); await page.getByRole('button', { name: 'Continue' }).click();
  await page.waitForTimeout(1500);
  const hello = Buffer.concat(frames.slice(1).map((f, i) => { assert.equal(f[0], 1); assert.equal(f.readUInt16LE(1), i); assert(f.length <= 20); return f.subarray(3); }));
  assert.equal(hello[0], 1); assert.equal(hello.length, 5 + hello.readUInt32LE(1)); assert.match(hello.toString('latin1'), /ColdPunk Wallet \d/);
  console.log('ALL OK', ops.join(' '));
} finally { await ctx.close(); fs.rmSync(prof, { recursive: true, force: true }); }
