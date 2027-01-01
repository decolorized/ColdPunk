import qrcode from 'qrcode-generator';
import { t, has, setLang, locale } from './i18n.js';
import { Device, STATE } from './link.js';
import { newPairing } from './ble.js';
import { VERSION, allowHost, dropRates, isExtension, isPhoneApple, onScreen, screenHeld, keepAwake, keepData, onSite, readConf, showOther, writeConf } from './platform.js';
import cn from '../native/cn.wasm';
import { Vault } from './vault.js';
import { Engine, NODES, checkNode, heightAt, timeOf, LOOK } from './engine.js';
import { initNative, toHex } from './monerofile.js';
import { decode, parseUri } from './address.js';
import { change, punk } from './punk.js';
import { Decoder, encode } from './ur.js';
import { readPicture, watch } from './scan.js';
import { format, parse } from './amount.js';
import { Rates, fromUsd, toUsd } from './rates.js';
import { current, failed, remember, step, steps } from './progress.js';
import * as tabs from './tabs.js';
import { ed25519 } from '@noble/curves/ed25519.js';

const NET = ['mainnet', 'testnet', 'stagenet'];
const root = document.getElementById('app');
const device = new Device();
const conf = { language: 'en', lockMin: 15, node: {}, link: 'hid' };
const setConf = o => { Object.assign(conf, o); return writeConf(conf); };
// Dollars next to XMR, only if the user has turned them on and the coins are real.
const rates = new Rates(), usdOn = () => !!conf.usd && !wallet?.meta.network;
const dollars = v => new Intl.NumberFormat(locale(), { style: 'currency', currency: 'USD', currencyDisplay: 'narrowSymbol' }).format(v);
const usd = (amount, price = rates.now()) => usdOn() && price ? '≈ ' + dollars(toUsd(amount, price)) : '';
const askRates = force => usdOn() ? rates.refresh(force).catch(e => console.warn('rates:', e.message)) : undefined;
rates.addEventListener('changed', () => { if (engine && page === 'home') redraw(); });
const err = code => Object.assign(new Error(code), { code });

let vault, wallet, engine, data, pairing = newPairing(), sync = { state: 'idle' }, page = 'home', upgrade = false;

// ---- small DOM helper; text only ever goes in as text
function h(tag, props = {}, ...kids) {
  const [name, ...cls] = tag.split('.'), e = document.createElement(name);
  if (cls.length) e.className = cls.join(' ');
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, '');
    else if (v !== false && v != null) k === 'value' ? e.value = v : e.setAttribute(k, v);
  }
  e.append(...kids.flat().filter(x => x != null && x !== false));
  return e;
}
const show = (...kids) => { root.replaceChildren(...kids.flat().filter(Boolean)); scrollTo(0, 0); };
const explain = e => {
  console.warn(e);
  const code = e?.code === 'declined' && /different wallet/i.test(e.message) ? 'deviceWallet' : e?.code && has('e_' + e.code) ? e.code : 'unknown';
  // What the device or the node said itself, for the cases that need it.
  const more = { declined: e.message !== code && e.message, refused: e.device && e.message, submit: e.detail, prepare: e.detail, unknown: e?.message }[code];
  return t('e_' + code) + (more ? ' ' + more : '') + (e?.rounds ? ' ' + t('kiKept', ...e.rounds) : '');
};
// Shows the steps of a long work while they run: those that are done, the one
// that is going on, its time and, where it is known, its part. idle(yes) tells
// when there is none, for a window in which the person acts in between.
function busyView(idle) {
  const el = h('div.doing', { role: 'status' }), done = [], secs = ms => (ms / 1000).toLocaleString(locale(), { maximumFractionDigits: ms < 9500 ? 1 : 0 });
  let at = null, line, bar, time;
  const label = c => t('do_' + c.name, c.count.toLocaleString(locale()));
  const tick = () => {
    if (!at) return;
    const ms = Date.now() - at.since, share = at.part ?? (at.usual > 1500 ? Math.min(.96, ms / at.usual) : null);
    bar.hidden = share == null; bar.value = share ?? 0; line.hidden = !bar.hidden;
    time.textContent = at.part != null ? t('percent', Math.floor(at.part * 100)) : ms < 1500 ? '' : t('elapsed', secs(ms)) + (at.usual > 1500 ? ' ' + t(ms > at.usual * 1.3 ? 'slower' : 'usually', secs(at.usual)) : '') + (at.name === 'addresses' && ms > 20000 && opening ? ' ' + t('fewer') : '');
  };
  const draw = () => {
    if (at?.ms > 1000) done.push(h('p.done', {}, label(at) + ' · ' + t('seconds', secs(at.ms))));
    at = current(); line = h('div.pulse'); bar = h('progress', { max: 1, hidden: true }); time = h('small');
    el.replaceChildren(...done, ...(at ? [h('p', {}, label(at) + '…'), line, bar, time] : [])); el.hidden = !at; idle?.(!at); tick();
  };
  const timer = setInterval(tick, 250); steps.addEventListener('step', draw); draw();
  return { el, end() { clearInterval(timer); steps.removeEventListener('step', draw); el.remove(); } };
}
// A form or button action: shows its error next to it and cannot run twice.
let running = 0;
function action(f) {
  return async ev => {
    ev?.preventDefault();
    const box = ev.currentTarget, scope = box.closest('.card, form') ?? root, btns = [...scope.querySelectorAll('button')].filter(b => !b.disabled);
    scope.querySelectorAll(':scope > .error').forEach(x => x.remove());
    btns.forEach(b => b.disabled = true);
    let view; const soon = setTimeout(() => { if (scope.isConnected) { view = busyView(); scope.append(view.el); } }, 300);
    running++;
    try { await f(box); }
    catch (e) { if (scope.isConnected) scope.append(h('p.error', { role: 'alert' }, explain(e))); else toast(explain(e), true); }
    finally { running--; clearTimeout(soon); view?.end(); btns.forEach(b => b.disabled = false); }
  };
}
const button = (label, f, cls = '') => h('button' + cls, { type: 'button', onclick: action(f) }, label);
const field = (label, input, hint) => h('label.field', {}, h('span', {}, label), input, hint && h('small', {}, hint));
let toastTimer;
function toast(text, bad) {
  document.querySelector('.toast')?.remove();
  const e = h('div.toast' + (bad ? '.bad' : ''), { role: 'status' }, text);
  document.body.append(e); clearTimeout(toastTimer); toastTimer = setTimeout(() => e.remove(), bad ? 9000 : 4000);
}
const copy = text => button(t('copy'), async () => { await navigator.clipboard.writeText(text); toast(t('copied')); }, '.quiet');
// The first and last characters stand out: they are what people compare.
const addr = a => h('span.addr', {}, h('b', {}, a.slice(0, 8)), a.slice(8, -8), h('b', {}, a.slice(-8)));
// In the head of the start, lock, main and settings pages: the flasher of the site and the
// address of the project. It is nobody's wallet address, so it says what it is for
// and never stands next to an address of the user. A new tab: the wallet stays open.
const DONATE = '86GxG9Rgd4X5CgKHC5nhdTiR74Tz8w7Ks9gnjqMUgepnb3j2LTATUUVXtxV9aBGJcp7NwAXxHX3HZTtZUivAkWXGUvWz5oL';
// A click on it fills in the form to send; the amount is the person's, and the
// device and this page ask as for any payment. With no wallet open it only copies.
async function donate() {
  const d = data, a = engine && account();
  if (!engine || wallet.meta.network) { await navigator.clipboard.writeText(DONATE); return toast(t(engine ? 'donateNet' : 'donateOpen')); }
  if (!d || upgrade) return toast(t('donateWait'));
  if (d.unsynced) return toast(t('donateSync'));
  if (!a.unlocked) return toast(t('donateNone'));
  go('send', { address: DONATE }); scrollTo(0, 0);
}
function top() {
  const key = copy(DONATE); key.setAttribute('aria-label', t('donateCopy'));
  return h('div.top', {}, h('span', {}, t('donate')), h('button.give', { type: 'button', title: t('donateGo'), onclick: action(donate) }, addr(DONATE)), key,
    h('a', { href: onSite ? '../flash/' : 'https://monerocoldwallet.diy/flash/', target: '_blank', rel: 'noopener noreferrer' }, t('flash')));
}
function pickFile() {
  return new Promise((ok, no) => {
    const i = h('input', { type: 'file' });
    i.onchange = async () => { const f = i.files[0]; !f ? no(err('noData')) : f.size > 4 << 20 ? no(err('tooBig')) : ok(new Uint8Array(await f.arrayBuffer())); };
    i.click();
  });
}
function saveFile(name, bytes) {
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
  h('a', { href: url, download: name }).click(); setTimeout(() => URL.revokeObjectURL(url), 60000);
}
const stamp = () => Math.floor(Date.now() / 1000);

// ---- device
async function connected(kind = conf.link) {
  let info;
  if (device.connected && device.kind === kind) info = await device.info().catch(() => null);
  if (!info) {
    // Connecting by radio takes seconds: nothing else may be started meanwhile.
    const wait = kind === 'ble' && h('dialog', {}, h('h2', {}, t('bleWait')), h('div.pulse'), h('p', {}, t('bleHint')));
    if (wait) { wait.addEventListener('cancel', e => e.preventDefault()); document.body.append(wait); wait.showModal(); }
    try { info = await device.connect(kind, true, { askCode, pairing, savePairing, onPairing: k => { offered = k === 'offer'; if (k !== 'offer') toast(t(k === 'done' ? 'pairDone' : 'pairForgotten')); } }); }
    catch (e) { if (e.code === 'bleOff') bleOff(); throw e; } finally { wait && wait.remove(); }
  }
  if (kind !== conf.link) await setConf({ link: kind });
  if (wallet && page !== 'add' && info.network !== wallet.meta.network) throw err('network');
  if (info.state !== STATE.WALLET && info.state !== STATE.BUSY) throw err('notOpen');
  return info;
}
// The key of this computer and of the devices that remember it live in the
// sealed vault; before there is one, in memory.
// Brave has Bluetooth switched off for every page and extension. Its settings
// page cannot be opened from here, only copied.
const FLAG = 'brave://flags/#brave-web-bluetooth-api';
function bleOff() {
  const d = h('dialog', {}, h('h2', {}, t('bleOffTitle')), h('p', {}, t('bleOffText')), h('ol', {}, h('li', {}, t('bleOff1'), h('span.addr', {}, FLAG), copy(FLAG)), h('li', {}, t('bleOff2')), h('li', {}, t('bleOff3'))),
    h('div.row', {}, h('button.main', { type: 'button', onclick: () => d.remove() }, t('close'))));
  d.addEventListener('cancel', () => d.remove());
  document.body.append(d); d.showModal();
}
const savePairing = async () => { await vault?.save({ pair: pairing }); };
function askCode(attempt, name, signal) {
  return new Promise(ok => {
    const end = v => { d.remove(); ok(v); };
    const i = h('input.code', { type: 'text', inputmode: 'numeric', autocomplete: 'off', maxlength: 9, 'aria-label': t('code') });
    const d = h('dialog', {}, h('form', { onsubmit: e => { e.preventDefault(); const c = i.value.replace(/\D/g, ''); if (c.length === 6) end(c); } },
      h('h2', {}, t('code')), attempt > 0 && h('p.error', {}, t('codeAgain', attempt + 1)), h('p', {}, t('codeText', name)), i,
      h('div.row', {}, h('button.main', { type: 'submit' }, t('next')), h('button.quiet', { type: 'button', onclick: () => end(null) }, t('cancel')))));
    d.addEventListener('cancel', () => end(null));
    signal.addEventListener('abort', () => end(null));
    document.body.append(d); d.showModal(); i.focus();
  });
}
// How the device is connected: the buttons name it, Settings change it.
const KINDS = { hid: 'usb', serial: 'com', ble: 'ble' };
const HAS = { hid: !!navigator.hid, serial: !!navigator.serial, ble: !!navigator.bluetooth }, hasBle = HAS.ble;
let offered = false;                                 // the device shows “Remember this PC” now
const bleHint = () => conf.link === 'ble' && (!device.connected || offered) && h('p.dim', {}, t(device.connected ? 'pairOffer' : 'bleHint'));
// Which way the next request goes: shown and changed right where it is sent.
function linkChoice() {
  const s = h('select', { 'aria-label': t('link'), onchange: async () => { await device.disconnect(); await setConf({ link: s.value }); box.replaceWith(linkChoice()); } }, linkOptions());
  s.value = conf.link;
  const box = h('div.via', {}, bluefy() || [field(t('link'), s), bleHint()]);
  return box;
}
// Bluetooth on an iPhone: only in Bluefy, a browser of its own with its own data.
// Its own link opens a page in it at once. Bluefy does not describe the link,
// other projects use it. A file has no address, so it opens the site's page.
const bluefy = () => {
  if (!isPhoneApple || HAS.ble) return false;
  const here = onSite ? location.origin + location.pathname : 'https://monerocoldwallet.diy/wallet/', hint = h('p', { role: 'status' });
  return h('div.bluefy', {}, h('p', {}, t('bluefyText')),
  h('div.row', {}, h('a.button', { href: 'bluefy://open?url=' + encodeURIComponent(here), onclick: () => setTimeout(() => { if (!document.hidden) hint.textContent = t('bluefyMissing'); }, 2500) }, t('bluefyOpen')),
    h('a.button.other', { href: 'https://apps.apple.com/app/id1492822055', target: '_blank', rel: 'noopener noreferrer' }, t('bluefyGet')),
    button(t('bluefyCopy'), async () => { await navigator.clipboard.writeText(here); toast(t('copied')); })), hint,
  h('p.dim', {}, t('bluefyNote')));
};
const linkOptions = () => Object.entries(KINDS).filter(([k]) => HAS[k]).map(([k, n]) => h('option', { value: k }, t('link_' + n)));
// A window over the page while the person answers on the device.
async function onDevice(body, f) {
  const ctl = new AbortController(), line = h('small', {});
  // Until the file is at the device there is nothing to confirm there yet.
  const title = h('h2'), pulse = h('div.pulse'), view = busyView(idle => { title.textContent = t(idle ? 'confirmDevice' : 'getReady'); pulse.hidden = body.hidden = line.hidden = !idle; });
  const d = h('dialog', {}, title, view.el, pulse, body, line,
    h('button.quiet', { type: 'button', onclick: () => ctl.abort() }, t('cancel')));
  d.addEventListener('cancel', e => { e.preventDefault(); ctl.abort(); });
  const log = e => { if (e.detail.level === 0) line.textContent = e.detail.line.replace(/^\[[^\]]*\]\s*/, ''); };
  device.addEventListener('log', log);
  document.body.append(d); d.showModal();
  const hint = h('p.warn', { role: 'status', hidden: true }); body.after(hint);
  const onState = s => { hint.hidden = s === 'confirm'; hint.textContent = hint.hidden ? '' : t(s === 'earlier' ? 'devEarlier' : 'devWaiting') + ' ' + t(device.kind === 'ble' ? 'devWaitBle' : 'devWaitUsb'); };
  try { return await f({ signal: ctl.signal, onState }); } finally { device.removeEventListener('log', log); view.end(); d.remove(); }
}
function ask(text, yes, no) {
  return new Promise(ok => {
    const end = v => { d.remove(); ok(v); };
    const d = h('dialog', {}, h('p', {}, text), h('div.row', {}, h('button.danger', { type: 'button', onclick: () => end(true) }, yes), h('button.quiet', { type: 'button', onclick: () => end(false) }, no ?? t('cancel'))));
    d.addEventListener('cancel', () => end(false));
    document.body.append(d); d.showModal();
  });
}

// ---- QR codes
// A window with the camera. take(text, say) gets every code: it returns what
// the window was opened for, nothing to go on, or throws what is wrong.
function scan(hint, take) {
  return new Promise(ok => {
    let cam, ended = false;
    const video = h('video', { muted: true, playsinline: true }), line = h('p', { role: 'status' }, hint), bad = h('p.error', { role: 'alert', hidden: true }), bar = h('progress', { max: 1, hidden: true });
    const pick = h('select', { 'aria-label': t('camera'), hidden: true, onchange: async () => { cam?.stop(); await setConf({ camera: pick.value }); start(); } });
    const wrong = e => { bad.hidden = !e; bad.textContent = e ? explain(e) : ''; };
    const end = v => { ended = true; cam?.stop(); d.remove(); ok(v); };
    const say = (text, part) => { if (text) line.textContent = text; bar.hidden = part == null; bar.value = part ?? 0; };
    let seen; const found = text => { if (ended || text === seen) return; seen = text; try { const v = take(text, say); wrong(); if (v !== undefined) end(v); } catch (e) { wrong(e); } };
    async function start() {
      try {
        cam = await watch(video, conf.camera, found);
        pick.replaceChildren(...cam.cameras.map((c, i) => h('option', { value: c.deviceId }, c.label || `${t('camera')} ${i + 1}`)));
        pick.hidden = cam.cameras.length < 2; pick.value = cam.id;
        if (ended) cam.stop();
      } catch (e) { video.hidden = true; wrong(e); }
    }
    const d = h('dialog.scan', {}, h('h2', {}, t('scanQr')), line, video, bar, bad, pick, h('div.row', {},
      h('button', { type: 'button', onclick: async () => { const f = await pickImage(), s = f && await readPicture(f); s ? found(s) : f && wrong(err('noQr')); } }, t('scanPicture')),
      h('button.quiet', { type: 'button', onclick: () => end() }, t('cancel'))));
    d.addEventListener('cancel', () => end());
    document.body.append(d); d.showModal(); start();
  });
}
const pickImage = () => new Promise(ok => { const i = h('input', { type: 'file', accept: 'image/*' }); i.onchange = () => ok(i.files[0]); i.click(); });
const scanButton = f => button(t('scanQr'), f, '.scan-go');
// The address and the view key from the screen of the device: both in one code
// (0.3.74, the one Feather reads too, with the creation block) or in any order.
const scanKeys = () => {
  const got = {};
  return scan(t('scanAddress'), (text, say) => {
    const s = text.trim();
    if (s[0] === '{') {
      let j; try { j = JSON.parse(s); } catch { throw err('scanKeys'); }
      const w = { address: j.primaryAddress, viewKey: String(j.privateViewKey).toLowerCase(), restoreHeight: Number.isSafeInteger(j.restoreHeight) && j.restoreHeight > 0 ? j.restoreHeight : 0, name: typeof j.walletName === 'string' ? j.walletName.slice(0, 64) : undefined };
      if (decode(w.address)?.kind !== 'standard' || !/^[0-9a-f]{64}$/.test(w.viewKey)) throw err('scanKeys');
      w.network = checkKeys(w); return w;
    }
    const a = parseUri(s)?.address;
    if (/^[0-9a-f]{64}$/i.test(s)) got.viewKey = s.toLowerCase(); else if (decode(a)?.kind === 'standard') got.address = a; else throw err('scanKeys');
    if (got.viewKey && got.address) { try { checkKeys(got); } catch (e) { delete got.viewKey; throw e; } return got; }
    say(t(got.address ? 'scanViewKey' : 'scanAddress2'));
  });
};
// A file to the camera of the device and its answer back through ours.
function showFile(type, file) {
  return new Promise(ok => {
    const codes = encode(type, file), box = h('div', {}), line = h('small', {});
    const draw = () => { const c = codes.next().value; box.replaceChildren(qr(c.text)); line.textContent = t('qrPart', c.part, c.of); };
    const timer = setInterval(() => d.isConnected ? draw() : clearInterval(timer), 200), end = v => { clearInterval(timer); d.remove(); ok(v); };
    const d = h('dialog.scan', {}, h('h2', {}, t('qrShow')), h('p', {}, t('qrShowText')), box, line,
      h('div.row', {}, h('button.main', { type: 'button', onclick: () => end(true) }, t('qrAnswer')), h('button.quiet', { type: 'button', onclick: () => end(false) }, t('cancel'))));
    d.addEventListener('cancel', () => end(false));
    draw(); document.body.append(d); d.showModal();
  });
}
async function byQr(type, file, answer) {
  if (!await showFile('xmr-' + type, file)) return;
  const code = new Decoder();
  return scan(t('qrAnswerText'), (text, say) => {
    if (!code.add(text) || code.type !== 'xmr-' + answer) throw err('qrOther');
    if (code.file) return code.file;
    say(null, code.progress);
  });
}

// ---- first start
function checkKeys({ address, viewKey, network }) {
  const a = decode(address);
  if (!a || a.kind !== 'standard' || (network != null && a.network !== network)) throw err('address');
  if (!/^[0-9a-f]{64}$/.test(viewKey)) throw err('viewKey');
  const n = BigInt('0x' + viewKey.match(/../g).reverse().join(''));
  if (n === 0n || n >= ed25519.Point.Fn.ORDER || toHex(ed25519.Point.BASE.multiply(n).toBytes()) !== a.view) throw err('viewKey');
  return a.network;
}
function langSwitch() {
  return h('button.quiet.lang', { type: 'button', onclick: async () => { setLang(locale() === 'ru' ? 'en' : 'ru'); await setConf({ language: locale() }); route(); } }, locale() === 'ru' ? 'English' : 'Русский');
}
const brand = (...right) => h('header', {}, h('img', { src: punk(), alt: '', width: 32, height: 32 }), h('strong', {}, 'ColdPunk Wallet'), h('span.grow'), ...right);

// Also adds one more wallet to an open vault: the others stay as they are.
function welcome() {
  if (vault) page = 'add';
  const via = kind => async () => {
    await connected(kind);
    const j = await onDevice(h('p', {}, t('confirmView')), o => device.requestViewOnly(o));
    await setup({ address: j.address, viewKey: j.view_key, restoreHeight: j.restore_height || 0, network: NET.indexOf(j.network), name: j.wallet });
  };
  show(vault ? nav() : brand(langSwitch()), top(), h('main', {}, vault && backHome(),
    h('h1', {}, vault ? t('addWallet') : 'ColdPunk Wallet'), h('p.lead', {}, t(vault ? 'addText' : 'lead')),
    !Object.values(HAS).some(Boolean) ? h('section.card', {}, bluefy() || h('p', {}, t('noDevices'))) : h('section.card', {}, h('ol', {}, h('li', {}, t(HAS.hid || HAS.serial ? 's1' : 's1ble')), h('li', {}, t('s2')), h('li', {}, t('s3'))),
      h('div.row', {}, HAS.hid && button(t('connect'), via('hid'), '.main'), HAS.serial && button(t('connectSerial'), via('serial')), hasBle && button(t('connectBle'), via('ble'), HAS.hid ? '' : '.main')),
      hasBle && h('p.dim', {}, t('bleHint'))),
    h('details', {}, h('summary', {}, t('noUsb')), h('section.card', {}, h('p', {}, t('sdHint')), h('div.row', {},
      button(t('pickFile'), async () => {
        const s = new TextDecoder().decode(await pickFile());
        const address = s.match(/\b[1-9A-HJ-NP-Za-km-z]{95}\b/)?.[0], viewKey = s.match(/\b[0-9a-f]{64}\b/)?.[0];
        if (!address || !viewKey) throw err('noData');
        await setup({ address, viewKey, restoreHeight: Number(s.match(/height\D{0,12}(\d+)/i)?.[1] || 0), name: s.match(/^Wallet:\s*(.+?)\s*$/m)?.[1] });
      }), button(t('manual'), async () => setup({ address: '', viewKey: '', restoreHeight: 0, manual: true }))),
      h('p', {}, t('scanHint')), scanButton(async () => { const w = await scanKeys(); if (w) await setup({ restoreHeight: 0, ...w }); }))),
    // Whoever serves a page can change it: a copy of one's own depends on nobody.
    onSite && !vault && h('p.dim.site', {}, t('siteText') + ' ', h('a', { href: 'ColdPunk-Wallet.zip', download: '' }, t('siteGet')))));
}

function nodePicker(network, current) {
  const list = NODES[network], other = current && !list.includes(current);
  const url = h('input', { type: 'text', placeholder: 'https://', value: other ? current : '', spellcheck: 'false', hidden: !other, 'aria-label': t('customNode') });
  const sel = h('select', { onchange: () => { url.hidden = sel.value !== ''; } }, list.map(u => h('option', { value: u }, new URL(u).host)), h('option', { value: '' }, t('customNode')));
  sel.value = other ? '' : current ?? list[0];
  return {
    el: h('div', {}, field(t('node'), sel, t('nodeHint') + (isExtension ? '' : ' ' + t('nodeCors'))), url),
    // Must run straight from the click: Chrome asks for access to a new host.
    async take() {
      const v = sel.value || url.value.trim().replace(/\/+$/, '');
      let u; try { u = new URL(v); } catch { throw err('nodeUrl'); }
      if (!/^https?:$/.test(u.protocol) || u.username) throw err('nodeUrl');
      if (!await allowHost(u)) throw err('permission');
      return u.origin + u.pathname.replace(/\/+$/, '');
    },
  };
}
// Where a scan begins: a block, or the day the wallet was created.
const month = h => new Date(timeOf(h)).toLocaleDateString(locale(), { year: 'numeric', month: 'long' });
const blockDay = (h, network) => h.toLocaleString(locale()) + (network ? '' : ' (' + month(h) + ')');
function startPicker(height, network) {
  // The days of this computer, not of Greenwich. Monero began on 2014-04-18.
  const now = new Date(), today = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map(n => String(n).padStart(2, '0')).join('-');
  const about = h('p.dim', { role: 'status' }), tell = () => { const n = Math.floor(+ht.value); about.textContent = !network && n > 0 && !day.value && timeOf(n) < Date.now() + 864e5 ? t('heightDay', month(n)) : ''; };
  const ht = h('input', { type: 'number', min: 0, value: height, oninput: () => tell() });
  const day = h('input', { type: 'date', min: '2014-04-18', max: today, oninput: () => { ht.disabled = !!day.value; tell(); } });
  tell();
  return {
    el: [field(t('height'), ht, t('heightHint')), about, field(t('day'), day, t('dayHint'))],
    // A day early: the date may come from another time zone.
    async take(node, network) {
      if (!day.value && !day.validity.badInput) return Math.max(0, Math.floor(+ht.value || 0));
      if (!day.reportValidity()) throw err('day');
      const { height } = await checkNode(node, network);
      return heightAt(node, Date.parse(day.value + 'T00:00') / 1000 - 86400, height);
    },
  };
}
// How many accounts and addresses a scan looks at.
function lookPicker(look = LOOK) {
  const count = v => h('input', { type: 'number', min: 1, max: LOOK.max, step: 1, required: true, value: v }), a = count(look.accounts), s = count(look.subaddresses);
  return {
    el: h('div', {}, h('div.pair', {}, field(t('lookAcc'), a), field(t('lookSub'), s)), h('small', {}, t('lookHint', LOOK.accounts, LOOK.subaddresses, LOOK.max.toLocaleString(locale())) + (isPhoneApple ? ' ' + t('lookPhone') : ''))),
    take() {
      const look = { accounts: +a.value, subaddresses: +s.value };
      if (!Object.values(look).every(n => Number.isInteger(n) && n > 0) || look.accounts * look.subaddresses > LOOK.max) throw err('look');
      return look;
    },
  };
}
// The price is asked for only after a yes, here or in Settings.
function usdSwitch(onchange) {
  const box = h('input', { type: 'checkbox', checked: !!conf.usd, onchange });
  return { box, el: h('label.check', {}, box, h('span', {}, t('usd'), h('small', {}, t('usdHint')))) };
}
const pwInput = auto => h('input', { type: 'password', autocomplete: auto, required: true });
function newPassword(a, b) { if (a.value.length < 8) throw err('short'); if (a.value !== b.value) throw err('mismatch'); return a.value; }

async function setup(w) {
  const a = h('textarea', { rows: 3, spellcheck: 'false' }), k = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false' });
  if (!w.manual) w.network = checkKeys(w);
  const old = vault?.find(w.address);
  if (old) { await switchTo(old); return newStart(w.restoreHeight, 'haveWallet'); }
  const p1 = pwInput('new-password'), p2 = pwInput('new-password'), from = startPicker(w.restoreHeight, w.network), many = lookPicker();
  const node = nodePicker(w.network ?? 0, conf.node[w.network ?? 0]);
  const nm = h('input', { type: 'text', maxlength: 40, value: w.name ?? '' }), money = usdSwitch();
  show(vault ? nav() : brand(langSwitch()), h('main', {}, h('h1', {}, t(vault ? 'addWallet' : 'setupTitle')), h('form.card', { onsubmit: action(async () => {
    if (w.manual) { w.address = a.value.trim(); w.viewKey = k.value.trim().toLowerCase(); w.network = checkKeys(w); }
    if (vault?.find(w.address)) throw err('haveWallet');
    const pw = !vault && newPassword(p1, p2), look = many.take(), url = await node.take();
    const restoreHeight = await timed('node', async () => { await checkNode(url, w.network); return from.take(url, w.network); });
    keepData();
    const v = vault ?? await timed('password', () => Vault.create(pw));
    await closeWallet();
    wallet = await v.add({ address: w.address, viewKey: w.viewKey, network: w.network, name: nm.value.trim(), restoreHeight, look, filePassword: toHex(crypto.getRandomValues(new Uint8Array(32))), notes: {} });
    if (!vault) { vault = v; await savePairing(); }
    await setConf({ node: { ...conf.node, [w.network]: url }, usd: money.box.checked });
    await start();
  }) },
    w.manual ? [field(t('address'), a), field(t('viewKey'), k)] : [h('p', {}, t('setupCheck')), addr(w.address), bleHint()],
    field(t('walletName'), nm), !vault && [h('p', {}, t('setupText')), field(t('password'), p1), field(t('password2'), p2)], from.el, h('details', {}, h('summary', {}, t('look')), many.el), node.el, money.el,
    h('div.row', {}, h('button.main', { type: 'submit' }, t('create')), h('button.quiet', { type: 'button', onclick: welcome }, t('back'))))));
}

// A step that is one call.
async function timed(name, f) { step(name); try { const r = await f(); step(null); return r; } catch (e) { failed(); throw e; } }
function unlock() {
  const p = pwInput('current-password');
  show(brand(langSwitch()), top(), h('main', {}, h('form.card.narrow', { onsubmit: action(async () => { vault = await timed('password', () => Vault.open(p.value)); await openCurrent(); }) },
    h('h1', {}, t('open')), h('div', { id: 'behind', role: 'status' }), field(t('password'), p), h('button.main', { type: 'submit' }, t('unlock')),
    h('details', {}, h('summary', {}, t('forgot')), h('p', {}, t('forgotText')), button(t('erase'), async () => { if (await ask(t('forgotText'), t('erase'))) { const k = kept; kept = null; await k?.engine.close(); await k?.vault.busy; await Vault.erase(); scanLine(); welcome(); } }, '.danger')))));
  scanLine(); p.focus();
}

// ---- a scan behind the lock
// A lock closes the wallet, but a scan that is running goes on: it would lose
// what came after the last save. Then its keys stay in memory until it ends.
let kept = null, leaving = Promise.resolve();
async function scanOn(k) {
  while (kept === k) {
    try { await k.engine.sync(); break; } catch { scanLine(); await new Promise(r => setTimeout(r, 30000)); }
  }
  if (kept !== k) return;
  kept = null; leaving = k.engine.close(); scanLine(); await leaving;
}
// Shows the scan where it can be seen: the page, the lock screen, the tab.
// The screen (the computer for the extension) stays on during every scan that
// takes a while: from its start, as finding the first block is slow too, and for
// ten minutes after the node was lost. Not for the short look at each new block.
let alive = 0;
// A second tab asked for the wallet: the mark helps to find this one.
const MARK = '👉'; let pointed = false, percent = '';
function name(p = percent) { percent = p; document.title = (pointed ? MARK + ' ' : '') + p + 'ColdPunk Wallet'; }
function working() {
  const e = engine ?? kept?.engine, p = e?.progress, lately = Date.now() - alive < 600000;
  if (!e || opening) return opening;
  if (p && p.end - p.start > 30) return true;
  if (!engine) return !!e.syncing || lately;
  return sync.state === 'busy' ? !e.caught || Date.now() - sync.since > 5000 : sync.state === 'bad' && !e.caught && lately;
}
function scanLine() {
  const p = (engine ?? kept?.engine)?.progress, behind = p ? p.end - p.height : 0, long = behind > 1000;
  if (p) alive = Date.now();
  keepAwake(working());
  name(long ? Math.floor(p.pct * 100) + '% · ' : '');
  document.getElementById('behind')?.replaceChildren(...(kept ? [h('p', {}, p ? t('scanning', p.height.toLocaleString(locale()), p.end.toLocaleString(locale())) : t('connecting') + '…'),
    h('progress', { max: 1, value: p ? Math.max(0.002, p.pct) : 0 }), h('small', {}, t('scanLocked'))] : []));
  statusLine();
}

// ---- the open wallet
const currentNode = () => conf.node[wallet.meta.network] ?? NODES[wallet.meta.network][0];
async function start() {
  // A new wallet computes every address it looks at. A phone may need a minute.
  opening = true; scanLine();
  const view = busyView(), e = new Engine(wallet);
  show(brand(), h('main', {}, h('p.lead', {}, t('loading') + '…'), view.el));
  try { await e.open(currentNode()); } catch (x) { failed(); view.end(); await e.close(); await lock(); throw x; } finally { opening = false; }
  engine = e; page = 'home'; touch();
  engine.addEventListener('changed', () => reload());
  engine.addEventListener('progress', scanLine);
  step('history'); askRates(); await reload(); step(null); view.end(); render(); refresh();
}
async function openCurrent() {
  if (vault.pair) pairing = vault.pair;
  // Removed the last wallet and closed the page before adding another one.
  if (!vault.current) { await Vault.erase(); vault = undefined; return welcome(); }
  if (kept) {
    ({ engine, wallet, vault, data } = kept); kept = null; page = 'home'; touch();
    render(); reload(); scanLine(); return refresh();      // the engine answers only when the scan pauses
  }
  await leaving;
  wallet = await vault.wallet(); await start();
}
async function rescan(change) {
  const w = wallet; await closeWallet(); wallet = w; await wallet.setMeta(change); await wallet.dropCache(); await start();
}
// The device names another creation block for a wallet that is already here: it
// has learned it since, or the person has changed it there.
async function newStart(height, same = 'startSame') {
  const mine = engine, was = wallet.meta.restoreHeight || 0, day = n => blockDay(n, wallet.meta.network);
  if (!(height > 0) || height === was) return toast(t(height > 0 ? same : same === 'startSame' ? 'startNone' : same));
  const { height: at, first } = await mine.scanned();
  if (mine !== engine) return;
  if (height > was && first && first < height) return toast(t('startEarlier', day(first), day(height)));
  if (height > was && at >= height) { await wallet.setMeta({ restoreHeight: height }); if (page === 'settings') settings(); return toast(t('startSaved', day(height))); }
  if (await ask(t(height > was ? 'startSkip' : 'startBack', day(height), day(was)), t('startGo'), t('startKeep')) && mine === engine) await rescan({ restoreHeight: height });
}
// The view-only data once more: the only way a device tells its creation block.
async function startFromDevice() {
  await connected();
  const j = await onDevice(h('p', {}, t('confirmView')), o => device.requestViewOnly(o));
  if (j.address !== wallet.meta.address) throw err('deviceWallet');
  await newStart(j.restore_height);
}
async function switchTo(id) {
  if (id === wallet?.id) return go('home');
  // A long scan goes on from here when the wallet is opened again.
  if (engine) await Promise.race([engine.checkpoint().catch(() => {}), new Promise(r => setTimeout(r, 5000))]);
  await closeWallet();
  wallet = await vault.wallet(id); await start();
}
let reloading, opening = false;
function reload() {
  if (!engine) return;
  if (reloading) return reloading;
  const mine = engine, p = reloading = (async () => {
    await new Promise(r => setTimeout(r, 150));
    try { const d = mine === engine && await mine.overview(); if (d && mine === engine) { data = d; if (page === 'home') redraw(); drawWay(); } } catch (e) { console.warn(e); } finally { if (reloading === p) reloading = null; }
  })();
  return p;
}
async function refresh() {
  askRates();
  if (sync.state === 'busy' || !engine) return;
  const mine = engine;
  if (Date.now() - mine.okAt > 600000) mine.caught = false;      // after a break there is a lot to catch up with
  if (!mine.caught) alive = Date.now();
  sync = { state: 'busy', since: Date.now() }; scanLine();
  try {
    const n = await checkNode(currentNode(), wallet.meta.network);
    if (engine !== mine) return;
    upgrade = n.unsupported; await mine.sync();
    await reloading; await reload();                 // one that began earlier may have missed the last block
    if (engine !== mine) return;
    sync = { state: 'ok' }; mine.caught = true; mine.okAt = Date.now();
  } catch (e) { if (engine !== mine) return; sync = { state: 'bad', text: e.code === 'sync' ? t('e_sync') : explain(e) }; }
  scanLine(); if (page === 'home') redraw();
}
// A background update must not close what the user has opened or move the page.
function redraw() {
  const open = [...document.querySelectorAll('details[open][id]')].map(d => d.id), y = scrollY;
  home();
  for (const id of open) document.getElementById(id)?.setAttribute('open', '');
  scrollTo(0, y);
}
// In a background tab only a scan that broke off is tried again.
// More often while a payment is on its way: its stages are on the screen.
let looks = 0;
setInterval(() => { const way = data?.accounts.some(a => a.history.some(onWay)); if (engine && (!document.hidden || sync.state === 'bad') && (++looks % 3 === 0 || (way && !document.hidden))) refresh(); }, 30000);
// A phone may drop a hidden page at any moment, without a word.
document.addEventListener('visibilitychange', () => { const e = engine ?? kept?.engine; if (document.hidden && e?.syncing && Date.now() - (e.savedAt ?? 0) > 10000) e.checkpoint().catch(() => {}); });
addEventListener('online', () => { if (sync.state === 'bad') refresh(); });

// What a page loaded again goes on from.
const savedNote = () => { const n = engine?.reached; return t(n ? 'savedTo' : 'notSaved', n?.toLocaleString(locale())); };
// The node first names all blocks up to the starting one, which says nothing for a while.
const waited = () => { const s = Math.floor((Date.now() - sync.since) / 1000); return s > 5 ? ' ' + t('elapsed', s) : ''; };
setInterval(() => { keepAwake(working()); if (sync.state === 'busy' && page === 'home') statusLine(); }, 1000);
// Back on the page after a while: catch up at once, not at the next look.
document.addEventListener('visibilitychange', () => { if (!document.hidden && engine && (sync.state === 'bad' || Date.now() - engine.okAt > 60000)) refresh(); });
onScreen(() => statusLine());
const screenNote = () => screenHeld() ? t(isPhoneApple ? 'scanPhone' : 'scanPage') : t(isPhoneApple && navigator.wakeLock ? 'scanTap' : 'scanOff');
function statusLine() {
  const e = document.getElementById('status');
  if (!e || !engine) return;
  const p = engine.progress, behind = p && p.end - p.height;
  e.className = 'status ' + sync.state;
  e.replaceChildren(h('span', {}, sync.state === 'busy' ? p && behind > 2 ? t('scanning', p.height.toLocaleString(locale()), p.end.toLocaleString(locale())) : t('connecting') + '…' + waited() : sync.state === 'bad' ? sync.text : t('synced', data?.height.toLocaleString(locale()) ?? '')),
    ...(sync.state === 'busy' ? p && behind > 2 ? [h('progress', { max: 1, value: Math.max(0.002, p.pct) }), p.end - p.start > 1000 && h('small', {}, savedNote()), (behind > 20000 || isPhoneApple) && h('small', {}, (behind > 20000 ? t('scanLong') + ' ' : '') + (isExtension ? '' : screenNote()))].filter(Boolean) : engine.caught ? [] : [engine.reached && h('small', {}, savedNote()), isPhoneApple && h('small', {}, screenNote())].filter(Boolean)
      : [h('button.quiet', { type: 'button', onclick: refresh }, t('refresh'))]));
}

const nav = () => brand(wallet.meta.network ? h('span.tag', {}, t('testnet', NET[wallet.meta.network])) : null,
  h('button.quiet', { type: 'button', onclick: () => go('settings') }, t('settings')), h('button.quiet', { type: 'button', onclick: lock }, t('lock')));
const backHome = () => h('button.quiet.back', { type: 'button', onclick: () => go('home') }, '← ' + t('back'));
const sub = (title, ...kids) => show(nav(), page === 'settings' && top(), h('main', {}, backHome(), h('h1', {}, title), ...kids));
function go(p, form) { unsent = false; if (p !== page) change(); page = p; form ? send(form) : render(); }
const route = () => engine ? render() : Vault.exists().then(x => x ? unlock() : welcome());
function render() { ({ home, receive, send: () => send(), settings, add: welcome })[page](); }

async function verify() {
  await connected();
  const many = h('p', { role: 'status' }, h('b')), onPart = (i, n) => { many.hidden = n < 2; many.firstChild.textContent = t('kiPart', i, n); };
  many.hidden = true;
  const n = await onDevice(h('div', {}, many, h('p', {}, t('confirmKi'))), o => engine.syncKeyImages(device, { ...o, onPart })).catch(e => { if (!e.rounds) throw e; toast(explain(e), true); });      // the page is drawn anew: a line on it would go
  if (n === undefined) return;
  toast(t('kiDone', n));
}
const shortAddr = a => a.slice(0, 6) + '…' + a.slice(-4);
const titleOf = w => w.name || shortAddr(w.address);
function picker() {
  const same = w => vault.list.filter(x => titleOf(x) === titleOf(w)).length > 1;
  const s = h('select.wallets', { 'aria-label': t('wallet'), onchange: async () => {
    s.disabled = true;
    if (s.value) await switchTo(s.value).catch(e => { toast(explain(e), true); }); else welcome();
  } }, vault.list.map(w => h('option', { value: w.id }, titleOf(w) + (same(w) && w.name ? ' · ' + shortAddr(w.address) : ''))), h('option', { value: '' }, '+ ' + t('addWallet')));
  s.value = wallet.id;
  return s;
}
// Money of different accounts is never mixed: one of them is open at a time.
// After a new scan an account may be missing until its first payment is found.
const account = () => data?.accounts.find(a => a.index === wallet.meta.account) ?? data?.accounts[0];
const accName = a => a.index ? t('accN', a.index) : t('accMain');
function accountPicker(d) {
  const s = h('select.wallets', { 'aria-label': t('account'), onchange: async () => {
    s.disabled = true; const view = busyView(); s.after(view.el);
    try { let i = +s.value; if (s.value === 'new') { i = await engine.newAccount(); await reloading; await reload(); } await wallet.setMeta({ account: i }); } catch (e) { toast(explain(e), true); }
    view.end(); if (page === 'home') redraw();
  } }, d.accounts.map(a => h('option', { value: a.index }, accName(a) + ' · ' + (a.unsynced ? '≈ ' : '') + format(a.balance) + ' XMR')), h('option', { value: 'new', disabled: sync.state === 'busy' }, '+ ' + t('newAcc')));
  s.value = account().index;
  return s;
}
const addrName = (index, account) => index || account ? t('addrN', index) : t('mainAddr');
// A comment belongs to the wallet, not to its scan: a new scan keeps it.
async function setNote(hashes, text) {
  const notes = { ...wallet.meta.notes };
  for (const x of hashes) text ? notes[x] = text : delete notes[x];
  await wallet.setMeta({ notes });
}
const NOTE = 200;
function editNote(x) {
  const i = h('input', { type: 'text', maxlength: NOTE, value: wallet.meta.notes?.[x.hash] ?? '', 'aria-label': t('note') });
  const d = h('dialog', {}, h('form.plain', { onsubmit: action(async () => { await setNote([x.hash], i.value.trim()); d.remove(); if (page === 'home') redraw(); }) },
    h('h2', {}, t('note')), i, h('p.dim', {}, t('noteHint')), h('div.row', {}, h('button.main', { type: 'submit' }, t('saveNote')), h('button.quiet', { type: 'button', onclick: () => d.remove() }, t('cancel')))));
  d.addEventListener('cancel', () => d.remove());
  document.body.append(d); d.showModal(); i.focus();
}
// The way of a payment through the network: its stages, and the one it is at
// (stages.length = all behind it). Mined coins wait for 60 blocks, others for 10.
function stagesOf(x) {
  const n = Math.min(x.confirmations, x.need), ready = n >= x.need && (x.out || !x.locked);
  const list = [x.out ? t('stSent') : t('stSeen'), x.out && t('stPool'), x.height ? t('stBlock', x.height.toLocaleString(locale())) : t('stNoBlock'), t('stConfs', x.height ? n : 0, x.need), t(x.out ? 'stDone' : 'stSpend')].filter(Boolean);
  const pool = x.out ? 1 : 0;                                          // the stage at which it waits for a block
  return { list, at: ready && !x.failed ? list.length : x.failed ? pool : x.height ? pool + (n < x.need ? 2 : 3) : x.out && !x.pool ? 0 : pool + 1 };
}
const stages = x => { const { list, at } = stagesOf(x); return h('ol.stages', {}, list.slice(0, x.failed ? at : undefined).map((s, i) => h('li' + (i < at ? '.done' : i === at ? '.now' : ''), i === at ? { 'aria-current': 'step' } : {}, s)), x.failed && h('li.bad', {}, t('failed'))); };
const onWay = x => !x.failed && (!x.height || x.confirmations < x.need);
function payment(x) {
  const note = wallet.meta.notes?.[x.hash];
  const at = x.out ? '' : x.at.map(a => addrName(a.index, account().index)).join(', ');
  const worth = x.time ? usd(x.amount, rates.at(x.time)) : usd(x.amount);
  const wait = x.failed ? t('failed') : !x.height ? t('pending') : onWay(x) ? t('confs', x.confirmations, x.need) : '', { list: way, at: now } = stagesOf(x);
  return h('li', {}, h('details', { id: 'tx' + x.hash }, h('summary', {},
    h('span', {}, x.out ? t('out') : t('in'), x.unsynced && h('span.mark', {}, t('unsynced')),
      h('small', {}, [x.time && new Date(x.time).toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'short' }), at, wait].filter(Boolean).join(' · ')), onWay(x) && h('span.way', { 'aria-hidden': 'true' }, way.map((_, i) => h('i' + (i < now ? '.done' : i === now ? '.now' : '')))), note && h('small.note', {}, note)),
    h('b' + (x.out ? '' : '.plus'), {}, (x.out ? '−' : '+') + format(x.amount), worth && h('small', {}, worth))),
    x.unsynced && h('p.dim', {}, t('unsyncedText')),
    h('p.dim.head', {}, t('stTitle')), stages(x),
    h('dl', {}, ...(x.at.length ? [h('dt', {}, t('at')), h('dd', {}, x.at.map(a => h('div.at', {}, addrName(a.index, account().index) + (x.at.length > 1 ? ' · ' + format(a.amount) + ' XMR' : ''), addr(a.address), copy(a.address))))] : []), ...(x.to.length ? [h('dt', {}, t('to')), h('dd', {}, x.to.map(addr))] : []), ...(x.out ? [h('dt', {}, t('fee')), h('dd', {}, format(x.fee))] : []), h('dt', {}, t('txid')), h('dd', {}, h('span.addr', {}, x.hash), copy(x.hash), h('button.quiet', { type: 'button', onclick: () => editNote(x) }, t(note ? 'editNote' : 'addNote'))))));
}
function home() {
  const d = data, a = account(), list = a?.history ?? [];
  show(nav(), top(), h('main', {},
    upgrade && h('section.card.warn', {}, h('p', {}, t('upgrade'))),
    h('section.hero', {}, h('div.pick', {}, picker(), d && accountPicker(d)),
      h('div.big' + (a?.unsynced ? '.unsure' : ''), {}, a ? (a.unsynced ? '≈ ' : '') + format(a.balance) : '…', h('small', {}, ' XMR')),
      a && usd(a.balance) && h('p.dim.usd', {}, usd(a.balance) + ' · ' + t('usdRate', dollars(rates.now()))),
      a && a.unlocked !== a.balance && h('p.dim', {}, t('available', format(a.unlocked))),
      h('div.row', {}, h('button' + (d?.unsynced ? '' : '.main'), { type: 'button', disabled: !d || upgrade || !!d.unsynced || !a.unlocked, onclick: () => go('send') }, t('send')), h('button', { type: 'button', onclick: () => go('receive') }, t('receive')),
        d?.outputs > 0 && button(t('kiGo'), verify, d.unsynced ? '.main' : '')),
      h('div', { id: 'status' })),
    d?.unsynced > 0 && h('section.card.warn', {}, h('h2', {}, t('kiTitle')), h('p', {}, t('kiText', d.unsynced)), linkChoice(),
      h('details', { id: 'files' }, h('summary', {}, t('kiFiles')), h('p', {}, t('kiF1')), button(t('save'), async () => { const f = await engine.exportParts(), at = stamp(); f.forEach((x, i) => saveFile(`coldpunk_${at}_${f.length > 1 ? `${i + 1}of${f.length}_` : ''}outputs`, x)); if (f.length > 1) toast(t('kiFilesMany', f.length)); }),
        h('p', {}, t('kiF2')), h('p', {}, t('kiF3')), button(t('pickFile'), async () => toast(t('kiDone', await engine.importKeyImageFile(await pickFile()))))),
      h('details', { id: 'codes' }, h('summary', {}, t('kiCodes')), h('p', {}, t('qrNeeds')), button(t('qrStart'), async () => { let n = 0; for (const x of await engine.exportParts()) { const f = await byQr('output', x, 'keyimage'); if (!f) return; n += await engine.importKeyImageFile(f); } toast(t('kiDone', n)); }))),
    h('h2', {}, t('history')),
    // The newest ones, and every one that still needs the device.
    list.length ? h('ul.list', {}, list.filter((x, i) => i < 200 || x.unsynced).map(payment)) : h('p.dim', {}, t('empty'))));
  statusLine();
}

function qr(text) {
  const q = qrcode(0, 'M'); q.addData(text); q.make();
  const n = q.getModuleCount(), m = 4, NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), p = document.createElementNS(NS, 'path');
  let d = ''; for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (q.isDark(y, x)) d += `M${x + m} ${y + m}h1v1h-1z`;
  s.setAttribute('viewBox', `0 0 ${n + 2 * m} ${n + 2 * m}`); s.setAttribute('role', 'img'); s.setAttribute('aria-label', 'QR'); s.setAttribute('class', 'qr'); p.setAttribute('d', d); s.append(p);
  return s;
}
async function receive(pick) {
  const acc = account() ?? { index: 0 }, view = busyView(), slow = setTimeout(() => { if (page === 'receive' && pick == null) sub(t('receive'), view.el); }, 300);
  let list;
  try { list = await engine.addresses(acc.index); }
  catch (e) { if (page === 'receive') sub(t('receive'), h('p.error', { role: 'alert' }, explain(e))); return; }
  finally { clearTimeout(slow); view.end(); }
  const a = list[pick ?? 0] ?? list[0];
  if (page !== 'receive') return;
  const name = x => addrName(x.index, acc.index), sum = x => (acc.unsure?.has(x.index) ? '≈ ' : '') + format(x.balance);
  const line = x => h('li', {}, h('button.line', { type: 'button', onclick: () => receive(list.indexOf(x)) }, h('span', {}, name(x), addr(x.address)), x.balance ? h('b', {}, sum(x)) : ''));
  const full = list.filter(x => x.balance), rest = list.filter(x => !x.balance);
  sub(t('receive'), accLine(acc), h('section.card.recv', {}, qr('monero:' + a.address), h('div', {}, h('h2', {}, name(a)), h('p.dim', {}, a.balance ? t('coinsHere', sum(a)) : t('noCoins')), addr(a.address), h('div.row', {}, copy(a.address),
    button(t('newAddr'), async () => receive(await engine.newAddress(acc.index, '')))))), h('p.dim', {}, t('recvHint')),
    list.length > 1 && [[t('withCoins'), full], [t('without'), rest]].flatMap(([title, l]) => l.length ? [h('h2', {}, title), h('ul.list', {}, l.map(line))] : []));
}

const accLine = a => data?.accounts.length > 1 && h('p.lead', {}, accName(a));

function send(old = {}) {
  const from = data.accounts.find(a => a.index === old.account) ?? account();
  let all = !!old.all;
  const to = h('textarea', { rows: 3, spellcheck: 'false', value: old.address ?? '' });
  // What is typed may be dollars; what is sent is always the XMR shown below it.
  let coins = old.amount ?? null;
  const unit = usdOn() && h('select.unit', { 'aria-label': t('unit'), onchange: () => { put(all ? from.unlocked : coins); } }, h('option', { value: 'xmr' }, 'XMR'), h('option', { value: 'usd' }, '$'));
  const inUsd = () => unit && unit.value === 'usd', under = h('small', { role: 'status' });
  const read = () => { const v = parse(am.value); coins = all ? from.unlocked : v == null ? null : !inUsd() ? v : rates.now() ? fromUsd(v, rates.now()) : null; tell(); };
  const tell = () => { under.textContent = [coins && (inUsd() ? '= ' + format(coins) + ' XMR' : usd(coins)), usdOn() && (rates.now() ? t('usdRate', dollars(rates.now())) : t(rates.busy ? 'usdWait' : 'usdNone')), t('available', format(from.unlocked))].filter(Boolean).join(' · '); };
  const put = v => { const p = rates.now(); if (inUsd() && !p) unit.value = 'xmr'; am.value = v == null ? '' : inUsd() ? toUsd(v, p).toFixed(2) : format(v); coins = v ?? null; tell(); };
  const off = () => { all = false; allB.classList.remove('on'); };
  const am = h('input', { inputmode: 'decimal', autocomplete: 'off', oninput: () => { off(); read(); } });
  const allB = h('button' + (all ? '.on' : ''), { type: 'button', onclick: () => { all = !all; allB.classList.toggle('on', all); put(all ? from.unlocked : null); } }, t('all'));
  const nt = h('input', { type: 'text', maxlength: NOTE, value: old.note ?? '' });
  const pr = h('select', {}, h('option', { value: 1 }, t('slow')), h('option', { value: 2 }, t('normal')), h('option', { value: 3 }, t('fast'))); pr.value = old.priority ?? 1;
  const fill = u => { if (!u) return; to.value = u.address; if (u.amount && !am.value) { if (unit) unit.value = 'xmr'; am.value = u.amount; read(); } if (u.note && !nt.value) nt.value = u.note.slice(0, NOTE); };
  const scanTo = async () => {
    const u = await scan(t('scanTo'), text => { const u = parseUri(text); if (!u || decode(u.address)?.network !== wallet.meta.network) throw err('address'); return u; });
    // The code decides: what was typed for somebody else must not stay.
    if (u) { if (u.amount) { off(); am.value = ''; } if (u.note) nt.value = ''; fill(u); }
  };
  if (unit && old.inUsd && rates.now()) unit.value = 'usd';
  put(all ? from.unlocked : coins);
  // A new price while the form is open: the dollars stay, the XMR follow.
  const priced = () => { if (!under.isConnected) return rates.removeEventListener('changed', priced); inUsd() && !all ? read() : all ? put(from.unlocked) : tell(); };
  sub(t('send'), accLine(from), h('form.card', { onsubmit: action(async () => {
    if (/^\s*monero:/i.test(to.value)) fill(parseUri(to.value));
    const address = to.value.trim();
    if (decode(address)?.network !== wallet.meta.network) throw err('address');
    if (inUsd() && !all && !rates.now()) throw err('rate');
    const amount = coins;
    if (!all && !amount) throw err('amount');
    const form = { account: from.index, address, amount, inUsd: inUsd(), all, priority: +pr.value, note: nt.value.trim() };
    const tx = await engine.prepare({ account: from.index, address, amount, all, priority: +pr.value });
    document.querySelector('.toast')?.remove();
    if (page === 'send') review(tx, form);
  }) }, h('div', {}, field(t('to'), to), scanButton(scanTo)), h('div.amount' + (unit ? '.with' : ''), {}, field(unit ? t('amountIn') : t('amount'), am), unit, allB, under), field(t('speed'), pr), field(t('note'), nt, t('noteHint')), h('button.main', { type: 'submit' }, t('next'))));
  if (usdOn()) { rates.addEventListener('changed', priced); if (Date.now() - rates.time > 60000) askRates(true); tell(); }
}
const details = tx => h('dl', {}, tx.dests.flatMap(d => [h('dt', {}, t('to')), h('dd', {}, addr(d.address)), h('dt', {}, t('amount')), h('dd.sum', {}, format(d.amount), usd(d.amount) && h('small', {}, usd(d.amount)))]), h('dt', {}, t('fee')), h('dd', {}, format(tx.fee)), h('dt', {}, t('total')), h('dd', {}, format(tx.dests.reduce((s, d) => s + d.amount, tx.fee))), tx.note && [h('dt', {}, t('note')), h('dd', {}, tx.note)]);
// The signed file of a whole balance names an integrated address by its keys alone.
const samePlace = (signed, asked) => { const a = decode(signed), b = decode(asked); return signed === asked || (a.kind === 'standard' && b.kind === 'integrated' && a.spend === b.spend && a.view === b.view); };
const sameTx = (a, b) => a.fee === b.fee && a.dests.length === b.dests.length && a.dests.every((d, i) => samePlace(d.address, b.dests[i].address) && d.amount === b.dests[i].amount);

function review(tx, form) {
  tx.note = form.note;
  const sign = async () => {
    await connected();
    const run = discard => onDevice(h('div', {}, h('p', {}, t('confirmTx')), details(tx)), o => engine.sign(device, tx, { ...o, discard }));
    let signed;
    try { signed = await run(false); }
    catch (e) { if (e.code !== 'stale') throw e; if (!await ask(t('staleQ'), t('discard'))) return; signed = await run(true); }
    if (!sameTx(await engine.read(signed), tx)) throw err('otherTx');
    await confirm(signed, tx.note);
  };
  sub(t('review'), accLine(data.accounts.find(a => a.index === form.account) ?? account()), h('section.card', {}, details(tx), h('p', {}, t('confirmTx')), linkChoice(), h('div.row', {}, button(t('sign'), sign, '.main'), h('button.quiet', { type: 'button', onclick: () => send(form) }, t('back'))),
    h('details', {}, h('summary', {}, t('signFiles')), h('p', {}, t('txF1')), button(t('save'), async () => saveFile(`${stamp()}_unsigned_monero_tx`, tx.file)), h('p', {}, t('txF2')), h('p', {}, t('txF3')),
      button(t('pickFile'), async () => confirm(await pickFile(), tx.note))),
    h('details', {}, h('summary', {}, t('signCodes')), h('p', {}, t('qrNeeds')), button(t('qrStart'), async () => {
      const signed = await byQr('txunsigned', tx.file, 'txsigned');
      if (!signed) return;
      if (!sameTx(await engine.read(signed), tx)) throw err('otherTx');
      await confirm(signed, tx.note);
    }))));
}
const saveSigned = signed => button(t('saveSigned'), async () => saveFile(`${stamp()}_signed_monero_tx`, signed));
// The device has signed; nothing is sent until the person agrees here too.
// The address and the amounts come from the signed file itself.
let unsent = false;
async function confirm(signed, note) {
  const tx = { ...await engine.read(signed), note };
  page = 'confirm'; unsent = true;                                    // no way out but the buttons: the signed file is only here
  show(brand(), h('main', {}, h('h1', {}, t('confirmTitle')), h('section.card', {}, details(tx), h('p', {}, t('confirmText')),
    h('div.row', {}, button(t('confirmSend'), () => broadcast(signed, tx), '.main'), saveSigned(signed), h('button.quiet', { type: 'button', onclick: async () => { if (await ask(t('dropText'), t('drop'))) go('home'); } }, t('drop'))))));
}
async function broadcast(signed, tx) {
  page = 'sent'; unsent = true;
  const view = busyView();
  show(nav(), h('main', {}, h('p.lead', {}, t('broadcasting') + '…'), view.el));
  let ids;
  try { ids = await engine.send(signed); }
  catch (e) {
    view.end();
    return sub(t('review'), h('section.card.warn', {}, h('p', {}, explain(e)), h('p', {}, t('signedNotSent')), h('div.row', {}, button(t('retry'), () => broadcast(signed, tx), '.main'), saveSigned(signed))));
  }
  view.end(); unsent = false;
  if (tx.note) await setNote(ids, tx.note).catch(e => toast(explain(e), true));
  sub(t('sent'), h('section.card', {}, h('p', {}, t('sentText')), h('div', { id: 'way', 'data-ids': ids.join(' ') }), details(tx), ids.map(x => h('p', {}, h('small', {}, t('txid')), h('span.addr', {}, x), copy(x)))));
  drawWay();
}
// The stages on the page after sending go on with every look at the node.
function drawWay() {
  const box = document.getElementById('way'); if (!box) return;
  const ids = box.dataset.ids.split(' '), found = data?.accounts.flatMap(a => a.history.filter(x => x.out && ids.includes(x.hash))) ?? [];
  box.replaceChildren(...found.map(stages));
}

// How long the last opening took: a slow phone can be told by these numbers.
const took = () => { const { load, open, first } = engine?.times ?? {}, s = v => (v / 1000).toLocaleString(locale(), { maximumFractionDigits: 1 }); return open == null ? '' : t('took', s(load), s(open)) + (first == null ? '' : t('tookFirst', s(first))); };
function settings() {
  const node = nodePicker(wallet.meta.network, currentNode());
  const lang = h('select', { onchange: async () => { setLang(lang.value); await setConf({ language: lang.value }); render(); } }, h('option', { value: 'en' }, 'English'), h('option', { value: 'ru' }, 'Русский')); lang.value = locale();
  const idle = h('select', { onchange: () => setConf({ lockMin: +idle.value }) }, [5, 15, 30, 60].map(m => h('option', { value: m }, t('minutes', m)))); idle.value = conf.lockMin;
  const link = h('select', { onchange: async () => { await device.disconnect(); await setConf({ link: link.value }); settings(); } }, linkOptions()); link.value = conf.link;
  const o = pwInput('current-password'), p1 = pwInput('new-password'), p2 = pwInput('new-password'), from = startPicker(wallet.meta.restoreHeight, wallet.meta.network), many = lookPicker(wallet.meta.look);
  const nm = h('input', { type: 'text', maxlength: 40, value: wallet.meta.name ?? '' });
  const money = usdSwitch(async () => {
    const on = money.box.checked; await setConf({ usd: on }); state.textContent = '';
    if (!on) { rates.clear(); await dropRates(); return; }
    if (wallet.meta.network) return;
    state.textContent = t('usdWait'); await askRates(true); showRate();
  }), state = h('p.dim', { role: 'status' }), showRate = () => { state.textContent = !usdOn() ? '' : rates.failed ? t('e_rate') : rates.now() ? t('usdRate', dollars(rates.now())) + ' · ' + new Date(rates.time).toLocaleTimeString(locale(), { timeStyle: 'short' }) : ''; };
  showRate();
  sub(t('settings'),
    h('form.card', { onsubmit: action(async () => { await wallet.rename(nm.value.trim()); toast(t('saved')); }) }, field(t('walletName'), nm), addr(wallet.meta.address), h('button', { type: 'submit' }, t('apply'))),
    h('section.card', {}, node.el, button(t('apply'), async () => { const u = await node.take(); await timed('node', () => checkNode(u, wallet.meta.network)); await setConf({ node: { ...conf.node, [wallet.meta.network]: u } }); await engine.setNode(u); toast(t('saved')); refresh(); })),
    h('section.card', {}, bluefy() || [field(t('link'), link), bleHint()],
      conf.link === 'ble' && pairing.devs.length > 0 && button(t('pairForget'), async () => { pairing = newPairing(); await device.disconnect(); await savePairing(); toast(t('pairForgot')); settings(); })),
    h('section.card', {}, field(t('language'), lang), field(t('autolock'), idle)),
    h('section.card', {}, money.el, state),
    h('details.card', {}, h('summary', {}, t('changePw')), h('form', { onsubmit: action(async () => { const p = newPassword(p1, p2); await timed('password', () => vault.changePassword(o.value, p)); toast(t('saved')); if (o.isConnected) settings(); }) }, field(t('oldPw'), o), field(t('newPw'), p1), field(t('password2'), p2), h('button', { type: 'submit' }, t('apply')))),
    h('details.card', {}, h('summary', {}, t('rescan')), h('p', {}, t('rescanHint')), Object.values(HAS).some(Boolean) && h('div', {}, button(t('startDevice'), startFromDevice), h('p.dim', {}, t('startDeviceHint'))), from.el, many.el, button(t('rescan'), async () => {
      const look = many.take(); await rescan({ look, restoreHeight: await from.take(currentNode(), wallet.meta.network) }); })),
    h('details.card', {}, h('summary', {}, t('remove')), h('p', {}, t('removeText')), button(t('removeGo'), async () => {
      if (!await ask(t('removeText'), t('removeGo'))) return;
      const { id } = wallet; await closeWallet(); await vault.remove(id);
      if (vault.current) await openCurrent(); else { await stop(); await Vault.erase(); welcome(); } }, '.danger')),
    h('p.dim', {}, t('version', VERSION), h('small', {}, took())));
}

// An answer the closed engine still owes may never come: nobody waits for it.
async function closeWallet() { const e = engine; reloading = null; engine = data = wallet = undefined; sync = { state: 'idle' }; upgrade = false; await e?.close(); }
async function stop() { const closed = closeWallet(); vault = undefined; pairing = newPairing(); offered = false; await device.disconnect().catch(() => {}); await closed; }
async function lock() {
  unsent = false;
  document.querySelectorAll('dialog').forEach(d => d.remove());
  if (engine?.progress) {
    const k = kept = { engine, wallet, vault, data };
    engine = data = wallet = undefined; sync = { state: 'idle' }; upgrade = false;
    scanOn(k);
  }
  await stop(); unlock();
}
let seen = Date.now();
const touch = () => { seen = Date.now(); };
for (const e of ['pointerdown', 'keydown']) addEventListener(e, touch, true);
setInterval(() => { if (engine && Date.now() - seen > conf.lockMin * 60000 && !document.querySelector('dialog')) lock(); }, 10000);

// ---- a second tab, see src/tabs.js
// Not to be closed from another tab: something is being done, the person is
// answering a question or the only copy of a signed payment is here.
const occupied = () => opening || running > 0 || unsent || !!document.querySelector('dialog');
async function handOver(to) {
  const k = kept, e = engine ?? k?.engine, v = vault ?? k?.vault;
  if (e) await Promise.race([e.checkpoint().catch(() => {}), new Promise(r => setTimeout(r, 5000))]);
  kept = null; await Promise.all([k?.engine.close(), leaving, stop()]); await v?.busy; scanLine();
  tabs.say('leave', to); elsewhere(); tabs.leave();
}
let moving = false;
tabs.listen(async (what, from) => {
  if (!tabs.mine()) return answered(what);
  if (moving) return;
  // Nothing is open behind an untouched lock screen: the new tab may have it.
  const idle = !vault && !kept && !occupied() && !!document.getElementById('behind') && !document.querySelector('input[type=password]').value;
  if (what === 'look' && !idle) { pointed = true; return name(); }
  if (what === 'take' && occupied()) return tabs.say('busy', from);
  if (what !== 'look' && what !== 'take') return;
  moving = true; try { await handOver(from); } finally { moving = false; }
});
const seenHere = () => { if (pointed && !document.hidden) { pointed = false; name(); } };
addEventListener('focus', seenHere); addEventListener('pointerdown', seenHere, true); document.addEventListener('visibilitychange', seenHere);

let answered = () => {};
// The page of a tab without the wallet.
function elsewhere(fresh) {
  const line = h('p', { role: 'status' }), go = h('button.main', { type: 'button', onclick: async () => { go.disabled = true; if (await tabs.hold()) { answered = () => {}; return ready(); } line.textContent = t('otherAsk'); tabs.say('take'); slow = setTimeout(() => { line.textContent = t('otherSilent'); take(); }, 8000); } }, t('otherTake'));
  let slow, taking = false;
  const take = async () => { clearTimeout(slow); if (taking) return; taking = true; await tabs.hold(true); answered = () => {}; await ready(); };
  answered = what => {
    if (what === 'leave') take();
    else if (what === 'busy' && !taking) { clearTimeout(slow); go.disabled = false; line.textContent = t('otherBusy'); }
  };
  show(brand(), h('main', {}, h('p.lead', {}, t('otherTab')), h('section.card', {}, h('p', {}, t('otherFind', MARK)), h('p', {}, t('otherMove')), h('div.row', {}, go), line)));
  if (fresh) tabs.say('look');
}
let begun = false;
async function ready() {
  if (!begun) { await initNative(cn); remember(conf.took, took => setConf({ took }).catch(() => {})); begun = true; }
  Object.assign(conf, await readConf());               // the other tab may have changed it
  setLang(conf.language); page = 'home'; name(); route();
}
if (!isSecureContext) show(brand(), h('main', {}, h('p.lead', {}, t('needHttps')))); else (async () => {
  const held = await tabs.hold();
  Object.assign(conf, await readConf()); if (conf.usd) await rates.load(); setLang(conf.language);
  if (!HAS[conf.link]) conf.link = Object.keys(HAS).find(k => HAS[k]) ?? 'hid';
  if (held) return ready();
  if (!isExtension) return elsewhere(true);
  // No other tab: this one was loaded again and the lock is not free yet.
  if (!await showOther()) { await tabs.hold(true); ready(); }
})();
