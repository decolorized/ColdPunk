// The same files run as a Chrome extension, as a page of a web site and as a
// page opened from a folder (file:). What differs between them is here.
export const isExtension = !!globalThis.chrome?.runtime?.id;
const isFile = globalThis.location?.protocol === 'file:';
export const onSite = /^https?:$/.test(globalThis.location?.protocol);
export const VERSION = typeof __VERSION__ === 'string' ? __VERSION__ : '0';   // from the manifest, see build.mjs

export const readConf = async () => isExtension ? (await chrome.storage.local.get('conf')).conf : JSON.parse(localStorage.getItem('coldpunk-wallet') ?? 'null');
export const writeConf = async conf => { isExtension ? await chrome.storage.local.set({ conf }) : localStorage.setItem('coldpunk-wallet', JSON.stringify(conf)); };
// Prices of past days: public numbers, the same for everybody.
export const readRates = async () => isExtension ? (await chrome.storage.local.get('rates')).rates : JSON.parse(localStorage.getItem('coldpunk-rates') ?? 'null');
export const writeRates = async rates => { isExtension ? await chrome.storage.local.set({ rates }) : localStorage.setItem('coldpunk-rates', JSON.stringify(rates)); };
export const dropRates = () => isExtension ? chrome.storage.local.remove('rates') : localStorage.removeItem('coldpunk-rates');
// A page needs no such permission: the node itself decides who may read it (CORS).
export const allowHost = u => isExtension ? chrome.permissions.request({ origins: [`${u.protocol}//${u.hostname}/*`] }) : true;
// The browser may otherwise clear a site's data when the disk is full.
export const keepData = () => isExtension || navigator.storage?.persist?.().catch(() => {});

// Goes to the tab that already has the wallet and closes this one. Only the
// extension may do that: false if there is no other tab. A window of its own counts too.
export async function showOther() {
  const own = await chrome.tabs.getCurrent(), other = (await chrome.runtime.getContexts({ contextTypes: ['TAB'] })).find(c => c.tabId !== own?.id);
  if (!other) return false;
  await chrome.tabs.update(other.tabId, { active: true });
  await chrome.windows.update(other.windowId, { focused: true });
  own ? await chrome.tabs.remove(own.id) : window.close();
  return true;
}

// During a long scan. The extension keeps the computer awake (the screen may
// turn off) and is never unloaded to save memory. A page can only keep the
// screen on, and only while it is the visible tab. Chrome does not freeze a
// background page that holds a Web Lock, and this one always does (app.js).
if (isExtension) globalThis.chrome.tabs?.getCurrent().then(tab => tab && chrome.tabs.update(tab.id, { autoDiscardable: false })).catch(() => {});
let awake = false, screen;
// No browser of an iPhone but Bluefy has Bluetooth: all of them are Safari inside.
export const isPhoneApple = /iPhone|iPad|iPod/.test(globalThis.navigator?.userAgent ?? '') || (globalThis.navigator?.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const events = new EventTarget();
export const onScreen = f => events.addEventListener('change', f);
export const screenHeld = () => isExtension || !!screen || bluefyOn;
let asking = false, bluefyOn = false;
// Bluefy has a switch of its own that needs no tap. In spite of its name, true
// is what keeps the screen on (App Store notes of 3.8.1, kallanreed/mesh-map).
const bluefy = on => { const b = globalThis.navigator?.bluetooth; if (!b?.setScreenDimEnabled || on === bluefyOn) return; try { b.setScreenDimEnabled(on); bluefyOn = on; } catch { /* another version of it */ } };
const holdScreen = async () => {
  if (awake) bluefy(true);
  if (!awake || screen || asking || document.visibilityState !== 'visible') return;
  asking = true;
  const s = await navigator.wakeLock?.request('screen').catch(() => null); asking = false;
  if (!awake) { s?.release(); return; }
  if (s) { screen = s; s.addEventListener('release', () => { if (screen === s) screen = null; events.dispatchEvent(new Event('change')); }); }
  events.dispatchEvent(new Event('change'));
};
// Safari lets a page keep the screen on only right after a tap, and remembers
// that it did. So the first tap asks for it at once, long before a scan.
let primed = !isPhoneApple;
if (!isExtension) globalThis.document?.addEventListener('click', () => {
  if (awake) return holdScreen();
  if (!primed) { primed = true; navigator.wakeLock?.request('screen').then(s => { if (!awake) s.release(); else if (!screen) { s.release(); holdScreen(); } }, () => { primed = false; }); }
}, true);
export function keepAwake(on) {
  if (on === awake) return;
  awake = on;
  if (isExtension) return on ? chrome.power.requestKeepAwake('system') : chrome.power.releaseKeepAwake();
  if (on) holdScreen(); else { screen?.release(); bluefy(false); }
}
globalThis.document?.addEventListener('visibilitychange', () => { if (isExtension || document.visibilityState !== 'visible') return; bluefyOn = false; holdScreen(); });
globalThis.addEventListener?.('pagehide', () => keepAwake(false));

const script = src => new Promise((ok, no) => {
  const s = Object.assign(document.createElement('script'), { src });
  s.onload = () => { s.remove(); ok(); }; s.onerror = () => { s.remove(); no(new Error(src)); };
  document.head.append(s);
});
// A file: page may neither fetch its neighbours nor start a worker from them,
// but it may load them as scripts. So the WASM comes as one everywhere, and
// the worker script is a function that such a page starts from a blob.
let ready;
export const loadMonero = () => ready ??= (async () => {
  await script('monero.wasm.js');
  const s = globalThis.moneroWasm, b = new Uint8Array(s.length);
  for (let i = 0; i < b.length; i++) b[i] = s.charCodeAt(i);
  delete globalThis.moneroWasm;
  const wasm = new Blob([b], { type: 'application/wasm' });
  if (!isFile) { const name = URL.createObjectURL(wasm); return () => new Worker('monero.worker.js', { name }); }
  await script('monero.worker.js');
  // Such a worker cannot read the addresses of the page: it makes its own.
  const js = URL.createObjectURL(new Blob([`onmessage = e => { self.name = URL.createObjectURL(e.data); (${globalThis.moneroWorker})(); }`], { type: 'text/javascript' }));
  return () => { const w = new Worker(js); w.postMessage(wasm); return w; };
})().catch(e => { ready = null; throw e; });
