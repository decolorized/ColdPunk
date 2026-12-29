// The same files run as a Chrome extension, as a page of a web site and as a
// page opened from a folder (file:). What differs between them is here.
export const isExtension = !!globalThis.chrome?.runtime?.id;
const isFile = globalThis.location?.protocol === 'file:';
export const onSite = /^https?:$/.test(globalThis.location?.protocol);
export const VERSION = typeof __VERSION__ === 'string' ? __VERSION__ : '0';   // from the manifest, see build.mjs

export const readConf = async () => isExtension ? (await chrome.storage.local.get('conf')).conf : JSON.parse(localStorage.getItem('coldpunk-wallet') ?? 'null');
export const writeConf = async conf => { isExtension ? await chrome.storage.local.set({ conf }) : localStorage.setItem('coldpunk-wallet', JSON.stringify(conf)); };
// A page needs no such permission: the node itself decides who may read it (CORS).
export const allowHost = u => isExtension ? chrome.permissions.request({ origins: [`${u.protocol}//${u.hostname}/*`] }) : true;
// The browser may otherwise clear a site's data when the disk is full.
export const keepData = () => isExtension || navigator.storage?.persist?.().catch(() => {});

// During a long scan. The extension keeps the computer awake (the screen may
// turn off) and is never unloaded to save memory. A page can only keep the
// screen on, and only while it is the visible tab. Chrome does not freeze a
// background page that holds a Web Lock, and this one always does (app.js).
if (isExtension) globalThis.chrome.tabs?.getCurrent().then(tab => tab && chrome.tabs.update(tab.id, { autoDiscardable: false })).catch(() => {});
let awake = false, screen;
const holdScreen = async () => {
  if (!awake || screen || document.visibilityState !== 'visible') return;
  screen = await navigator.wakeLock?.request('screen').catch(() => null);
  screen?.addEventListener('release', () => { screen = null; });
  if (!awake) screen?.release();
};
export function keepAwake(on) {
  if (on === awake) return;
  awake = on;
  if (isExtension) return on ? chrome.power.requestKeepAwake('system') : chrome.power.releaseKeepAwake();
  if (on) holdScreen(); else screen?.release();
}
globalThis.document?.addEventListener('visibilitychange', () => { if (!isExtension) holdScreen(); });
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
