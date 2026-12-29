// platform.js for the wallet in one HTML file (tools/html.mjs): the engine
// comes packed from the page itself, there are no files next to it.
export * from './platform.js';
export const onSite = false;   // nothing to download next to this page

let ready;
export const loadMonero = () => ready ??= (async () => {
  const [wasm, worker] = await Promise.all(['wasm', 'worker'].map(globalThis.coldpunkPart));
  // The worker makes the address of the WASM itself: it cannot read ours when
  // the page is opened from a disk.
  const js = URL.createObjectURL(new Blob([worker, '\nonmessage = e => { self.name = URL.createObjectURL(e.data); moneroWorker(); }'], { type: 'text/javascript' }));
  const code = new Blob([wasm], { type: 'application/wasm' });
  return () => { const w = new Worker(js); w.postMessage(code); return w; };
})().catch(e => { ready = null; throw e; });
