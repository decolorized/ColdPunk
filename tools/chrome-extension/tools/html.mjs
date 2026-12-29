// The whole wallet in one HTML file: node tools/html.mjs [../html/ColdPunk-Wallet.html]
// Next to it goes the same page as a picture, ColdPunk-Wallet.svg.
// Builds dist first. The files are not part of dist or of the package: the
// firmware and the site do not know them.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { bundle, stub } from '../build.mjs';

const out = process.argv[2] ?? path.join('..', 'html', 'ColdPunk-Wallet.html');
const only = (s, from, to) => { if (s.split(from).length !== 2) throw new Error('expected once: ' + from); return s.replace(from, () => to); };
const picture = (n) => 'data:image/png;base64,' + fs.readFileSync(`static/icons/${n}.png`).toString('base64');

// app.js with src/platform-html.js instead of src/platform.js.
const tmp = fs.mkdtempSync(path.join(import.meta.dirname, '.html-')), app = path.join(tmp, 'app.js');
let js;
try {
  await bundle('src/app.js', app, { plugins: [{ name: 'html', setup(b) {
    b.onResolve({ filter: /^\.\/platform\.js$/ }, (a) => a.importer.endsWith('platform-html.js') ? undefined : { path: path.resolve('src/platform-html.js') });
  } }, stub] });
  js = only(fs.readFileSync(app, 'utf8'), 'icons/48.png', picture(48)) + '\n' + fs.readFileSync('tools/html-shortcut.js', 'utf8');
} finally { fs.rmSync(tmp, { recursive: true }); }

const box = {};
vm.runInNewContext(fs.readFileSync('dist/monero.wasm.js', 'utf8'), box);
const wasm = Buffer.from(box.moneroWasm, 'latin1');
if (!WebAssembly.validate(wasm)) throw new Error('monero.wasm.js: not a WASM module');
const worker = only(fs.readFileSync('dist/monero.worker.js', 'latin1'), '\nif(typeof document==="undefined")moneroWorker();\n', '\n');

const part = (id, data) => `<script type="text/plain" id="${id}">${zlib.gzipSync(data, { level: 9, memLevel: 9 }).toString('base64')}</script>`;
const boot = `
const say = s => { document.getElementById('app').textContent = s; };
globalThis.coldpunkPart = async id => {
  const s = atob(document.getElementById(id).textContent), b = new Uint8Array(s.length);
  for (let i = 0; i < b.length; i++) b[i] = s.charCodeAt(i);
  return new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
};
(async () => {
  if (!globalThis.DecompressionStream || !navigator.locks) return say('This browser is too old for ColdPunk Wallet. Open the file in a current Chrome or Edge.');
  // Some viewers show the file but give it no storage: phones often do so.
  try { localStorage.getItem('coldpunk-wallet'); await new Promise((ok, no) => { const r = indexedDB.open('coldpunk-test'); r.onsuccess = () => { r.result.close(); indexedDB.deleteDatabase('coldpunk-test'); ok(); }; r.onerror = no; }); }
  catch { return say('Opened this way, the page cannot keep any data, so the wallet cannot work. Open the file in Chrome or Edge on a computer, or use the wallet on the website.'); }
  const s = document.createElement('script'); s.src = URL.createObjectURL(new Blob([await coldpunkPart('code')], { type: 'text/javascript' })); document.body.append(s);
})().catch(e => say('ColdPunk Wallet did not start: ' + e.message));
`;
const css = fs.readFileSync('static/app.css', 'utf8');
const hash = (s) => `'sha256-${crypto.createHash('sha256').update(s).digest('base64')}'`;
let page = fs.readFileSync('static/index.html', 'utf8').replace(/\r\n/g, '\n');
page = only(page, "script-src 'self' 'wasm-unsafe-eval'", `script-src ${hash(boot)} blob: 'wasm-unsafe-eval'`);
page = only(page, "worker-src 'self' blob:", 'worker-src blob:');
page = only(page, "style-src 'self'", `style-src ${hash(css)}`);
page = only(page, "img-src 'self' data:", 'img-src data:');
page = only(page, "connect-src 'self' https:", 'connect-src https:');
page = only(page, 'icons/32.png', picture(32));
page = only(page, '<link rel="stylesheet" href="app.css">\n', '').replace('</head>', () => `<style>${css}</style>\n</head>`);
page = only(page, '<!doctype html>\n', `<!doctype html>\n<!-- ColdPunk Wallet in one file. Contains monero-ts:\n${fs.readFileSync('dist/monero-ts.LICENSE.txt', 'utf8').trim()}\n-->\n`);
page = only(page, '<script src="app.js"></script>', `\n${part('code', js)}\n${part('worker', Buffer.from(worker, 'latin1'))}\n${part('wasm', wasm)}\n<script>${boot}</script>`);
fs.mkdirSync(path.dirname(out), { recursive: true });

// An SVG document has no body and makes no HTML elements by itself, so the page
// runs in a frame of its own inside the picture. Programs that only draw
// pictures run no scripts: they show the icon and the line of text.
if (page.includes(']]>')) throw new Error('the page cannot be put into an SVG as it is');
const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%">
<title>ColdPunk Wallet</title>
<meta xmlns="http://www.w3.org/1999/xhtml" name="viewport" content="width=device-width"/>
<rect width="100%" height="100%" fill="#0a0a0c"/>
<g id="still"><svg x="50%" y="40%" overflow="visible"><image x="-64" y="-64" width="128" height="128" href="${picture(128)}"/>
<text y="110" text-anchor="middle" fill="#fff" font-family="system-ui, sans-serif" font-size="20">Open this file in Chrome or Edge</text></svg></g>
<script type="text/plain" id="page"><![CDATA[${page}]]></script>
<script><![CDATA[
// "*": a page from a disk has no origin that could be named here.
const make = (ns, name, set) => { const e = document.createElementNS(ns, name); for (const k in set) e.setAttribute(k, set[k]); return e; };
const place = make('http://www.w3.org/2000/svg', 'foreignObject', { width: '100%', height: '100%' });
const frame = make('http://www.w3.org/1999/xhtml', 'iframe', { title: 'ColdPunk Wallet', allow: 'hid *; serial *; bluetooth *; camera *; screen-wake-lock *; clipboard-write *', style: 'display:block;width:100%;height:100%;border:0' });
frame.srcdoc = document.getElementById('page').textContent;
frame.onload = () => { document.getElementById('still').remove(); frame.focus(); };
place.append(frame); document.documentElement.append(place);
]]></script>
</svg>
`;
const files = { [out]: page, [out.replace(/\.html$/, '') + '.svg']: svg };
for (const f in files) { fs.writeFileSync(f, files[f]); console.log(f, Buffer.byteLength(files[f]), crypto.createHash('sha256').update(files[f]).digest('hex')); }
