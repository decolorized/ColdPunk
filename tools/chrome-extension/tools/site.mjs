// Puts the built wallet on the web site: node tools/site.mjs <site folder> [package.zip]
// Writes <site folder>/site/wallet: the pages of dist without the files only an
// extension needs, a .br copy of the big ones (the server sends it when the
// browser takes Brotli) and the whole package as ColdPunk-Wallet.zip,
// and the one-file version as ColdPunk-Wallet.html.
// Only here the page can be installed as an app: tools/site-app is added and
// index.html names it. The package does not change, the firmware knows its hash.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const [root, zip] = process.argv.slice(2);
if (!root || !fs.existsSync(path.join(root, 'site', 'index.html'))) {
  console.error('usage: node tools/site.mjs <site folder> [package.zip]');
  process.exit(1);
}
const dist = path.join(import.meta.dirname, '..', 'dist');
const out = path.join(root, 'site', 'wallet');
const only = new Set(['manifest.json', 'background.js', '_locales']);
fs.mkdirSync(out, { recursive: true });
const put = (rel) => {
  const from = path.join(dist, rel);
  if (fs.statSync(from).isDirectory()) return fs.readdirSync(from).forEach((n) => put(path.join(rel, n)));
  const data = fs.readFileSync(from), to = path.join(out, rel);
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.writeFileSync(to, data);
  if (data.length < 100000) return;
  const c = zlib.constants;
  fs.writeFileSync(to + '.br', zlib.brotliCompressSync(data, { params: {
    [c.BROTLI_PARAM_QUALITY]: 11, [c.BROTLI_PARAM_LGWIN]: 24, [c.BROTLI_PARAM_SIZE_HINT]: data.length } }));
};
fs.readdirSync(dist).filter((n) => !only.has(n)).forEach(put);
const own = path.join(import.meta.dirname, 'site-app');
// The same season as in the package: build.mjs has put its icons into dist.
const hat = path.join(import.meta.dirname, 'art', 'new-year'), newYear = fs.readFileSync(path.join(dist, 'icons', '128.png')).equals(fs.readFileSync(path.join(hat, '128.png')));
for (const n of fs.readdirSync(own)) fs.copyFileSync(path.join(newYear && n.endsWith('.png') ? hat : own, n), path.join(out, n.endsWith('.png') ? 'icons' : '', n));
let page = fs.readFileSync(path.join(dist, 'index.html'), 'utf8');
// A browser keeps the icon of a tab for long: a new version has a new address.
const { version } = JSON.parse(fs.readFileSync(path.join(dist, 'manifest.json'), 'utf8'));
for (const [from, to] of [['href="icons/32.png"', `href="icons/32.png?v=${version}"`], ["base-uri 'none'", "manifest-src 'self'; base-uri 'none'"],
  ['<link rel="stylesheet"', '<meta name="theme-color" content="#0a0a0c">\n<link rel="manifest" href="app.webmanifest">\n<link rel="stylesheet"'],
  ['<script src="app.js"></script>', '<script src="app.js"></script><script src="install.js"></script>']]) {
  if (page.split(from).length !== 2) throw new Error('index.html: ' + from);
  page = page.replace(from, to);
}
fs.writeFileSync(path.join(out, 'index.html'), page);
if (zip) fs.copyFileSync(zip, path.join(out, 'ColdPunk-Wallet.zip'));
// The one-file version of the same dist (tools/html.mjs), to download, not to open here.
execFileSync(process.execPath, ['tools/html.mjs'], { cwd: path.join(import.meta.dirname, '..') });
fs.copyFileSync(path.join(import.meta.dirname, '..', '..', 'html', 'ColdPunk-Wallet.html'), path.join(out, 'ColdPunk-Wallet.html'));
for (const n of fs.readdirSync(out)) console.log(n, fs.statSync(path.join(out, n)).size);
