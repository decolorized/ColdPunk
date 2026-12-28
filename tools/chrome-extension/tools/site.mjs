// Puts the built wallet on the web site: node tools/site.mjs <site folder> [package.zip]
// Writes <site folder>/site/wallet: the pages of dist without the files only an
// extension needs, a .br copy of the big ones (the server sends it when the
// browser takes Brotli) and the whole package as ColdPunk-Wallet.zip.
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
if (zip) fs.copyFileSync(zip, path.join(out, 'ColdPunk-Wallet.zip'));
for (const n of fs.readdirSync(out)) console.log(n, fs.statSync(path.join(out, n)).size);
