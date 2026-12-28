// Animated QR codes: Uniform Resources (BCR-2020-005 and -012), as the device
// (src/transfer/ur.c) and Feather use them. A file is cut into parts; after
// the plain ones the sender adds sums of several, so a missed part is made up
// for by later ones.
import { sha256 } from '@noble/hashes/sha2.js';

// First and last letters of the 256 bytewords.
const PAIRS = 'aeadaoaxaaahamatayasbkbdbnbtbabsbebybgbwbbbzcmchcscfcycwcecackctcxclcpcndkdadsdidedtdrdndwdpdmdldyeheyeoeeecenemetesftfrfnfsfmfhfzfpfwfxfyfefgflfdgagegrgsgtglgwgdgygmgughgohfhghdhkhthphhhlhyhehnhsidiaieihiyioisinimjejzjnjtjljojsjpjkjykpkoktkskkknkgkekikblblalylflslrlplnltloldlelulklgmnmymhmemomumwmdmtmsmknlnyndnsntnnnenboyoeotoxonolospdptpkpypspmplpepfpaprqdqzrerprlrorhrdrkrfryrnrsrtsesasrssskswstspsosgsbsfsntotktitttdtetytltbtstptatnuyuoutueurvtvyvovlvevwvavdvswlwdwmwpwewywswtwnwzwfwkykynylyaytzszoztzczezm';
const BYTE = new Map(PAIRS.match(/../g).map((p, i) => [p, i]));
const MAX_PARTS = 4096, MAX_SIZE = 4 << 20;

function crc32(b) {
  let c = -1;
  for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); }
  return ~c >>> 0;
}
const be32 = v => [v >>> 24, v >>> 16 & 255, v >>> 8 & 255, v & 255];
const words = b => [...b, ...be32(crc32(b))].map(x => PAIRS.slice(2 * x, 2 * x + 2)).join('');
function unwords(s) {
  const b = Uint8Array.from(s.match(/../g) ?? [], p => BYTE.get(p) ?? NaN), n = b.length - 4;
  if (s.length % 2 || n < 1 || !be32(crc32(b.subarray(0, n))).every((x, i) => x === b[n + i])) return null;
  return b.subarray(0, n);
}
const head = (major, v) => [major << 5 | (v < 24 ? v : v < 256 ? 24 : v < 65536 ? 25 : 26), ...(v < 24 ? [] : v < 256 ? [v] : v < 65536 ? be32(v).slice(2) : be32(v))];
// The number after a CBOR head of this kind, or null.
function reader(b) {
  let p = 0;
  const num = major => {
    if (p >= b.length || b[p] >> 5 !== major) return null;
    let v = b[p++] & 31;
    if (v > 26) return null;
    if (v > 23) { let n = 1 << v - 24; if (p + n > b.length) return null; for (v = 0; n--;) v = v * 256 + b[p++]; }
    return v;
  };
  return { num, rest: () => b.subarray(p) };
}

// Which parts the sum number `seq` holds: everyone must draw the same ones.
const tables = new Map();
function table(n) {
  let t = tables.get(n);
  if (t) return t;
  let sum = 0; for (let i = 1; i <= n; i++) sum += 1 / i;
  const P = Array.from({ length: n }, (_, i) => 1 / (i + 1) * n / sum), prob = Array(n).fill(1), alias = Array(n).fill(0), S = [], L = [];
  for (let i = n - 1; i >= 0; i--) (P[i] < 1 ? S : L).push(i);
  while (S.length && L.length) {
    const a = S.pop(), g = L.pop();
    prob[a] = P[a]; alias[a] = g; P[g] += P[a] - 1;
    (P[g] < 1 ? S : L).push(g);
  }
  tables.clear(); tables.set(n, t = { prob, alias });
  return t;
}
function choose(seq, n, checksum) {
  if (seq <= n) return [seq - 1];
  if (n === 1) return [0];
  const M = (1n << 64n) - 1n, rotl = (x, k) => (x << k | x >> 64n - k) & M;
  const d = new DataView(sha256(Uint8Array.from([...be32(seq), ...be32(checksum)])).buffer), s = [0, 8, 16, 24].map(o => d.getBigUint64(o));
  const next = () => {
    const r = rotl(s[1] * 5n & M, 7n) * 9n & M, t = s[1] << 17n & M;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 45n);
    return Number(r) / 2 ** 64;
  };
  const { prob, alias } = table(n), r1 = next(), r2 = next(), i = Math.min(n - 1, Math.floor(n * r1));
  const degree = (r2 < prob[i] ? i : alias[i]) + 1, left = Array.from({ length: n }, (_, k) => k);
  return Array.from({ length: degree }, () => left.splice(Math.min(left.length - 1, Math.floor(next() * left.length)), 1)[0]);
}
const xor = (a, b) => { for (let i = 0; i < a.length; i++) a[i] ^= b[i]; };

// The texts of the codes, one after another, without end. Every plain part
// comes round again: a reader with little memory needs that. The camera of
// the device sees 320x240 dots, so a part is small.
export function* encode(type, file, max = 50) {
  const msg = Uint8Array.from([...head(2, file.length), ...file]), n = Math.ceil(msg.length / Math.max(max, msg.length / 1500)), size = Math.ceil(msg.length / n), sum = crc32(msg);
  if (n === 1) for (;;) yield { text: `ur:${type}/${words(msg)}`, part: 1, of: 1 };
  const all = new Uint8Array(n * size); all.set(msg);
  for (let k = 0; ; k++) {
    const seq = k % (2 * n) + 1, mix = new Uint8Array(size);
    for (const i of choose(seq, n, sum)) xor(mix, all.subarray(i * size, (i + 1) * size));
    yield { text: `ur:${type}/${seq}-${n}/` + words([0x85, ...head(0, seq), ...head(0, n), ...head(0, msg.length), ...head(0, sum), ...head(2, size), ...mix]), part: k % n + 1, of: n };
  }
}

export class Decoder {
  file = null; type = null; progress = 0;
  // False when the text is no part of anything.
  add(text) {
    const m = /^ur:([a-z0-9-]{1,32})\/(?:(\d{1,10})-(\d{1,4})\/)?([a-z]+)$/.exec(text.toLowerCase()), b = m && unwords(m[4]);
    if (!b) return false;
    if (!m[2]) { this.type = m[1]; return this.#finish(b); }
    const r = reader(b), five = r.num(4), [seq, n, len, sum, size] = [0, 0, 0, 0, 2].map(k => r.num(k)), data = r.rest();
    if (five !== 5 || seq !== +m[2] || n !== +m[3] || !seq || !n || n > MAX_PARTS || !size || data.length !== size || !len || len > MAX_SIZE || Math.ceil(len / size) !== n) return false;
    const id = [m[1], n, len, sum, size].join();
    // Another file on the screen: start over with it.
    if (id !== this.id) Object.assign(this, { id, type: m[1], rows: [], got: 0, seen: new Set() });
    if (this.seen.has(seq)) return true;
    this.seen.add(seq);
    // Gaussian elimination: a row is the set of its parts, a bit each, and their sum.
    const bits = Math.ceil(n / 8), has = (r, i) => r[i >> 3] >> (i & 7) & 1, row = new Uint8Array(bits + size), { rows } = this;
    for (const i of choose(seq, n, sum)) row[i >> 3] |= 1 << (i & 7);
    row.set(data, bits);
    for (let i = 0; i < n; i++) if (has(row, i)) {
      if (rows[i]) { xor(row, rows[i]); continue; }
      rows[i] = row; this.got++;
      break;
    }
    this.progress = this.got / n;
    if (this.got < n) return true;
    const all = new Uint8Array(n * size);
    for (let i = n - 1; i >= 0; i--) {
      for (let k = i + 1; k < n; k++) if (has(rows[i], k)) xor(rows[i], rows[k]);
      all.set(rows[i].subarray(bits), i * size);
    }
    const msg = all.subarray(0, len);
    if (crc32(msg) !== sum) { this.id = null; this.progress = 0; return false; }
    return this.#finish(msg);
  }
  #finish(msg) {
    const r = reader(msg), n = r.num(2);
    if (n == null || r.rest().length !== n) return false;
    this.file = r.rest().slice(); this.progress = 1;
    return true;
  }
}
