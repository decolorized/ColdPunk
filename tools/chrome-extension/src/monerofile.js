// Monero exchange files (tools/docs/file_formats.md).
import { ed25519 } from '@noble/curves/ed25519.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
const ascii = s => Uint8Array.from(s, c => c.charCodeAt(0));
export const MAGIC = {
  outputs: ascii('Monero output export\x04'), keyimages: ascii('Monero key image export\x03'),
  unsigned: ascii('Monero unsigned tx set\x05'), signed: ascii('Monero signed tx set\x05'),
};
export const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
export const fromHex = h => Uint8Array.from(h.match(/../g) ?? [], x => parseInt(x, 16));
export const isKind = (f, kind) => MAGIC[kind].every((x, i) => f[i] === x);
const fail = code => { throw Object.assign(new Error(code), { code }); };

// The key of the files comes from the view key by a slow hash: seconds on a slow
// phone. It is kept while the wallet is open.
let cn, known = null;
export const ready = viewKeyHex => known?.of === viewKeyHex;
export function forgetKey() { known?.key.fill(0); known = null; }
export function prepareKey(viewKeyHex) {
  if (ready(viewKeyHex)) return known.key;
  const at = cn.buf(), mem = () => new Uint8Array(cn.memory.buffer, at);
  mem().set(fromHex(viewKeyHex));
  if (cn.kdf()) fail('memory');
  const key = mem().slice(0, 32); cn.wipe(); forgetKey(); known = { of: viewKeyHex, key };
  return key;
}
export async function initNative(bytes) {
  const { instance } = await WebAssembly.instantiate(bytes);
  instance.exports._initialize?.();
  cn = instance.exports;
}
const L = ed25519.Point.Fn.ORDER;
const le = b => b.reduceRight((n, x) => n * 256n + BigInt(x), 0n);
// crypto::check_signature of the envelope, made with the view key.
function checkSig(hash, pub, sig) {
  const c = le(sig.subarray(0, 32)), r = le(sig.subarray(32));
  if (c >= L || r >= L || c === 0n) return false;
  const P = ed25519.Point.fromBytes(pub);
  const R = P.multiplyUnsafe(c).add(ed25519.Point.BASE.multiplyUnsafe(r));
  const buf = new Uint8Array(96); buf.set(hash); buf.set(pub, 32); buf.set(R.toBytes(), 64);
  return le(keccak_256(buf)) % L === c;
}
const viewPublic = sec => ed25519.Point.BASE.multiply(le(sec)).toBytes();

const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const varint = n => { const o = []; for (; n > 127; n = Math.floor(n / 128)) o.push(n % 128 + 128); o.push(n); return Uint8Array.from(o); };
const scalar = b => { const o = new Uint8Array(32); for (let i = 0; i < 32; i++, b >>= 8n) o[i] = Number(b & 255n); return o; };

// ChaCha20 under generate_chacha_key(view key); its own inverse.
function crypt(sec, iv, data) {
  const at = cn.buf(), mem = () => new Uint8Array(cn.memory.buffer, at);
  if (data.length > 4 << 20) fail('tooBig');
  mem().set(prepareKey(toHex(sec)));
  mem().set(iv, 32); mem().set(data, 40);
  cn.xor20(data.length);
  const out = mem().slice(40, 40 + data.length);
  cn.wipe();
  return out;
}
// The envelope: magic || iv(8) || chacha20(data) || signature(64) by the view key.
export function unseal(kind, file, viewKeyHex) {
  if (!isKind(file, kind)) fail('wrongFile');
  const m = MAGIC[kind].length, end = file.length - 64, sec = fromHex(viewKeyHex);
  if (end < m + 8) fail('wrongFile');
  if (!checkSig(keccak_256(file.subarray(m, end)), viewPublic(sec), file.subarray(end))) fail('otherWallet');
  return crypt(sec, file.subarray(m, m + 8), file.subarray(m + 8, end));
}
export function seal(kind, data, viewKeyHex) {
  const sec = fromHex(viewKeyHex), pub = viewPublic(sec), iv = crypto.getRandomValues(new Uint8Array(8));
  const body = cat(iv, crypt(sec, iv, data)), hash = keccak_256(body);
  for (;;) {
    const k = le(crypto.getRandomValues(new Uint8Array(64))) % L;
    if (!k) continue;
    const c = le(keccak_256(cat(hash, pub, ed25519.Point.BASE.multiply(k).toBytes()))) % L, r = ((k - c * le(sec)) % L + L) % L;
    if (c && r) return cat(MAGIC[kind], body, scalar(c), scalar(r));
  }
}

// Device's key image file -> { offset, images: [{hex, signature}] }.
export function openKeyImages(file, viewKeyHex, spendPubHex) {
  const p = unseal('keyimages', file, viewKeyHex), n = p.length;
  if (n < 68 || toHex(p.subarray(4, 36)) !== spendPubHex) fail('otherWallet');
  if ((n - 68) % 96) fail('wrongFile');
  const images = [];
  for (let i = 68; i < n; i += 96) images.push({ hex: toHex(p.subarray(i, i + 32)), signature: toHex(p.subarray(i + 32, i + 96)) });
  return { offset: new DataView(p.buffer).getUint32(0, true), images };
}

// An outputs export (tools/docs/file_formats.md, section 4): where each record
// begins, and the public key in it, in wallet2's own order.
function readOutputs(file, viewKeyHex) {
  const p = unseal('outputs', file, viewKeyHex); let i = 64;
  const vi = () => { let v = 0, s = 1; for (;;) { const x = p[i++]; if (x === undefined) fail('wrongFile'); v += (x & 127) * s; if (x < 128) return v; s *= 128; } };
  if (vi() !== 3) fail('version');                        // tuple of 3
  const offset = vi(), total = vi(), keys = [], at = [];
  for (let n = vi(); n > 0; n--) {
    at.push(i); vi(); keys.push(toHex(p.subarray(i, i += 32))); vi(); vi(); i += 33; vi();
    const more = vi(); i += 32 * more; vi(); vi();
  }
  if (i !== p.length) fail('version');
  return { p, offset, total, keys, at: [...at, i] };
}
// Keys of all outputs, from the full export.
export function outputKeys(file, viewKeyHex) {
  const { offset, keys } = readOutputs(file, viewKeyHex);
  if (offset) fail('version');
  return keys;
}
// The device takes only so many outputs and bytes in one file: 2700 and 256 KB,
// from firmware 0.3.89 up to twice as much (info() in link.js). A longer export becomes several ordinary ones, each with
// the number of its first output, as wallet2 itself writes a partial export.
// begin: how many outputs at the start are left out.
export function outputRange(file, viewKeyHex) { const { offset, keys } = readOutputs(file, viewKeyHex); return { offset, count: keys.length }; }
export const DEVICE_OUTPUTS = 2700;
export function splitOutputs(file, viewKeyHex, maxBytes, begin = 0, most = DEVICE_OUTPUTS) {
  const { p, offset, total, keys, at } = readOutputs(file, viewKeyHex), n = keys.length, files = [];
  if (!begin && n <= most && file.length <= maxBytes) return [file];
  const room = maxBytes - MAGIC.outputs.length - 8 - 64 - 64 - 16;       // iv, signature, the two keys, the numbers
  for (let from = begin, to; from < n; from = to) {
    for (to = from + 1; to < n && to - from < most && at[to + 1] - at[from] <= room;) to++;
    files.push(seal('outputs', cat(p.subarray(0, 64), varint(3), varint(offset + from), varint(total), varint(to - from), p.subarray(at[from], at[to])), viewKeyHex));
  }
  return files;
}

// The firmware leaves signed_tx_set.key_images empty, as Feather does. The
// wallet2 inside monero-ts 0.11.23 wants there the key images of all outputs
// (newer wallet2 takes them from the wallet): put them in and seal again.
// images: hex, in wallet2's order. A set that already has them is not touched.
export function withKeyImages(file, viewKeyHex, images) {
  const p = unseal('signed', file, viewKeyHex);
  let at = -1;                                            // position of the empty vector
  for (let n = 0; 65 * n + 2 <= p.length; n++) {          // it stands before map: n x (2, key, image)
    if (n && p[p.length - 65 * n] !== 2) break;
    const v = varint(n), s = p.length - 65 * n - v.length;
    if (p[s - 1] === 0 && v.every((x, k) => p[s + k] === x)) at = s - 1;
  }
  if (at < 0) return file;
  return seal('signed', cat(p.subarray(0, at), varint(images.length), ...images.map(fromHex), p.subarray(at + 1)), viewKeyHex);
}

// What a signed set really pays, read from the file itself: the confirmation
// before sending shows this. Layout: tools/docs/file_formats.md, sections 6, 7.
export function signedPayment(file, viewKeyHex) {
  const p = unseal('signed', file, viewKeyHex); let i = 0;
  const bytes = n => { if (!(n >= 0) || i + n > p.length) fail('version'); return p.subarray(i, i += n); };
  const u8 = () => bytes(1)[0], u64 = () => le(bytes(8));
  const big = () => { let v = 0n; for (let s = 0n; ; s += 7n) { const x = u8(); v |= BigInt(x & 127) << s; if (x < 128) return v; if (s > 63n) fail('version'); } };
  const vi = () => Number(big()), many = f => { const n = vi(); if (n > p.length) fail('version'); return Array.from({ length: n }, f); };
  const need = ok => { if (!ok) fail('version'); };
  const dest = () => { const address = new TextDecoder().decode(bytes(vi())), amount = big(), spend = toHex(bytes(32)), view = toHex(bytes(32)), sub = bytes(2)[0] === 1; return { address, amount, spend, view, sub }; };
  need(vi() === 0);
  const txs = many(() => {
    need(vi() === 1);
    // the transaction: prefix, RingCT base, Bulletproof+ and CLSAG
    need(vi() === 2); vi();
    const rings = many(() => { need(u8() === 2); vi(); const ring = many(vi).length; bytes(32); return ring; });
    const outs = many(() => { vi(); const type = u8(); need(type === 2 || type === 3); bytes(type === 3 ? 33 : 32); }).length;
    bytes(vi()); need(u8() === 6); const fee = big(); bytes(40 * outs);
    many(() => { bytes(192); many(() => bytes(32)); many(() => bytes(32)); });
    for (const ring of rings) bytes(32 * ring + 64);
    bytes(32 * rings.length);
    // pending_tx after it
    u64(); u64(); u8(); dest(); many(vi); bytes(vi()); bytes(32); many(() => bytes(32));
    const dests = many(dest);
    // tx_construction_data
    many(() => { many(() => { need(vi() === 2); vi(); bytes(64); }); bytes(40); many(() => bytes(32)); bytes(177); });
    dest(); many(dest); many(vi); bytes(vi()); bytes(9); vi(); vi(); vi(); many(dest); bytes(4); many(vi);
    many(() => need(false)); bytes(32);
    return { fee, dests };
  });
  return { fee: txs.reduce((s, t) => s + t.fee, 0n), dests: txs.flatMap(t => t.dests) };
}
