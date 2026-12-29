// Monero addresses: enough to tell a good one from a bad one before the
// wallet engine sees it, and to know its kind.
import { keccak_256 } from '@noble/hashes/sha3.js';
import { fromHex, toHex } from './monerofile.js';
const AB = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const SIZE = [0, 2, 3, 5, 6, 7, 9, 10, 11];
const TAGS = [[18, 19, 42], [53, 54, 63], [24, 25, 36]];            // mainnet, testnet, stagenet
export function decode(address) {
  const out = [];
  for (let i = 0; i < address.length; i += 11) {
    const part = address.slice(i, i + 11), len = SIZE.indexOf(part.length);
    let n = 0n;
    for (const c of part) { const d = AB.indexOf(c); if (d < 0) return null; n = n * 58n + BigInt(d); }
    if (len < 1 || n >> BigInt(8 * len)) return null;
    for (let k = len - 1; k >= 0; k--) out.push(Number(n >> BigInt(8 * k) & 255n));
  }
  const b = Uint8Array.from(out), n = b.length - 4;
  if (n !== 65 && n !== 73) return null;
  if (toHex(keccak_256(b.subarray(0, n)).subarray(0, 4)) !== toHex(b.subarray(n))) return null;
  const network = TAGS.findIndex(t => t.includes(b[0]));
  if (network < 0) return null;
  const kind = ['standard', 'integrated', 'subaddress'][TAGS[network].indexOf(b[0])];
  if ((kind === 'integrated') !== (n === 73)) return null;
  return { network, kind, spend: toHex(b.subarray(1, 33)), view: toHex(b.subarray(33, 65)) };
}
// The address of two public keys.
export function encode(network, kind, spend, view) {
  const body = Uint8Array.from([TAGS[network][['standard', 'integrated', 'subaddress'].indexOf(kind)], ...fromHex(spend), ...fromHex(view)]), b = [...body, ...keccak_256(body).subarray(0, 4)];
  let s = '';
  for (let i = 0; i < b.length; i += 8) {
    const part = b.slice(i, i + 8); let n = part.reduce((n, x) => n * 256n + BigInt(x), 0n), t = '';
    for (let k = SIZE[part.length]; k; k--) { t = AB[Number(n % 58n)] + t; n /= 58n; }
    s += t;
  }
  return s;
}
// monero:<address>?tx_amount=…&tx_description=…, or a bare address.
export function parseUri(text) {
  const m = /^\s*(?:monero:(?:\/\/)?)?([^\s?]+)(?:\?(\S*))?\s*$/i.exec(text), q = new URLSearchParams(m?.[2]);
  return m && { address: m[1], amount: q.get('tx_amount') ?? '', note: q.get('tx_description') || q.get('recipient_name') || '' };
}
