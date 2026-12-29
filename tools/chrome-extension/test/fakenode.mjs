// A stand-in Monero node with a synthetic chain, for tests without a network.
// It builds coinbase outputs to the test wallet and accepts one-transaction
// blocks; it does not verify signatures.
import http from 'node:http';
import { ed25519 } from '@noble/curves/ed25519.js';
import { keccak_256 as K } from '@noble/hashes/sha3.js';
const P = ed25519.Point, L = P.Fn.ORDER, B = Buffer;
const le = b => b.reduceRight((n, x) => n * 256n + BigInt(x), 0n);
const toLe = n => { const b = B.alloc(32); for (let i = 0; i < 32; i++) { b[i] = Number(n & 255n); n >>= 8n; } return b; };
const vi = n => { n = BigInt(n); const o = []; while (n > 127n) { o.push(Number(n & 127n) | 128); n >>= 7n; } o.push(Number(n)); return B.from(o); };
const H = P.fromHex('8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94');
const hs = (...a) => le(K(B.concat(a))) % L;
const cat = B.concat;

// ---- epee portable storage
const HDR = B.from('011101010101020101', 'hex');
const ev = n => { n = Number(n); if (n < 64) return B.from([n << 2]); if (n < 16384) { const b = B.alloc(2); b.writeUInt16LE(n << 2 | 1); return b; } const b = B.alloc(4); b.writeUInt32LE(n * 4 + 2); return b; };
const u64 = n => { const b = B.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const enc = v => {
  if (typeof v === 'bigint' || typeof v === 'number') return [5, u64(v)];
  if (typeof v === 'boolean') return [11, B.from([+v])];
  if (typeof v === 'string') return [10, cat([ev(B.byteLength(v)), B.from(v)])];
  if (B.isBuffer(v)) return [10, cat([ev(v.length), v])];
  if (Array.isArray(v)) { const p = v.map(enc); return [0x80 | (p[0]?.[0] ?? 12), cat([ev(v.length), ...p.map(x => x[1])])]; }
  return [12, sect(v)];
};
const sect = o => { const e = Object.entries(o).filter(([, v]) => !(Array.isArray(v) && !v.length)); return cat([ev(e.length), ...e.flatMap(([k, v]) => { const [t, b] = enc(v); return [B.from([k.length]), B.from(k), B.from([t]), b]; })]); };
export const pack = o => cat([HDR, sect(o)]);
export function unpack(b) {
  let i = 9;
  const n = () => { const m = b[i] & 3; let v; if (m === 0) v = b[i] >> 2; else if (m === 1) v = b.readUInt16LE(i) >> 2; else if (m === 2) v = b.readUInt32LE(i) >>> 2; else v = Number(b.readBigUInt64LE(i) >> 2n); i += 1 << m; return v; };
  const val = t => {
    if (t & 0x80) { const c = n(), a = []; for (let k = 0; k < c; k++) a.push(val(t & 0x7f)); return a; }
    const sz = { 1: 8, 2: 4, 3: 2, 4: 1, 5: 8, 6: 4, 7: 2, 8: 1, 9: 8, 11: 1 }[t];
    if (sz) { const v = Number(le(b.subarray(i, i + sz))); i += sz; return v; }
    if (t === 10) { const l = n(), v = b.subarray(i, i + l); i += l; return v; }
    const c = n(), o = {}; for (let k = 0; k < c; k++) { const l = b[i++], name = b.toString('latin1', i, i + l); i += l; const ty = b[i++]; o[name] = val(ty); } return o;
  };
  return val(12);
}

// ---- chain
export function makeNode({ spendPub, viewSec, blocks = 260, extra = {}, log = () => {}, delay = 0 }) {
  const chain = [], outs = [], cum = []; let time = Math.floor(Date.now() / 1000) - blocks * 120;
  const pool = new Map(), sent = []; const spent = new Set();
  const S = P.fromBytes(spendPub), V = P.BASE.multiply(le(viewSec));
  const other = P.BASE.multiply(777n);
  let seed = 1n;
  const push = (major, ts, prev, nonce, miner, minerHash, txs) => {
    const nb = B.alloc(4); nb.writeUInt32LE(nonce);
    const head = cat([vi(major), vi(major === 1 ? 0 : 16), vi(ts), prev, nb]);
    const hashes = [minerHash, ...txs.map(t => t.hash)];
    if (hashes.length > 2) throw new Error('two transactions at most');
    const root = hashes.length === 1 ? hashes[0] : B.from(K(cat(hashes)));
    const hb = cat([head, root, vi(hashes.length)]);
    chain.push({ blob: cat([head, miner, vi(txs.length), ...txs.map(t => t.hash)]), id: B.from(K(cat([vi(hb.length), hb]))), txs, idx: [], time: ts });
  };
  const gtx = B.from('013c01ff0001ffffffffffff03029b2e4c0281c0b02e7c53291a94d1d0cbff8883f8024f5142ee494ffbbd08807121017767aafcde9be00dcfd098715ebcf7f410daebc582fda69d24a28e9d0bc890d1', 'hex');
  push(1, 0, B.alloc(32), 10000, gtx, B.from(K(gtx)), []); chain[0].idx = [[0]]; cum.push(0);
  if (chain[0].id.toString('hex') !== '418015bb9ae982a1975da7d79277c2705727a56894ba0fb246adaabb1f4632e3') throw new Error('genesis');
  // payments: amounts to the wallet, or { a, to: [account, address] } to one of its subaddresses
  const subaddr = (i, j) => { const n = B.alloc(8); n.writeUInt32LE(i); n.writeUInt32LE(j, 4); const D = P.BASE.multiply(hs(B.from('SubAddr\0'), viewSec, n)).add(S); return { S: D, V: D.multiply(le(viewSec)), G: D }; };
  function mine(payments = []) {
    const h = chain.length, r = hs(B.from('r'), vi(seed++)), R = B.from(P.BASE.multiply(r).toBytes());
    const list = [...payments.map(p => p.to ? { a: p.a, ...subaddr(...p.to) } : { a: p, S, V }), { a: 600000000000n, S: other, V: other }, { a: 1000000000n, S: other, V: other }];
    const vout = list.map((o, i) => {
      const D = B.from(o.V.multiply(8n * r % L).toBytes());
      const key = B.from(P.BASE.multiply(hs(D, vi(i))).add(o.S).toBytes());
      const tag = K(cat([B.from('view_tag'), D, vi(i)]))[0];
      outs.push({ key, mask: B.from(P.BASE.add(H.multiply(BigInt(o.a))).toBytes()), h, unlock: h + 60 });
      return cat([vi(o.a), B.from([3]), key, B.from([tag])]);
    });
    const base = outs.length - list.length;
    const prefix = cat([vi(2), vi(h + 60), vi(1), B.from([0xff]), vi(h), vi(list.length), ...vout, ...(payments.some(p => p.to) ? [vi(35 + 32 * list.length), B.from([1]), R, B.from([4, list.length]), ...list.map(o => B.from((o.G ?? P.BASE).multiply(r).toBytes()))] : [vi(33), B.from([1]), R])]);
    const mh = B.from(K(cat([B.from(K(prefix)), B.from(K(B.from([0]))), B.alloc(32)])));
    const tx = [...pool.values()].slice(0, 1); tx.forEach(t => pool.delete(t.hash.toString('hex')));
    push(1, time += 120, chain[h - 1].id, h, cat([prefix, B.from([0])]), mh, tx);
    chain[h].idx = [list.map((_, i) => base + i), ...tx.map(t => t.outs.map(o => { outs.push({ ...o, h, unlock: h + 10 }); return outs.length - 1; }))];
    cum.push(outs.length);
  }
  for (let i = 1; i < blocks; i++) mine(i === 20 ? [1500000000000n] : i === 30 ? [700000000000n, 250000000000n] : i === 40 ? [300000000000n] : extra[i] ?? []);

  // Enough of a RingCT transaction to put its outputs into a block.
  function parseTx(b) {
    let i = 0; const rv = () => { let v = 0n, s = 0n; for (;;) { const x = b[i++]; v |= BigInt(x & 127) << s; if (x < 128) return v; s += 7n; } };
    rv(); rv(); const nin = Number(rv()), images = [];
    for (let k = 0; k < nin; k++) { i++; rv(); const m = Number(rv()); for (let q = 0; q < m; q++) rv(); images.push(b.toString('hex', i, i += 32)); }
    const nout = Number(rv()), keys = [];
    for (let k = 0; k < nout; k++) { rv(); const t = b[i++]; keys.push(B.from(b.subarray(i, i += 32))); if (t === 3) i++; }
    const el = Number(rv()); i += el; const prefix = b.subarray(0, i), p0 = i;
    const type = b[i++], fee = rv(); i += 8 * nout;
    const masks = keys.map(() => B.from(b.subarray(i, i += 32)));
    const hash = B.from(K(cat([B.from(K(prefix)), B.from(K(b.subarray(p0, i))), B.from(K(b.subarray(i)))])));
    return { blob: b, hash, type, fee, images, outs: keys.map((key, k) => ({ key, mask: masks[k] })) };
  }
  const info = () => ({ height: chain.length, target_height: chain.length, mainnet: true, testnet: false, stagenet: false, nettype: 'mainnet', synchronized: true, busy_syncing: false, offline: false, untrusted: false, status: 'OK', version: '0.18.4.5', top_block_hash: chain.at(-1).id.toString('hex'), difficulty: 1, cumulative_difficulty: chain.length, block_weight_limit: 600000, block_weight_median: 300000, tx_pool_size: pool.size, target: 120, database_size: 1, free_space: 1, tx_count: 1, alt_blocks_count: 0, restricted: true });
  const rpc = (m, p) => {
    if (m === 'get_info') return info();
    if (m === 'get_version') return { version: 196624, release: true, status: 'OK', untrusted: false, current_height: chain.length, hard_forks: [{ hf_version: 1, height: 0 }, { hf_version: 16, height: 1 }] };
    if (m === 'hard_fork_info') return { version: 16, enabled: true, window: 1, votes: 1, threshold: 0, voting: 16, state: 2, earliest_height: 1, status: 'OK', untrusted: false };
    if (m === 'get_fee_estimate') return { fee: 20000, fees: [20000, 80000, 320000, 4000000], quantization_mask: 10000, status: 'OK', untrusted: false };
    if (m === 'get_last_block_header') return { block_header: { height: chain.length - 1, timestamp: chain.at(-1).time, hash: chain.at(-1).id.toString('hex'), major_version: 16 }, status: 'OK', untrusted: false };
    if (m === 'get_block_header_by_height' && chain[p.height]) return { block_header: { height: p.height, timestamp: chain[p.height].time }, status: 'OK', untrusted: false };
    if (m === 'get_txpool_backlog') return { backlog: '', status: 'OK', untrusted: false };
    log('?? rpc', m, p); return null;
  };
  const bin = (u, q) => {
    if (u === '/getblocks.bin' || u === '/get_blocks.bin') {
      const ids = q.block_ids ?? B.alloc(0); let start = q.start_height || 0;
      if (!start) for (let k = 0; k < ids.length && !start; k += 32) start = chain.findIndex(c => c.id.equals(ids.subarray(k, k + 32))), start = Math.max(start, 0);
      const part = chain.slice(start, start + 100);
      return { blocks: part.map(c => ({ pruned: false, block: c.blob, block_weight: 0, txs: c.txs.map(t => t.blob) })), output_indices: part.map(c => ({ indices: c.idx.map(x => ({ indices: x })) })), start_height: start, current_height: chain.length, daemon_time: Math.floor(Date.now() / 1000), pool_info_extent: 0, status: 'OK', untrusted: false };
    }
    if (u === '/gethashes.bin' || u === '/get_hashes.bin') { let s = 0; const ids = q.block_ids; for (let k = 0; k < ids.length && !s; k += 32) s = Math.max(0, chain.findIndex(c => c.id.equals(ids.subarray(k, k + 32)))); return { m_block_ids: cat(chain.slice(s).map(c => c.id)), start_height: s, current_height: chain.length, status: 'OK', untrusted: false }; }
    if (u === '/get_output_distribution.bin') { const from = q.from_height || 0; return { distributions: [{ amount: 0, start_height: from, base: 0, binary: true, compress: false, distribution: cat(cum.slice(from).map((c, i) => u64(q.cumulative ? c : c - (cum[from + i - 1] ?? 0)))) }], status: 'OK', untrusted: false }; }
    if (u === '/get_outs.bin') return { outs: q.outputs.map(o => { const x = outs[o.index]; return { key: x.key, mask: x.mask, unlocked: x.unlock <= chain.length, height: x.h, txid: B.alloc(32) }; }), status: 'OK', untrusted: false };
    log('?? bin', u, q); return null;
  };
  const json = (u, q) => {
    q.txs_hashes ??= [];
    if (u === '/get_transaction_pool_hashes.bin') return { status: 'OK', untrusted: false };        // JSON in spite of the name
    if (u === '/get_height' || u === '/getheight') return { height: chain.length, hash: chain.at(-1).id.toString('hex'), status: 'OK', untrusted: false };
    if (u === '/get_info' || u === '/getinfo') return info();
    if (u === '/is_key_image_spent') return { spent_status: q.key_images.map(k => +spent.has(k)), status: 'OK', untrusted: false };
    if (u === '/sendrawtransaction' || u === '/send_raw_transaction') {
      const t = parseTx(B.from(q.tx_as_hex, 'hex'));
      if (t.images.some(k => spent.has(k))) return { status: 'Failed', double_spend: true };
      t.images.forEach(k => spent.add(k)); pool.set(t.hash.toString('hex'), t); sent.push(t); return { status: 'OK', untrusted: false };
    }
    if (u === '/gettransactions' || u === '/get_transactions') return { txs: q.txs_hashes.flatMap(h => { const t = sent.find(x => x.hash.toString('hex') === h), at = chain.findIndex(c => c.txs.includes(t)); return t ? [{ tx_hash: h, as_hex: t.blob.toString('hex'), in_pool: at < 0, ...(at < 0 ? {} : { block_height: at, block_timestamp: chain[at].time, confirmations: chain.length - at, output_indices: chain[at].idx[1] }), double_spend_seen: false, received_timestamp: Math.floor(Date.now() / 1000), relayed: true }] : []; }), status: 'OK', untrusted: false };
    log('?? json', u, q); return null;
  };
  const srv = http.createServer((q, s) => {
    const c = []; q.on('data', d => c.push(d)); q.on('end', async () => {
      const body = cat(c), u = q.url; let r, isBin = u.endsWith('.bin') && !u.includes('pool_hashes');
      s.setHeader('Access-Control-Allow-Origin', '*'); s.setHeader('Access-Control-Allow-Headers', 'content-type');
      if (q.method === 'OPTIONS') return s.end();
      try {
        if (isBin) r = bin(u, unpack(body));
        else if (u === '/json_rpc') { const j = JSON.parse(body); const x = rpc(j.method, j.params); r = x ? { jsonrpc: '2.0', id: j.id, result: x } : { jsonrpc: '2.0', id: j.id, error: { code: -32601, message: 'Method not found' } }; }
        else r = json(u, body.length ? JSON.parse(body) : {});
      } catch (e) { log('!!', u, e); }
      if (delay && u.startsWith('/getblocks')) await new Promise(r => setTimeout(r, delay));
      if (!r) { s.statusCode = 404; return s.end(); }
      s.setHeader('Content-Type', isBin ? 'application/octet-stream' : 'application/json');
      s.end(isBin ? pack(r) : JSON.stringify(r));
    });
  });
  return { srv, mine, sent, chain, pool };
}
