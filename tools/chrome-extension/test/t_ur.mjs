// src/ur.js against the firmware's ur.c. Usage: URSIM=… node test/t_ur.mjs
import assert from 'node:assert'; import { spawnSync } from 'node:child_process'; import crypto from 'node:crypto';
import { encode, Decoder } from '../src/ur.js';
const sim = (args, input) => { const r = spawnSync(process.env.URSIM, args, { input, maxBuffer: 1 << 28 }); assert.equal(r.status, 0, r.stderr.toString()); return r.stdout; };
let seed = 1; const rnd = () => (seed = seed * 48271 % 2147483647) / 2147483647;
for (const size of [1, 23, 24, 70, 300, 5000, 70000]) for (const part of [50, 100, 180]) {
  const file = crypto.randomBytes(size), n = Math.ceil((size + 5) / part), gen = encode('xmr-txunsigned', file, part), mine = Array.from({ length: 2 * n + 5 }, () => gen.next().value.text);
  assert(sim(['dec'], mine.join('\n') + '\n').equals(file), 'firmware reads ours');
  const theirs = sim(['enc', 'xmr-txsigned', String(part), String(6 * n + 40)], file).toString().trim().split('\n');
  if (n > 1) { const g = encode('xmr-txsigned', file, part), m = Array.from({ length: Math.min(2 * n, 400) }, () => g.next().value.text); assert.deepEqual(m, theirs.slice(0, m.length), 'the same codes'); }
  // The camera misses 40 % and begins in the middle.
  const d = new Decoder(); let used = 0;
  assert.equal(d.add('monero:8abc'), false);
  for (const t of theirs.slice(n >> 1)) { if (d.file) break; used++; if (rnd() < .4) continue; assert(d.add(rnd() < .5 ? t.toUpperCase() : t)); }
  assert(d.file && file.equals(d.file), `${size}/${part}`); assert.equal(d.type, 'xmr-txsigned');
  console.log(`${size} bytes, ${n} parts: read after ${used}`);
}
const d = new Decoder(); const a = encode('bytes', new Uint8Array(500).fill(1)), b = encode('bytes', new Uint8Array(700).fill(2));
d.add(a.next().value.text); while (!d.file) assert(d.add(b.next().value.text)); assert.equal(d.file.length, 700);
assert.equal(new Decoder().add(a.next().value.text.replace(/.$/, 'z')), false); console.log('ALL OK');
