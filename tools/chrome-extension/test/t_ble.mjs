// The test vectors of tools/docs/ble_link.md, appendices A.0 and A.5.
import assert from 'node:assert/strict';
import * as B from '../src/ble.js';
import { x25519 } from '@noble/curves/ed25519.js';
const hex = b => Buffer.from(b).toString('hex'), un = s => new Uint8Array(Buffer.from(s, 'hex')), seq = b => Uint8Array.from({ length: 32 }, (_, i) => b + i);
const id = 0x11223344, sid = un('44332211a0a1a2a3a4a5a6a7a8a9aaabacadaeaf');
const g = B.generator('181136', 'ColdPunk 1A2B-3C4D', sid), Y = x25519.scalarMult(seq(1), g);
assert.equal(hex(g), 'd5aa95d45a18f537d76295a66d43fed17f6557253f740f6a52924cbbde69a803');
assert.equal(hex(Y), '6ba1d878bbc76caf744aece93b7f2243c74f55f9571a56756a48bd2f69b5a736');
const Yd = un('a593700d115bfdf436b0560543aeccde1a8bb5a3ecf30237c68f41df3e519043'), isk = B.pakeKey(seq(1), Yd, Y, sid);
assert.equal(hex(isk), '5ea30e5cf7143f4a2d61b4bb8dd89a2c6cbc65ac1adbb37d2af92f06510742b0');
const hello = un('020044332211a0a1a2a3a4a5a6a7a8a9aaabacadaeaf6ba1d878bbc76caf744aece93b7f2243c74f55f9571a56756a48bd2f69b5a736056d77706331');
const helloR = un('0200a593700d115bfdf436b0560543aeccde1a8bb5a3ecf30237c68f41df3e519043b0b1b2b3b4b5b6b7b8b9babbbcbdbebf9bedfa68f4613b30f08e40daef0ced100312436f6c6450756e6b20314132422d33433444');
let k = B.sessionKeys(isk, hello, helloR, false);
assert.equal(hex(k.out), '21aa7f2f99e6331adde8301e4cd2eacd99a995d0c30549726054dbc9c6ab8590');
assert.equal(hex(k.in), '18d0bf5622aee8f349a68b7052a27d23b0c3108f32637f080f182167349bb765');
assert.equal(hex(k.tagDev), '9bedfa68f4613b30f08e40daef0ced10'); assert.equal(hex(k.tagPc), '3de7479e62a5cf43fcbe88f9358ebb5e');
const close = un('0100000000000000baaed035e58b1c29b102beccab444005a396');
assert.equal(hex(B.openBody(k.in, id, 1, close)), '0304');
assert.throws(() => B.openBody(k.in, id, 0, close)); close[9] ^= 1; assert.throws(() => B.openBody(k.in, id, 1, close));
const Spc = B.publicKey(seq(0x11)), Sdev = B.publicKey(seq(0x41)), Epc = B.publicKey(seq(0x71)), Edev = B.publicKey(seq(0x21));
assert.equal(hex(B.pcId(Spc)), '7085dc15e39492ca');
const pisk = B.pairKey(seq(0x71), seq(0x11), Edev, Sdev, Epc, sid);
assert.equal(hex(pisk), '827d17f9c003dc3572a60a82f3325e142a79d330773d4651b5d670f8dff1808d');
k = B.sessionKeys(pisk, un('020144332211a0a1a2a3a4a5a6a7a8a9aaabacadaeafd214723afdfe2cddbdc929b18a5e43017e44445fc5d6c8fcf88b1868c53f395c7085dc15e39492ca056d77706331'),
  un('02015869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67bb0b1b2b3b4b5b6b7b8b9babbbcbdbebf9d227be29fc3947fd35913fa426b410e0312436f6c6450756e6b20314132422d33433444'), true);
assert.equal(hex(k.tagDev), '9d227be29fc3947fd35913fa426b410e'); assert.equal(hex(k.tagPc), 'f8bceae6b7d24a7c224d7a9b93fbf0c5');
assert.throws(() => B.pakeKey(seq(1), new Uint8Array(32), Y, sid));
console.log('t_ble OK');
