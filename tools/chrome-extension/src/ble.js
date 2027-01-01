// Bluetooth LE link CPB1 (tools/docs/ble_link.md, ble_client.md), handshake 2:
// the device shows a 6-digit code, the person types it here, and the device
// checks it (PAKE). A paired computer connects without the code (§8.8).
// Protocol 3 messages travel sealed inside.
import { part } from './progress.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { extract, expand } from '@noble/hashes/hkdf.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { LinkError } from './linkerror.js';
import { VERSION } from './platform.js';

const uuid = x => 'ac44b99c-f74b-4a07-8bda-81662550edd' + x;
const SVC = uuid('8'), RX = uuid('9'), TX = uuid('a'), INFO = uuid('b');
const DATA = 1, CREDIT = 2, CLOSE = 3;
const HELLO = 1, HELLO_R = 2, CONFIRM = 3, ABORT = 4, SEALED = 0x10;
const IN = { CONFIRMED: 1, LINK: 2, CLOSE: 3, OFFER: 4, PAIRED: 5 };
const R = { USER: 2, VERSION: 3, TIMEOUT: 5, CRYPTO: 6, FORMAT: 7, NAME: 8, CODE: 9, PAIR: 10 };
const W0 = 4096, MAX_BODY = 600000, WINDOW = MAX_BODY + 64;
const T_CONNECT = 30000, T_ANSWER = 10000, T_CODE = 115000, TRIES = 3;
// Chrome does not tell the MTU. 20 bytes always fit; after that a frame is
// never longer than the longest one the device has sent, as it fills its MTU.
const FRAME_MIN = 20, FRAME_MAX = 244;

const enc = new TextEncoder(), dec = new TextDecoder();
const cat = (...a) => { const r = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { r.set(x, i); i += x.length; } return r; };
const u16 = n => Uint8Array.of(n & 255, n >> 8 & 255);
const u32 = n => Uint8Array.of(n & 255, n >>> 8 & 255, n >>> 16 & 255, n >>> 24);
const u64 = n => cat(u32(n), u32(0));
const lv = b => cat(Uint8Array.of(b.length), b);
const view = b => new DataView(b.buffer, b.byteOffset, b.byteLength);
const same = (a, b) => { let d = a.length ^ b.length; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
const random = n => crypto.getRandomValues(new Uint8Array(n));
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---- crypto: src/crypto/pake.c and pair.c of the firmware
const P = 2n ** 255n - 19n, J = 486662n;
const mod = a => ((a % P) + P) % P;
function pow(b, e) { let r = 1n; for (b = mod(b); e; e >>= 1n) { if (e & 1n) r = r * b % P; b = b * b % P; } return r; }
function elligator2(b) {
  let r = 0n;
  for (let i = 31; i >= 0; i--) r = r << 8n | BigInt(i === 31 ? b[i] & 127 : b[i]);
  const x = mod(-J * pow(1n + 2n * r * r, P - 2n)), leg = pow(x * (x * (x + J) + 1n), (P - 1n) / 2n);
  let u = leg === 0n || leg === 1n ? x : mod(-x - J);
  return Uint8Array.from({ length: 32 }, () => { const v = Number(u & 255n); u >>= 8n; return v; });
}
// Refuses an all-zero result, as the protocol requires.
const dh = (k, u) => { try { return x25519.scalarMult(k, u); } catch { throw new LinkError('crypto'); } };
export const generator = (code, name, sid) => elligator2(sha512(cat(enc.encode('ColdPunk-PAKE-1'), lv(enc.encode(code)), lv(enc.encode('cpb2 ' + name)), lv(sid))).subarray(0, 32));
export const pakeKey = (y, Ydev, Ypc, sid) => sha512(cat(enc.encode('ColdPunk-PAKE-1 isk'), lv(sid), dh(y, Ydev), Ypc, Ydev)).slice(0, 32);
export const pairKey = (e, priv, Edev, Sdev, Epc, sid) => sha512(cat(enc.encode('ColdPunk-pair-1 isk'), lv(sid), dh(e, Edev), dh(e, Sdev), dh(priv, Edev), Epc, Edev)).slice(0, 32);
export const publicKey = k => x25519.getPublicKey(k);
export const pcId = pub => sha256(cat(enc.encode('ColdPunk pair id'), pub)).slice(0, 8);
export function sessionKeys(isk, hello, helloR, paired) {
  const r = cat(helloR.subarray(0, 50), helloR.subarray(66));
  const th = sha256(cat(enc.encode(paired ? 'ColdPunk-ble-v2p' : 'ColdPunk-ble-v2'), u32(hello.length), hello, u32(r.length), r));
  const prk = extract(sha256, isk, th), k = (s, n) => expand(sha256, prk, enc.encode(s), n);
  return { out: k('cpb2 key pc->dev', 32), in: k('cpb2 key dev->pc', 32), tagDev: k('cpb2 confirm dev', 16), tagPc: k('cpb2 confirm pc', 16) };
}
const cipher = (key, id, ctr) => chacha20poly1305(key, cat(new Uint8Array(4), u64(ctr)), cat(enc.encode('CPB1'), u32(id), Uint8Array.of(SEALED), u64(ctr)));
export const sealBody = (key, id, ctr, inner) => cat(u64(ctr), cipher(key, id, ctr).encrypt(inner));
export function openBody(key, id, ctr, body) {
  if (body.length < 25 || !same(body.subarray(0, 8), u64(ctr))) throw new LinkError('crypto');
  try { return cipher(key, id, ctr).decrypt(body.subarray(8)); } catch { throw new LinkError('crypto'); }
}
const hexOf = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g) ?? [], x => parseInt(x, 16));

// This computer's pairing: its private key and the devices that remember it.
export const newPairing = () => ({ priv: hexOf(random(32)), devs: [] });
const idIn = name => /^ColdPunk ([0-9A-F]{4}-[0-9A-F]{4})$/.exec(name)?.[1];

// ---- one GATT connection: frames, credits, records
class Session {
  constructor(gatt, onLost) {
    Object.assign(this, { gatt, onLost, writes: Promise.resolve(), sends: Promise.resolve(), seqOut: 0, seqIn: 0, sent: 0, limit: W0, consumed: 0, taken: 0, granted: WINDOW,
      longest: FRAME_MIN, head: [], body: null, fill: 0, records: [], failed: null, ctrOut: 0, ctrIn: 0 });
    this.gone = () => this.fail(new LinkError('lost'));
    gatt.device.addEventListener('gattserverdisconnected', this.gone);
  }
  async open() {
    const s = await this.gatt.getPrimaryService(SVC);
    this.rx = await s.getCharacteristic(RX); this.tx = await s.getCharacteristic(TX);
    const i = new Uint8Array((await (await s.getCharacteristic(INFO)).readValue()).buffer);
    if (dec.decode(i.subarray(0, 4)) !== 'CPB1' || i.length < 12) throw new LinkError('protocol');
    if (i[4] !== 2 || i[6] !== 3) throw new LinkError('protocol');
    this.pairs = !!(i[5] & 2);
    this.onValue = e => { const v = e.target.value; this.frame(new Uint8Array(v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength))); };
    this.tx.addEventListener('characteristicvaluechanged', this.onValue);
    await this.tx.startNotifications();
    await this.write(cat(Uint8Array.of(CREDIT), u32(0), u32(WINDOW)));
  }
  fail(e) {
    if (this.failed) return;
    this.failed = e; this.wakeRecord?.(); this.wakeCredit?.();
    if (this.onMsg) this.onLost(e);
    this.end();
  }
  end() {
    this.failed ??= new LinkError('lost');
    this.gatt.device.removeEventListener('gattserverdisconnected', this.gone);
    this.tx?.removeEventListener('characteristicvaluechanged', this.onValue);
    this.keys = null;
    if (this.gatt.connected) this.gatt.disconnect();
  }
  // One GATT operation at a time, in order.
  write(f) {
    const p = this.writes.then(() => { if (this.failed) throw this.failed; return this.rx.writeValueWithoutResponse(f); });
    this.writes = p.catch(e => this.fail(e instanceof LinkError ? e : new LinkError('lost', e.message)));
    return p;
  }
  frame(f) {
    if (this.failed) return;
    try {
      this.longest = Math.min(FRAME_MAX, Math.max(this.longest, f.length));
      if (f[0] === DATA && f.length > 3) {
        if (view(f).getUint16(1, true) !== this.seqIn) throw new LinkError('protocol');
        this.seqIn = this.seqIn + 1 & 0xffff;
        this.taken += f.length - 3;
        if (this.taken > this.granted) throw new LinkError('protocol');
        this.feed(f.subarray(3));
        const done = this.taken - this.fill - this.head.length;       // whole records only
        if (!this.failed && done + WINDOW - this.granted >= WINDOW / 2) {
          this.granted = done + WINDOW;
          this.write(cat(Uint8Array.of(CREDIT), u32(done), u32(WINDOW))).catch(() => {});
        }
      } else if (f[0] === CREDIT && f.length >= 9) {
        const c = view(f).getUint32(1, true), w = view(f).getUint32(5, true);
        if (c < this.consumed || c + w < this.limit) throw new LinkError('protocol');
        this.consumed = c; this.limit = c + w; this.wakeCredit?.();
      } else if (f[0] === CLOSE) this.fail(new LinkError('lost'));
      else throw new LinkError('protocol');
    } catch (e) { this.fail(e); }
  }
  feed(b) {
    while (b.length) {
      if (!this.body) {
        const n = Math.min(5 - this.head.length, b.length);
        this.head.push(...b.subarray(0, n)); b = b.subarray(n);
        if (this.head.length < 5) return;
        const len = view(Uint8Array.from(this.head)).getUint32(1, true);
        if (![HELLO_R, ABORT, SEALED].includes(this.head[0]) || !len || len > MAX_BODY) throw new LinkError('protocol');
        this.body = new Uint8Array(len); this.fill = 0;
      }
      const n = Math.min(this.body.length - this.fill, b.length);
      this.body.set(b.subarray(0, n), this.fill); this.fill += n; b = b.subarray(n);
      if (this.onMsg && this.body.length > 4096) part('receive', this.fill / this.body.length);
      if (this.fill < this.body.length) return;
      const r = { type: this.head[0], body: this.body };
      this.head = []; this.body = null; this.fill = 0;
      if (this.onMsg) this.sealed(r);
      else { this.records.push(r); this.wakeRecord?.(); }
    }
  }
  async record(ms) {
    let timer;
    const late = new Promise(r => { timer = setTimeout(r, ms); });
    while (!this.records.length && !this.failed) if (await Promise.race([new Promise(r => { this.wakeRecord = () => r(false); }), late.then(() => true)])) break;
    clearTimeout(timer);
    const r = this.records.shift();
    if (!r) throw this.failed ?? new LinkError('timeout');
    return r;
  }
  // Records never mix: the next one waits for the one before it.
  send(...a) {
    const p = this.sends.then(() => this.#send(...a));
    this.sends = p.catch(() => {});
    return p;
  }
  async #send(type, body, progress) {
    const b = cat(Uint8Array.of(type), u32(body.length), body);
    for (let i = 0; i < b.length;) {
      while (this.sent >= this.limit && !this.failed) await new Promise(r => { this.wakeCredit = r; });
      if (this.failed) throw this.failed;
      const n = Math.min(this.longest - 3, b.length - i, this.limit - this.sent), f = cat(Uint8Array.of(DATA), u16(this.seqOut), b.subarray(i, i + n));
      this.seqOut = this.seqOut + 1 & 0xffff; this.sent += n; i += n;
      await this.write(f);
      progress?.(i, b.length);
    }
  }
  seal(inner, progress) { return this.send(SEALED, sealBody(this.keys.out, this.id, this.ctrOut++, inner), progress); }
  // From here on every record goes to onMsg, those already received too.
  start(onMsg) {
    this.onMsg = onMsg;
    try { for (const r of this.records.splice(0)) this.sealed(r); } catch (e) { this.fail(e); }
  }
  // Opens one record of the confirmed session.
  sealed(r) {
    if (r.type !== SEALED) throw new LinkError('crypto');
    const inner = openBody(this.keys.in, this.id, this.ctrIn++, r.body);
    if (inner[0] === IN.LINK) this.onMsg(inner.slice(1));
    else if (inner[0] === IN.PAIRED && inner.length === 33 && this.offered) this.onPaired(inner.slice(1));
    else if (inner[0] === IN.CLOSE) this.fail(new LinkError('lost'));
    else if (inner[0] !== IN.PAIRED) throw new LinkError('protocol');
  }
  async abort(reason, code) {
    try { await this.send(ABORT, Uint8Array.of(reason)); await sleep(100); } catch { /* the link is already gone */ }
    this.end();
    throw new LinkError(code);
  }

  // HELLO, HELLO_R, CONFIRM, CONFIRMED. secret: { code } or { priv, devs }.
  async handshake(name, program, secret) {
    const paired = !!secret.priv, y = random(32), nonce = random(16);
    do this.id = view(random(4)).getUint32(0, true); while (!this.id);
    const sid = cat(u32(this.id), nonce), Y = paired ? publicKey(y) : dh(y, generator(secret.code, name, sid));
    const hello = cat(Uint8Array.of(2, paired ? 1 : 0), sid, Y, paired ? pcId(publicKey(secret.priv)) : [], lv(enc.encode(program).subarray(0, 32)));
    await this.send(HELLO, hello);
    let r = await this.record(T_ANSWER);
    const refused = b => { this.end(); return new LinkError(paired && [R.PAIR, R.VERSION].includes(b[0]) ? 'unpaired' : b[0] === R.CODE ? 'code' : b[0] === R.VERSION ? 'protocol' : 'lost'); };
    if (r.type === ABORT) throw refused(r.body);
    const a = r.body;
    if (r.type !== HELLO_R || a.length < 68 || a[0] !== 2 || a[1] !== hello[1] || a[66] !== 3 || a.length !== 68 + a[67]) return this.abort(R.FORMAT, 'protocol');
    if (dec.decode(a.subarray(68)) !== name) return this.abort(R.NAME, 'otherDevice');
    const Ydev = a.slice(2, 34), tag = a.subarray(50, 66);
    let keys;
    try {
      if (!paired) { const k = sessionKeys(pakeKey(y, Ydev, Y, sid), hello, a, false); if (same(k.tagDev, tag)) keys = k; }
      else for (const s of secret.devs) { const k = sessionKeys(pairKey(y, secret.priv, Ydev, s, Y, sid), hello, a, true); if (same(k.tagDev, tag)) { keys = k; break; } }
    } catch { return this.abort(R.CRYPTO, 'crypto'); }
    // The device did not prove the same code, or the key kept for it.
    if (!keys) return this.abort(paired ? R.PAIR : R.CODE, paired ? 'pairFail' : 'code');
    await this.send(CONFIRM, keys.tagPc);
    r = await this.record(T_ANSWER);
    if (r.type === ABORT) throw refused(r.body);
    if (r.type !== SEALED) return this.abort(R.FORMAT, 'protocol');
    this.keys = keys;
    const c = openBody(keys.in, this.id, this.ctrIn++, r.body), dev = dec.decode(c.subarray(2, 2 + c[1]));
    if (c[0] !== IN.CONFIRMED || c[1] > 16 || c.length < 2 + c[1]) throw new LinkError('crypto');
    if (idIn(name) && idIn(name) !== dev) throw new LinkError('otherDevice');
    return { dev, canPair: !!(c[2 + c[1]] & 1) };
  }
}

// The transport for link.js. opt: askCode(attempt, name, signal) returns six
// digits or null; pairing (newPairing()); savePairing(); onPairing('offer' | 'done' | 'forgotten').
export class Ble {
  constructor(dev, onMsg, onLost, opt) { Object.assign(this, { dev, onMsg, onLost, opt, name: dev.name }); }
  static async choose() {
    // Some browsers leave the question without an answer: then just try.
    const has = navigator.bluetooth && await Promise.race([navigator.bluetooth.getAvailability(), sleep(5000).then(() => true)]);
    if (!has) throw new LinkError('noBluetooth');
    let dev;
    try { dev = await navigator.bluetooth.requestDevice({ filters: [{ namePrefix: 'ColdPunk ' }], optionalServices: [SVC] }); }
    // Brave refuses every page at once, without a window, until its flag is set.
    catch (e) { throw new LinkError(/disabled/i.test(e.message) ? 'bleOff' : e.name === 'NotFoundError' ? 'bleNotChosen' : 'bleOpen', e.message); }
    return dev;
  }
  async open() {
    const { pairing } = this.opt;
    for (let attempt = 0; ;) {
      const id = idIn(this.name), known = pairing.devs.filter(d => !id || d.id === id);
      const s = this.s = await this.#link();
      try {
        const paired = s.pairs && known.length;
        const secret = paired ? { priv: unhex(pairing.priv), devs: known.map(d => unhex(d.key)) } : { code: await this.#code(s, attempt) };
        const { dev, canPair } = await s.handshake(this.name, `ColdPunk Wallet ${VERSION}`, secret);
        s.onPaired = async key => {
          pairing.devs = pairing.devs.filter(d => d.id !== dev && d.key !== hexOf(key)).concat({ id: dev, key: hexOf(key) });
          await this.opt.savePairing(); this.opt.onPairing('done');
        };
        s.offered = !paired && canPair;
        s.start(this.onMsg);
        if (s.offered) {
          await s.seal(cat(Uint8Array.of(IN.OFFER), publicKey(unhex(pairing.priv)), lv(enc.encode('Chrome'))));
          this.opt.onPairing('offer');
        }
        return;
      } catch (e) {
        s.end();
        if (e.code === 'unpaired') {
          // The pairing was deleted on the device: forget it here and ask for the code.
          pairing.devs = pairing.devs.filter(d => !known.includes(d));
          await this.opt.savePairing(); this.opt.onPairing('forgotten');
        } else if (e.code !== 'code' || ++attempt >= TRIES) throw e;
        await sleep(700);                              // the device starts to advertise again
      }
    }
  }
  async #link() {
    const { gatt } = this.dev;
    let timer;
    const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('timeout')), T_CONNECT); });
    let s;
    try {
      await Promise.race([gatt.connect(), late]);
      s = new Session(gatt, this.onLost);
      await Promise.race([s.open(), late]);
      return s;
    } catch (e) { s ? s.end() : gatt.disconnect(); throw e instanceof LinkError ? e : new LinkError('bleOpen', e.message); }
    finally { clearTimeout(timer); }
  }
  async #code(s, attempt) {
    const stop = new AbortController(), timer = setTimeout(() => stop.abort(), T_CODE);
    s.wakeRecord = () => stop.abort();                 // the device ended the connection
    const code = await this.opt.askCode(attempt, this.name, stop.signal);
    clearTimeout(timer);
    if (s.failed) throw s.failed;
    if (code == null) await s.abort(stop.signal.aborted ? R.TIMEOUT : R.USER, stop.signal.aborted ? 'codeLate' : 'cancelledHere');
    return code;
  }
  send(m, progress) { return this.s.seal(cat(Uint8Array.of(IN.LINK), m), progress); }
  async close() {
    const s = this.s;
    if (!s || s.failed) return;
    const { keys } = s;
    s.onMsg = null;                                    // the end is wanted: no "lost" event
    if (keys) await Promise.race([s.seal(Uint8Array.of(IN.CLOSE, 0)).then(() => sleep(100)), sleep(1500)]).catch(() => {});
    s.end();
  }
}
