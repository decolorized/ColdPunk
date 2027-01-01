// Link to the wallet, protocol 3 (tools/docs/usb_link_protocol.md).
// HID is preferred; the serial port is for boards built without HID.
// Bluetooth carries the same messages: ble.js.
import { part } from './progress.js';
import { Ble } from './ble.js';
import { LinkError } from './linkerror.js';
export { LinkError };
const MAGIC = [0x4d, 0x57, 0x50, 0x4b, 0xc7, 0x3a, 0x5e, 0x91];
const HDR = 20, MAX = 512 * 1024;     // what the device takes now it says itself: info()
export const VID = 0x303a, PIDS = [0x4024, 0x4025, 0x1001];
export const KIND = { OUTPUTS: 0, KEYIMAGES: 1, UNSIGNED: 2, SIGNED: 3, EXPORT: 4, AUTO: 0xfe };
export const STATE = { LOCKED: 0, MENU: 1, WALLET: 2, BUSY: 3 };
const CMD = { INFO: 2, PUT: 3, GET: 4, STATUS: 5, CLEAR: 6, REQ: 7, CHAIN: 8 };


const CRC = new Uint32Array(256).map((_, i) => { for (let k = 0; k < 8; k++) i = i & 1 ? 0xedb88320 ^ (i >>> 1) : i >>> 1; return i; });
export function crc32(b) { let c = ~0; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return ~c >>> 0; }
const view = b => new DataView(b.buffer, b.byteOffset, b.byteLength);

export function build(cmd, arg = 0, payload = new Uint8Array(0)) {
  if (payload.length > MAX) throw new LinkError('tooBig');
  const m = new Uint8Array(HDR + payload.length + 4), v = view(m);
  m.set(MAGIC); m[8] = 3; m[9] = cmd; m[10] = arg;
  v.setUint32(12, payload.length, true);
  v.setUint32(16, crc32(m.subarray(0, 16)), true);
  m.set(payload, HDR);
  v.setUint32(HDR + payload.length, crc32(m.subarray(0, HDR + payload.length)), true);
  return m;
}
// Total length of the message whose valid header starts the buffer, else 0.
function total(b) {
  if (b.length < HDR || MAGIC.some((x, i) => b[i] !== x) || b[8] !== 3) return 0;
  const v = view(b);
  if (v.getUint32(16, true) !== crc32(b.subarray(0, 16))) return 0;
  const n = v.getUint32(12, true);
  return n > MAX ? 0 : HDR + n + 4;
}
export function parse(b) {
  if (!total(b) || total(b) !== b.length) return null;
  const n = b.length - 4;
  return view(b).getUint32(n, true) === crc32(b.subarray(0, n)) ? { cmd: b[9], arg: b[10], payload: b.slice(HDR, n) } : null;
}

export function cobsEncode(d) {
  const out = []; let at = 0, code = 1; out.push(0);
  const flush = () => { out[at] = code; at = out.length; out.push(0); code = 1; };
  d.forEach((x, i) => {
    if (x === 0) flush();
    else { out.push(x); if (++code === 255 && i < d.length - 1) flush(); }
  });
  out[at] = code;
  return Uint8Array.from(out);
}
export function cobsDecode(d) {
  const out = [];
  for (let i = 0; i < d.length;) {
    const c = d[i++];
    if (!c || i + c - 1 > d.length) return null;
    for (let k = 1; k < c; k++) out.push(d[i++]);
    if (c !== 255 && i < d.length) out.push(0);
  }
  return Uint8Array.from(out);
}

class Hid {
  constructor(dev, onMsg, onLost) {
    this.dev = dev; this.buf = null; this.fill = 0;
    this.onReport = e => {
      const r = new Uint8Array(e.data.buffer, e.data.byteOffset, e.data.byteLength);
      if (r[0] !== 0x3f) return;
      const len = r[1] === 0x23 && r[2] === 0x23 ? total(r.subarray(3)) : 0;
      let data = r.subarray(1);
      if (len) { this.buf = new Uint8Array(len); this.fill = 0; data = r.subarray(3); }
      if (!this.buf) return;
      data = data.subarray(0, this.buf.length - this.fill);
      this.buf.set(data, this.fill); this.fill += data.length;
      if (this.fill === this.buf.length) { const m = parse(this.buf); this.buf = null; if (m) onMsg(m); }
    };
    this.onGone = e => { if (e.device === dev) onLost(); };
  }
  async open() {
    if (!this.dev.opened) await this.dev.open();
    this.dev.addEventListener('inputreport', this.onReport);
    navigator.hid.addEventListener('disconnect', this.onGone);
  }
  async send(m) {
    for (let off = 0; off < m.length;) {
      const r = new Uint8Array(63), head = off ? 1 : 3;
      r.fill(0x23, 0, head); r[0] = 0x3f;
      const part = m.subarray(off, off + 63 - head);
      r.set(part, head); off += part.length;
      await this.dev.sendReport(1, r);
    }
  }
  async close() {
    this.dev.removeEventListener('inputreport', this.onReport);
    navigator.hid.removeEventListener('disconnect', this.onGone);
    try { await this.dev.close(); } catch { /* already gone */ }
  }
}

class Serial {
  constructor(port, onMsg, onLost) { Object.assign(this, { port, onMsg, onLost, closing: false }); }
  async open() {
    await this.port.open({ baudRate: 115200, bufferSize: 65536 });
    this.reader = this.port.readable.getReader(); this.writer = this.port.writable.getWriter();
    await this.writer.write(new Uint8Array([0]));
    this.loop = this.read();
  }
  async read() {
    let acc = [];
    try {
      for (;;) {
        const { value, done } = await this.reader.read();
        if (done) break;
        for (const x of value) {
          if (x) { if (acc.length < MAX * 1.02) acc.push(x); continue; }
          const raw = acc.length && cobsDecode(Uint8Array.from(acc)); acc = [];
          const m = raw && parse(raw);
          if (m) this.onMsg(m);
        }
      }
    } catch { /* unplugged */ }
    if (!this.closing) this.onLost();
  }
  async send(m) { const c = cobsEncode(m), f = new Uint8Array(c.length + 1); f.set(c); await this.writer.write(f); }
  async close() {
    this.closing = true;
    try { await this.reader.cancel(); await this.loop; this.reader.releaseLock(); this.writer.releaseLock(); await this.port.close(); } catch { /* already gone */ }
  }
}

const text = b => new TextDecoder().decode(b);
const cstr = b => { const i = b.indexOf(0); return text(i < 0 ? b : b.subarray(0, i)); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

export class Device extends EventTarget {
  constructor() { super(); this.t = null; this.queue = Promise.resolve(); this.lastError = ''; }
  get connected() { return !!this.t; }

  // ask: may show the browser's device chooser (needs a click). ble: see Ble.
  async connect(kind, ask, ble) {
    await this.disconnect();
    const lost = e => { this.t = null; this.wait?.reject(e instanceof LinkError ? e : new LinkError('lost')); this.dispatchEvent(new Event('lost')); };
    const msg = m => this.#onMsg(m);
    if (kind === 'hid') {
      const ok = d => d.vendorId === VID && PIDS.includes(d.productId) && d.collections.some(c => c.usagePage === 0xff00);
      let dev = (await navigator.hid.getDevices()).find(ok);
      if (!dev && ask) dev = (await navigator.hid.requestDevice({ filters: PIDS.map(productId => ({ vendorId: VID, productId, usagePage: 0xff00 })) })).find(ok);
      if (!dev) throw new LinkError('notChosen');
      this.t = new Hid(dev, msg, lost);
    } else if (kind === 'ble') {
      this.t = new Ble(await Ble.choose(), b => { const m = parse(b); if (m) msg(m); }, lost, ble);
    } else {
      const mine = p => { const i = p.getInfo(); return i.usbVendorId === VID && PIDS.includes(i.usbProductId); };
      let port = (await navigator.serial.getPorts()).find(mine);
      if (!port && ask) port = await navigator.serial.requestPort().catch(() => null);
      if (!port) throw new LinkError('notChosen');
      this.t = new Serial(port, msg, lost);
    }
    try { await this.t.open(); this.kind = kind; return await this.info(); }
    catch (e) { await this.disconnect(); throw e instanceof LinkError ? e : new LinkError('open', e.message); }
  }
  async disconnect() { const t = this.t; this.t = null; if (t) await t.close(); }

  #onMsg(m) {
    if (m.cmd === 0x90) {
      const line = text(m.payload);
      if (m.arg === 1) this.lastError = line.replace(/^\[[^\]]*\]\s*/, '');
      this.dispatchEvent(new CustomEvent('log', { detail: { level: m.arg, line } }));
    } else this.wait?.resolve(m);
  }
  call(cmd, arg, payload, ms = 10000) {
    if (this.kind === 'ble') ms *= 3;
    const run = async () => {
      if (!this.t) throw new LinkError('lost');
      let timer;
      const answer = new Promise((resolve, reject) => {
        this.wait = { resolve, reject };
        timer = setTimeout(() => reject(new LinkError('timeout')), ms);
      });
      answer.catch(() => {});
      try {
        await this.t.send(build(cmd, arg, payload), (done, all) => { if (all > 4096) part('sending', done / all); });
        const m = await answer;
        if (m.cmd === 0xff) throw new LinkError(m.arg === 10 ? 'busy' : m.arg === 11 ? 'notOpen' : 'refused', text(m.payload), m.arg);
        return m;
      } finally { clearTimeout(timer); this.wait = null; }
    };
    const p = this.queue.then(run, run);
    this.queue = p.catch(() => {});
    return p;
  }
  async #expect(rsp, ...a) { const m = await this.call(...a); if (m.cmd !== rsp) throw new LinkError('protocol'); return m; }
  async info() {
    const p = (await this.#expect(0x82, CMD.INFO)).payload;
    if (p.length < 128 || p[0] !== 3) throw new LinkError('protocol');
    return { state: p[2], network: p[3], maxPayload: view(p).getUint32(4, true),
      // For an outputs file, from firmware 0.3.89; zero before it and by sound.
      maxFile: Math.min(MAX, view(p).getUint32(98, true) || 1 << 18), maxOutputs: view(p).getUint32(102, true) || 2700,
      unlocked: !!p[9], passphrase: !!p[10],
      fw: cstr(p.subarray(12, 28)), board: cstr(p.subarray(28, 60)), wallet: cstr(p.subarray(60, 92)) };
  }
  async status() {
    const p = (await this.#expect(0x85, CMD.STATUS)).payload, v = view(p);
    if (p.length < 48) throw new LinkError('protocol');
    return { waiting: [0, 1, 2, 3, 4].some(k => v.getUint32(4 * k, true)), outbox: [0, 1, 2, 3, 4].map(k => v.getUint32(20 + 4 * k, true)), state: p[40], request: p[41] };
  }
  get(kind) { return this.#expect(0x84, CMD.GET, kind, undefined, 120000).finally(() => part('receive', 1)).then(m => { if (m.arg !== kind) throw new LinkError('protocol'); return m.payload; }); }
  clear(kind) { return this.#expect(0x83, CMD.CLEAR, kind); }

  // Sends a file or a request and waits until the user has confirmed it on the
  // device. Whatever was left in the outbox earlier is never taken for the
  // answer: it is cleared first (for a signed set only with discard = true).
  // The device keeps a file until its wallet screen (or, over Bluetooth, its
  // Bluetooth screen) is open. That is no refusal: onState('waiting') says so.
  async exchange(start, resultKind, { signal, discard = false, onState } = {}, file) {
    let st = await this.status();
    // A file from an earlier try is still there, and the device takes no other
    // before the person has answered it.
    // If it is this very file, there is nothing to send again.
    const there = s => s.waiting || s.state === STATE.BUSY, again = there(st) && file && this.sent === file;
    for (let told = false; there(st) && !again; st = await this.status()) {
      if (!told) { told = true; onState?.('earlier'); }
      if (signal?.aborted) throw new LinkError('cancelled');
      await sleep(400);
    }
    if (st.state !== STATE.WALLET && !again) throw new LinkError('notOpen');
    if (st.outbox[resultKind]) {
      if (resultKind === KIND.SIGNED && !discard) throw new LinkError('stale');
      await this.clear(resultKind);
    }
    this.lastError = '';
    if (!again) await start();
    this.sent = file;
    onState?.('confirm');
    // Declined or refused: it was busy, then idle twice in a row with no result.
    let busy = false, idle = 0, held = 0;
    for (let n = 0; ; n++) {
      if (signal?.aborted) throw new LinkError('cancelled');
      await sleep(400);
      st = await this.status();
      if (st.outbox[resultKind]) break;
      if (st.waiting) { if (++held === 5) onState?.('waiting'); idle = 0; continue; }
      if (held >= 5) onState?.('confirm');
      held = 0;
      if (st.state === STATE.BUSY || st.request) { busy = true; idle = 0; }
      else if (st.state !== STATE.WALLET) throw new LinkError('closed');
      else if ((busy || this.lastError || n > 12) && ++idle >= 3) { this.sent = null; throw new LinkError('declined', this.lastError); }
    }
    this.sent = null;
    const result = await this.get(resultKind);
    await this.clear(resultKind);
    return result;
  }
  // What this wallet knows of the chain, said right before the outputs: the
  // device keeps its creation block right by it. Firmware before 0.3.74 does
  // not know the command and refuses it: nothing is lost then.
  async chain({ tip, from, first }) {
    const p = new Uint8Array(12), v = view(p);
    v.setUint32(0, tip, true); v.setUint32(4, from, true); v.setUint32(8, first, true);
    try { await this.#expect(0x83, CMD.CHAIN, 0, p); } catch (e) { if (!['refused', 'busy', 'notOpen'].includes(e.code)) throw e; }
  }
  sendFile(file, resultKind, opt) {
    return this.exchange(async () => { if (opt?.chain) await this.chain(opt.chain); await this.#expect(0x83, CMD.PUT, KIND.AUTO, file, 120000); }, resultKind, opt, file);
  }
  async requestViewOnly(opt) {
    const j = await this.exchange(() => this.#expect(0x83, CMD.REQ, 2), KIND.EXPORT, opt);
    return JSON.parse(text(j));
  }
}
