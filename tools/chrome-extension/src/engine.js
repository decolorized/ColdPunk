// The watching side: monero-project's wallet2 (monero-ts, WebAssembly, in a
// worker) with the view key only. It never gets a spend key or a seed.
import { createWalletFull, openWalletFull, LibraryUtils, MoneroKeyImage, MoneroWalletListener } from 'monero-ts';
import { fromHex, toHex, isKind, openKeyImages, outputKeys, signedPayment, withKeyImages } from './monerofile.js';
import { decode } from './address.js';
import { isExtension, loadMonero } from './platform.js';

export const NODES = {
  // The last one does not let web pages read its answers (no CORS), the extension may.
  0: ['https://xmr-node.cakewallet.com:18081', 'https://node.sethforprivacy.com', ...(isExtension ? ['https://monero.stackwallet.com:18081'] : [])],
  1: ['http://127.0.0.1:28081'], 2: ['http://127.0.0.1:38081'],
};
const fail = (code, detail) => { throw Object.assign(new Error(detail || code), { code, detail }); };
const bytes = v => new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
const HF_STOP = 16;                         // the last network version the device can sign for


export async function rpc(node, method, params) {
  const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(node.replace(/\/+$/, '') + '/json_rpc', {
      method: 'POST', signal: ctl.signal, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: '0', method, params }) });
    const j = await r.json();
    if (!j.result) throw 0;
    return j.result;
  } catch { fail('node'); } finally { clearTimeout(t); }
}
// Checks a node before it is used: right network, synchronised.
export async function checkNode(node, network) {
  const i = await rpc(node, 'get_info');
  const net = i.mainnet ? 0 : i.testnet ? 1 : i.stagenet ? 2 : i.nettype === 'fakechain' ? 0 : -1;
  if (net !== network) fail('nodeNetwork');
  if (i.synchronized === false || (i.target_height && i.target_height > i.height + 5)) fail('nodeBehind');
  const hf = await rpc(node, 'hard_fork_info').catch(() => null);
  return { height: i.height, version: hf?.version ?? 0, unsupported: (hf?.version ?? 0) > HF_STOP };
}

export class Engine extends EventTarget {
  constructor(wallet) { super(); this.wallet = wallet; this.progress = null; this.busy = Promise.resolve(); }
  #lock(f) { const p = this.busy.then(f, f); this.busy = p.catch(() => {}); return p; }

  async open(node) {
    LibraryUtils.setWorkerLoader(await loadMonero());
    const { address, network, viewKey, restoreHeight, filePassword } = this.wallet.meta;
    const base = { networkType: network, password: filePassword, server: { uri: node }, proxyToWorker: true };
    const c = await this.wallet.loadCache();
    if (c) try { this.w = await openWalletFull({ ...base, keysData: c.keys, cacheData: c.cache }); } catch (e) { console.warn("saved scan not used, scanning again:", e.message); }
    this.w ??= await createWalletFull({ ...base, primaryAddress: address, privateViewKey: viewKey, restoreHeight });
    if (await this.w.getPrimaryAddress() !== address || !await this.w.isViewOnly()) fail('viewKey');
    const self = this;
    await this.w.addListener(new class extends MoneroWalletListener {
      async onSyncProgress(height, start, end, pct) { self.progress = { height, start, end, pct }; self.dispatchEvent(new Event('progress')); }
      async onBalancesChanged() { self.dispatchEvent(new Event('changed')); }
    }());
  }
  setNode(node) { return this.w.setDaemonConnection({ uri: node }); }
  async save() {
    const [keys, cache] = await this.w.getData();
    await this.wallet.saveCache(bytes(keys), bytes(cache));
  }
  // Saves every few minutes of a long scan: a closed tab costs little.
  async sync() {
    const timer = setInterval(() => this.save().catch(() => {}), 180000);
    try { await this.w.sync(); }
    catch (e) { fail('sync', e.message); }
    finally { clearInterval(timer); this.progress = null; }
    await this.save();
    this.dispatchEvent(new Event('changed'));
  }
  async overview() {
    const [balance, unlocked, txs, outs, height] = await Promise.all([this.w.getBalance(0), this.w.getUnlockedBalance(0),
      this.w.getTxs({ includeOutputs: false }), this.w.getOutputs({}), this.w.getHeight()]);
    const known = o => /[1-9a-f]/.test(o.getKeyImage()?.getHex() ?? '');
    const open = outs.filter(o => !known(o)), unsynced = new Set(open.map(o => o.getTx()?.getHash()));
    return {
      balance, unlocked, height,
      unsynced: open.length, outputs: outs.length,
      history: txs.map(t => {
        const out = t.getOutgoingTransfer(), inc = t.getIncomingTransfers() ?? [];
        return {
          hash: t.getHash(), out: !!out, unsynced: unsynced.has(t.getHash()), fee: t.getFee() ?? 0n,
          amount: out ? out.getAmount() ?? 0n : inc.reduce((s, i) => s + i.getAmount(), 0n),
          to: out?.getDestinations()?.map(d => d.getAddress()) ?? [],
          time: (t.getBlock()?.getTimestamp() ?? t.getReceivedTimestamp() ?? 0) * 1000,
          height: t.getHeight(), confirmations: t.getNumConfirmations() ?? 0, locked: !!t.getIsLocked(), failed: !!t.getIsFailed(),
        };
      }).sort((a, b) => (b.height ?? Infinity) - (a.height ?? Infinity) || b.time - a.time),
    };
  }
  async addresses() { return (await this.w.getSubaddresses(0)).map(s => ({ index: s.getIndex(), address: s.getAddress(), label: s.getLabel() || '', used: !!s.getIsUsed(), received: s.getBalance() ?? 0n })); }
  async newAddress(label) { const s = await this.w.createSubaddress(0, label); await this.save(); return s.getIndex(); }

  // Outputs -> device -> key images: after it the balance is exact.
  syncKeyImages(device, maxPayload, opt) {
    return this.#lock(async () => {
      let file = fromHex(await this.w.exportOutputs(true));
      if (file.length > maxPayload) file = fromHex(await this.w.exportOutputs(false));
      if (file.length > maxPayload) fail('tooBig');
      const KI = 1, answer = await device.sendFile(file, KI, opt);
      return this.#importKeyImages(answer);
    });
  }
  importKeyImageFile(file) { return this.#lock(() => this.#importKeyImages(file)); }
  async #importKeyImages(file) {
    const { viewKey, address } = this.wallet.meta;
    const { offset, images } = openKeyImages(file, viewKey, decode(address).spend);
    if (images.length) await this.w.importKeyImages(images.map(i => new MoneroKeyImage(i.hex, i.signature)), offset);
    await this.save();
    this.dispatchEvent(new Event('changed'));
    return images.length;
  }
  async exportOutputs() { return fromHex(await this.w.exportOutputs(true)); }

  // The unsigned set for the device and what it says, for the review screen.
  prepare({ address, amount, all, priority }) {
    return this.#lock(async () => {
      let txs;
      try {
        txs = all ? await this.w.sweepUnlocked({ accountIndex: 0, address, priority, relay: false })
                  : await this.w.createTxs({ accountIndex: 0, address, amount, priority, relay: false, canSplit: false });
      } catch (e) { fail(/not enough|unlocked/i.test(e.message) ? 'funds' : 'prepare', e.message); }
      const sets = [...new Set(txs.map(t => t.getTxSet()?.getUnsignedTxHex()))];
      if (sets.length !== 1 || !sets[0]) fail('prepare');
      if (txs.length > 4) fail('tooMany');
      const file = fromHex(sets[0]);
      if (!isKind(file, 'unsigned')) fail('version');
      const fee = txs.reduce((s, t) => s + (t.getFee() ?? 0n), 0n);
      const sent = txs.reduce((s, t) => s + (t.getOutgoingAmount?.() ?? 0n), 0n);
      return { file, dests: [{ address, amount: all ? sent : amount }], fee, count: txs.length };
    });
  }
  sign(device, unsigned, opt) { return device.sendFile(unsigned.file, 3, opt); }
  // What the signed file pays, from the file itself.
  read(signed) {
    const { viewKey, network } = this.wallet.meta, { fee, dests } = signedPayment(signed, viewKey), sums = new Map();
    for (const d of dests) {
      const a = decode(d.address);
      if (a?.network !== network || a.spend !== d.spend || a.view !== d.view) fail('version');
      sums.set(d.address, (sums.get(d.address) ?? 0n) + d.amount);
    }
    return { fee, dests: [...sums].map(([address, amount]) => ({ address, amount })) };
  }
  // Only now anything reaches the network.
  send(signed) {
    return this.#lock(async () => {
      if (!isKind(signed, 'signed')) fail('wrongFile');
      const { viewKey } = this.wallet.meta, known = new Map((await this.w.getOutputs({})).map(o => [o.getStealthPublicKey(), o.getKeyImage()?.getHex()]));
      const images = outputKeys(fromHex(await this.w.exportOutputs(true)), viewKey).map(k => known.get(k));
      if (images.every(Boolean)) signed = withKeyImages(signed, viewKey, images);
      let hashes;
      try { hashes = await this.w.submitTxs(toHex(signed)); } catch (e) { fail('submit', e.message); }
      await this.save();
      this.dispatchEvent(new Event('changed'));
      return hashes;
    });
  }
  async close() { const w = this.w; this.w = null; if (w) { await w.close(false).catch(() => {}); await LibraryUtils.terminateWorker(); } }
}
