// The watching side: monero-project's wallet2 (monero-ts, WebAssembly, in a
// worker) with the view key only. It never gets a spend key or a seed.
import { createWalletFull, openWalletFull, LibraryUtils, MoneroKeyImage, MoneroWalletListener } from 'monero-ts';
import { fromHex, toHex, isKind, forgetKey, openKeyImages, outputKeys, outputRange, splitOutputs, DEVICE_OUTPUTS, prepareKey, ready, signedPayment, withKeyImages } from './monerofile.js';
import { decode, encode } from './address.js';
import { drawn, failed, step } from './progress.js';
import { isExtension, loadMonero } from './platform.js';

export const NODES = {
  // The last one does not let web pages read its answers (no CORS), the extension may.
  0: ['https://xmr-node.cakewallet.com:18081', 'https://node.sethforprivacy.com', ...(isExtension ? ['https://monero.stackwallet.com:18081'] : [])],
  1: ['http://127.0.0.1:28081'], 2: ['http://127.0.0.1:38081'],
};
const fail = (code, detail) => { throw Object.assign(new Error(detail || code), { code, detail }); };
const bytes = v => new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
// How far a scan looks: accounts in a row and addresses in each. The defaults are
// those of the Monero programs and of the device. Every address is a key to compute.
export const LOOK = { accounts: 50, subaddresses: 200, max: 100000 };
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

// The last block before a moment (seconds), up to an hour early. Blocks come
// every two minutes on average, so a few steps are enough.
// About when a block of the main network was made, in ms: 120.15 s each since
// March 2016, a few days off at most. Only to be shown.
export const timeOf = h => (h > 1009827 ? 1458748658 + (h - 1009827) * 120.15 : 1397818193 + h * 60.34) * 1000;
export async function heightAt(node, time, height) {
  let lo = 0, hi = height - 1, at = hi;
  for (let k = 0; hi - lo > 1; k++) {
    const { block_header: b } = await rpc(node, 'get_block_header_by_height', { height: at });
    if (!Number.isFinite(b?.timestamp)) fail('node');
    const late = b.timestamp - time;
    if (late <= 0 && late > -3600) return at;
    if (late > 0) hi = at; else lo = at;
    const guess = k < 10 ? at - Math.ceil(late / 120) - 10 : (lo + hi) >> 1;
    at = Math.min(hi - 1, Math.max(lo + 1, guess));
  }
  return lo;
}

export class Engine extends EventTarget {
  constructor(wallet) { super(); this.wallet = wallet; this.progress = null; this.busy = Promise.resolve(); }
  async #quiet() {
    this.hold = new Promise(r => { this.go = r; });
    if (!this.piece) return;
    step('waitScan'); this.#stop();
    const again = setInterval(() => this.w?.stopSyncing().catch(() => {}), 2000);     // one that came too early is not heard
    try { await this.piece; } finally { clearInterval(again); }
  }
  #free() { this.hold = null; this.go?.(); }
  // The library answers nothing before a piece of the scan ends. So the piece is
  // asked to end now, and the next one waits until f is done.
  #lock(f) {
    const run = async () => {
      try { await this.#quiet(); const r = await f(); step(null); return r; } catch (e) { failed(); throw e; } finally { this.#free(); }
    };
    const p = this.busy.then(run, run); this.busy = p.catch(() => {}); return p; }

  async open(node) {
    const begun = Date.now(), times = this.times = {};
    step('engine'); LibraryUtils.setWorkerLoader(await loadMonero()); times.load = Date.now() - begun;
    const { address, network, viewKey, restoreHeight, filePassword, look = LOOK, made = 1 } = this.wallet.meta;
    const base = { networkType: network, password: filePassword, server: { uri: node }, proxyToWorker: true };
    const c = await this.wallet.loadCache();
    if (c) step('restore', 0, 1 + (c.cache.length >> 16));
    if (c) try { this.w = await openWalletFull({ ...base, keysData: c.keys, cacheData: c.cache }); } catch (e) { console.warn("saved scan not used, scanning again:", e.message); }
    if (!this.w) {
      step('addresses', look.accounts * look.subaddresses);
      this.w = await createWalletFull({ ...base, primaryAddress: address, privateViewKey: viewKey, restoreHeight, accountLookahead: look.accounts, subaddressLookahead: look.subaddresses });
      for (let n = 1; n < made; n++) await this.w.createAccount();       // those the user has added, paid or not
      this.fresh = true;
    }
    times.open = Date.now() - begun - times.load;
    if (await this.w.getPrimaryAddress() !== address || !await this.w.isViewOnly()) fail('viewKey');
    // Saved at once: a page loaded again must not compute the addresses again.
    if (this.fresh) { step('saving'); await this.save(); } else { const h = await this.w.getHeight(); if (h > restoreHeight + 1) this.reached = h; }
    const self = this, part = (h, end) => Math.min(1, Math.max(0, h - restoreHeight) / Math.max(1, end - restoreHeight));
    await this.w.addListener(new class extends MoneroWalletListener {
      async onSyncProgress(height, start, end) { start = self.from ??= start; if (height > start) { self.first ||= Date.now(); self.times.first ??= self.first - self.begun; } self.progress = { height, start, end, pct: part(height, end) }; self.dispatchEvent(new Event('progress')); }
      async onBalancesChanged() { self.dispatchEvent(new Event('changed')); }
    }());
  }
  setNode(node) { return this.w.setDaemonConnection({ uri: node }); }
  async save() {
    const [keys, cache] = await this.w.getData();
    await this.wallet.saveCache(bytes(keys), bytes(cache));
  }
  // A second call joins the scan that is already running.
  sync() { return this.syncing ??= this.#sync().finally(() => { this.syncing = null; }); }
  // The library writes out a wallet only between scans. So a long scan is made
  // of pieces with a save after each: a closed tab costs the last piece only.
  async #sync() {
    let pause = 15000, timer, more, over;
    try {
      do {
        while (this.hold) await this.hold;
        this.piece = new Promise(r => { over = r; });
        this.cut = false; this.first = 0;
        const begun = this.begun = Date.now();
        // Every piece asks the node again for the blocks it had ready. Where
        // the first of them take long to come, the pieces are longer, but only
        // up to a limit: on a slow phone minutes of work were lost otherwise.
        // The first piece ends soon after its first block.
        timer = setInterval(() => { const now = Date.now(), wait = this.first - begun; if (this.first && now - begun > pause && (!this.savedAt || now - this.first > Math.min(12 * wait, Math.max(120000, 3 * wait)))) this.#stop(); }, 1000);
        try { await this.w.sync(); } finally { clearInterval(timer); }
        more = this.cut && !!this.w;
        const t = Date.now(), at = this.progress?.height; await this.save(); this.savedAt = Date.now();
        if (at) this.reached = at;
        this.piece = null; over();
        this.dispatchEvent(new Event('saved')); this.dispatchEvent(new Event('progress'));
        pause = Math.min(180000, Math.max(60000, 20 * (this.savedAt - t)));      // a big wallet takes a while to write
      } while (more);
    } catch (e) {
      await this.save().catch(() => {});                       // what was scanned before the node was lost
      fail('sync', e.message);
    } finally { this.piece = null; over?.(); this.from = null; this.progress = null; this.dispatchEvent(new Event('saved')); this.dispatchEvent(new Event('progress')); }
    this.dispatchEvent(new Event('changed'));
  }
  #stop() { if (!this.cut) { this.cut = true; this.w?.stopSyncing().catch(() => {}); } }
  // Writes a running scan now: before the page is hidden or the wallet is left.
  checkpoint() {
    if (!this.syncing) return this.save();
    const done = new Promise(r => this.addEventListener('saved', r, { once: true }));
    this.#stop(); return done;
  }
  // Every account is shown on its own: its balance, its history, its addresses.
  async overview() {
    const [accounts, txs, outs, height] = await Promise.all([this.w.getAccounts(), this.w.getTxs({ includeOutputs: false }), this.w.getOutputs({}), this.w.getHeight()]);
    const known = o => /[1-9a-f]/.test(o.getKeyImage()?.getHex() ?? '');
    const open = outs.filter(o => !known(o)), unsynced = new Set(open.map(o => o.getTx()?.getHash() + o.getAccountIndex()));
    // A payment between two accounts is in the history of both.
    const line = (t, index) => {
      const spent = t.getOutgoingTransfer(), out = spent?.getAccountIndex() === index ? spent : null, inc = (t.getIncomingTransfers() ?? []).filter(i => i.getAccountIndex() === index);
      return (out || inc.length > 0) && {
        hash: t.getHash(), out: !!out, unsynced: unsynced.has(t.getHash() + index), fee: t.getFee() ?? 0n,
        amount: out ? out.getAmount() ?? 0n : inc.reduce((s, i) => s + i.getAmount(), 0n),
        at: inc.map(i => ({ index: i.getSubaddressIndex(), address: i.getAddress(), amount: i.getAmount() })).sort((a, b) => a.index - b.index),
        to: out?.getDestinations()?.map(d => d.getAddress()) ?? [],
        time: (t.getBlock()?.getTimestamp() ?? t.getReceivedTimestamp() ?? 0) * 1000,
        height: t.getHeight(), confirmations: t.getNumConfirmations() ?? 0, locked: !!t.getIsLocked(), pool: !!t.getInTxPool(), need: t.getIsMinerTx() ? 60 : 10, failed: !!t.getIsFailed(),
      };
    };
    this.outputs = outs.length;
    return {
      height, unsynced: open.length, outputs: outs.length,
      accounts: accounts.map(a => ({
        index: a.getIndex(), balance: a.getBalance() ?? 0n, unlocked: a.getUnlockedBalance() ?? 0n, unsynced: open.filter(o => o.getAccountIndex() === a.getIndex()).length,
        unsure: new Set(open.filter(o => o.getAccountIndex() === a.getIndex()).map(o => o.getSubaddressIndex())),   // addresses whose coins the device has not checked
        history: txs.map(t => line(t, a.getIndex())).filter(Boolean).sort((a, b) => (b.height ?? Infinity) - (a.height ?? Infinity) || b.time - a.time),
      })),
    };
  }
  newAccount() {
    return this.#lock(async () => {
      step('addresses', (this.wallet.meta.look ?? LOOK).subaddresses);
      const index = (await this.w.createAccount()).getIndex();
      step('saving'); await this.save(); await this.wallet.setMeta({ made: Math.max(this.wallet.meta.made ?? 1, index + 1) });
      return index;
    });
  }
  addresses(account) { return this.#lock(async () => { step('list'); return (await this.w.getSubaddresses(account)).map(s => ({ index: s.getIndex(), address: s.getAddress(), label: s.getLabel() || '', balance: s.getBalance() ?? 0n })); }); }
  newAddress(account, label) { return this.#lock(async () => { step('address'); const s = await this.w.createSubaddress(account, label); step('saving'); await this.save(); return s.getIndex(); }); }

  // All outputs, if the device can take them at once. Otherwise only those it
  // has not checked yet, in as many files as it takes; all in the same way
  // when it has checked every one. A few that it knows go along: the change of
  // a payment tells it that the payment is in the chain.
  async #parts(maxBytes = 1 << 18, most = DEVICE_OUTPUTS) {
    const { viewKey } = this.wallet.meta, file = await this.#outputs();
    if (file.length < 190000) return [file];                // certainly fewer than it takes
    await this.#key();
    const all = splitOutputs(file, viewKey, maxBytes, 0, most);
    if (all.length === 1) return all;
    const { offset, count } = outputRange(fromHex(await this.w.exportOutputs(false)), viewKey);
    return count && offset > 200 ? splitOutputs(file, viewKey, maxBytes, offset - 200, most) : all;
  }
  // For the card and the QR codes: what every firmware takes.
  exportParts() { return this.#lock(() => this.#parts()); }

  // Outputs -> device -> key images: after it the balance is exact. A large
  // wallet needs several rounds, and the device asks about each. What a round
  // brought is kept: after a refusal the next try goes on from there.
  syncKeyImages(device, { onPart, ...opt }) {
    return this.#lock(async () => {
      const { maxFile, maxOutputs } = await device.info(), files = await this.#parts(maxFile, maxOutputs), all = files.length;
      // Block numbers for the device's creation block: how far the scan is, where it began, the first payment.
      const paid = (await this.w.getTxs({ includeOutputs: false })).map(t => t.getHeight()).filter(Boolean);
      const chain = { tip: await this.w.getHeight(), from: this.wallet.meta.restoreHeight || 1, first: paid.length ? Math.min(...paid) : 0 };
      const KI = 1; let done = 0, n = 0;
      try {
        for (; done < all; done++) {
          onPart?.(done + 1, all);
          n += await this.#importKeyImages(await this.#ask(device, files[done], KI, { ...opt, chain: done ? undefined : chain }));
        }
      } catch (e) { if (done) e.rounds = [done, all]; throw e; }
      return n;
    });
  }
  // How far the scan is and the first payment it has found, 0 for none.
  scanned() {
    return this.#lock(async () => {
      const paid = (await this.w.getTxs({ includeOutputs: false })).map(t => t.getHeight()).filter(Boolean);
      return { height: await this.w.getHeight(), first: paid.length ? Math.min(...paid) : 0 };
    });
  }
  importKeyImageFile(file) { return this.#lock(() => this.#importKeyImages(file)); }
  async #importKeyImages(file) {
    const { viewKey, address } = this.wallet.meta;
    await this.#key();
    const { offset, images } = openKeyImages(file, viewKey, decode(address).spend);
    step('images', images.length);
    if (images.length) await this.w.importKeyImages(images.map(i => new MoneroKeyImage(i.hex, i.signature)), offset);
    step('saving'); await this.save();
    this.dispatchEvent(new Event('changed'));
    return images.length;
  }
  async #outputs(name = 'outputs') { step(name, this.outputs ?? 0, 1 + (this.outputs ?? 0) / 100); return fromHex(await this.w.exportOutputs(true)); }
  // The key of the exchange files, once. It is computed on this very page.
  async #key() { const { viewKey } = this.wallet.meta; if (ready(viewKey)) return; step('key'); await drawn(); prepareKey(viewKey); }
  // While the device is asked there is no step of ours: the person acts, and
  // that can take minutes. The scan goes on meanwhile.
  async #ask(device, file, kind, opt) { step(null); this.#free(); const f = await device.sendFile(file, kind, opt); await this.#quiet(); return f; }

  // The unsigned set for the device and what it says, for the review screen.
  // One payment spends the money of one account; the change stays there.
  prepare({ account, address, amount, all, priority }) {
    return this.#lock(async () => {
      let txs; step('building');
      try {
        txs = all ? await this.w.sweepUnlocked({ accountIndex: account, address, priority, relay: false })
                  : await this.w.createTxs({ accountIndex: account, address, amount, priority, relay: false, canSplit: false });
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
  async sign(device, unsigned, opt) { try { step(null); const f = await device.sendFile(unsigned.file, 3, opt); await this.#key(); step(null); return f; } catch (e) { failed(); throw e; } }
  // What the signed file pays, from the file itself.
  async read(signed) {
    if (!isKind(signed, 'signed')) fail('wrongFile');
    try { await this.#key(); } finally { step(null); }
    const { viewKey, network } = this.wallet.meta, { fee, dests } = signedPayment(signed, viewKey), sums = new Map();
    for (const d of dests) {
      // A payment of the whole balance carries only the keys (of an integrated address too).
      d.address ||= encode(network, d.sub ? 'subaddress' : 'standard', d.spend, d.view);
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
      const file = await this.#outputs('coins'); await this.#key();
      const images = outputKeys(file, viewKey).map(k => known.get(k));
      if (images.every(Boolean)) signed = withKeyImages(signed, viewKey, images);
      let hashes; step('submit');
      try { hashes = await this.w.submitTxs(toHex(signed)); } catch (e) { fail('submit', e.message); }
      step('saving'); await this.save();
      this.dispatchEvent(new Event('changed'));
      return hashes;
    });
  }
  // Nothing is written here, so a worker that does not answer is simply stopped.
  async close() { forgetKey(); const w = this.w; this.w = null; if (w) { await Promise.race([w.close(false).catch(() => {}), new Promise(r => setTimeout(() => { console.warn('close: no answer'); r(); }, 2000))]); await LibraryUtils.terminateWorker(); } }
}
