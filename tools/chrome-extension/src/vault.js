// What stays on this computer: view keys, scanned histories and comments,
// sealed with the user's password (PBKDF2-SHA256, AES-256-GCM) in IndexedDB.
// One password opens all wallets. Records: "vault" (salt, list of wallets,
// Bluetooth pairing) and, for each wallet, "meta:<id>" and "cache:<id>".
const ITER = 600000;
const enc = new TextEncoder(), dec = new TextDecoder();
let db;
const open = () => db ??= new Promise((ok, no) => {
  const r = indexedDB.open('coldpunk', 1);
  r.onupgradeneeded = () => r.result.createObjectStore('kv');
  r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
});
async function tx(mode, f) {
  const t = (await open()).transaction('kv', mode), r = f(t.objectStore('kv'));
  return new Promise((ok, no) => { t.oncomplete = () => ok(r?.result); t.onerror = t.onabort = () => no(t.error); });
}
const get = k => tx('readonly', s => s.get(k));

async function derive(password, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
// The name of the record is authenticated, so records cannot be swapped.
async function seal(key, name, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { iv, data: await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(name) }, key, data) };
}
async function unseal(key, name, box) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: enc.encode(name) }, key, box.data));
}

const json = o => enc.encode(JSON.stringify(o)), unjson = b => JSON.parse(dec.decode(b));
const sealCache = async (key, id, c) => ({ keys: await seal(key, 'keys:' + id, c.keys), cache: await seal(key, 'cache:' + id, c.cache) });
const newId = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), x => x.toString(16).padStart(2, '0')).join('');

// One wallet. meta: address, network, view key, name, restore height, comments
// (notes: transaction hash -> text) and the random password of the wallet file.
class Wallet {
  constructor(vault, id, meta) { Object.assign(this, { vault, id, meta }); }
  async loadCache() {
    const { key } = this.vault, c = await get('cache:' + this.id);
    if (!c) return null;
    try { return { keys: await unseal(key, 'keys:' + this.id, c.keys), cache: await unseal(key, 'cache:' + this.id, c.cache) }; }
    catch { return null; }                 // damaged: scan again from the restore height
  }
  saveCache(keys, cache) {
    return this.vault.write(async key => {
      if (!this.vault.list.some(w => w.id === this.id)) return;       // removed meanwhile
      const rec = await sealCache(key, this.id, { keys, cache });
      await tx('readwrite', s => { s.put(rec, 'cache:' + this.id); });
    });
  }
  setMeta(change) {
    return this.vault.write(async key => {
      Object.assign(this.meta, change);
      const rec = await seal(key, 'meta:' + this.id, json(this.meta));
      await tx('readwrite', s => { s.put(rec, 'meta:' + this.id); });
    });
  }
  dropCache() { return this.vault.write(() => tx('readwrite', s => { s.delete('cache:' + this.id); })); }
  async rename(name) {
    await this.setMeta({ name });
    const { vault } = this;
    await vault.save({ list: vault.list.map(w => w.id === this.id ? { ...w, name } : w) });
  }
}

export class Vault {
  constructor(key, salt, body) { Object.assign(this, { key, salt, list: [], current: null, pair: null, busy: Promise.resolve() }, body); }
  static async exists() { return !!(await get('vault') || await get('meta')); }
  static async create(password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    return new Vault(await derive(password, salt), salt);             // written with the first wallet
  }
  static async open(password) {
    const old = await get('vault') ? null : await get('meta'), rec = old ?? await get('vault'), key = await derive(password, rec.salt);
    let body;
    try { body = unjson(await unseal(key, old ? 'meta' : 'vault', rec)); }
    catch { throw Object.assign(new Error('password'), { code: 'password' }); }
    if (!old) return new Vault(key, rec.salt, body);
    return Vault.#upgrade(key, rec.salt, body);
  }
  // Version 0.1 and 0.2 kept a single wallet in "meta" and "cache".
  static async #upgrade(key, salt, { pair, ...meta }) {
    const id = newId(), c = await get('cache');
    let cache;
    if (c) try { cache = await sealCache(key, id, { keys: await unseal(key, 'keys', c.keys), cache: await unseal(key, 'cache', c.cache) }); } catch { /* damaged: scan again */ }
    const v = new Vault(key, salt, { list: [{ id, name: meta.name, address: meta.address, network: meta.network }], current: id, pair: pair ?? null });
    const main = await v.#sealed(), rec = await seal(key, 'meta:' + id, json(meta));
    await tx('readwrite', s => { s.put(main, 'vault'); s.put(rec, 'meta:' + id); if (cache) s.put(cache, 'cache:' + id); s.delete('meta'); s.delete('cache'); });
    return v;
  }
  static erase() { return tx('readwrite', s => { s.clear(); }); }

  // Writes go one after another, always under the current key.
  write(f) { const p = this.busy.then(() => f(this.key)); this.busy = p.catch(() => {}); return p; }
  async #sealed(key = this.key, salt = this.salt) { return { v: 2, salt, ...await seal(key, 'vault', json({ list: this.list, current: this.current, pair: this.pair })) }; }
  save(change) {
    return this.write(async () => { Object.assign(this, change); const main = await this.#sealed(); await tx('readwrite', s => { s.put(main, 'vault'); }); });
  }
  find(address) { return this.list.find(w => w.address === address)?.id; }
  async wallet(id = this.current) {
    const meta = unjson(await unseal(this.key, 'meta:' + id, await get('meta:' + id)));
    if (id !== this.current) await this.save({ current: id });
    return new Wallet(this, id, meta);
  }
  add(meta) {
    return this.write(async key => {
      const id = newId(), rec = await seal(key, 'meta:' + id, json(meta));
      this.list = [...this.list, { id, name: meta.name, address: meta.address, network: meta.network }]; this.current = id;
      const main = await this.#sealed();
      await tx('readwrite', s => { s.put(main, 'vault'); s.put(rec, 'meta:' + id); });
      return new Wallet(this, id, meta);
    });
  }
  // The other wallets stay; the first of them becomes the current one.
  remove(id) {
    return this.write(async () => {
      this.list = this.list.filter(w => w.id !== id); this.current = this.list[0]?.id ?? null;
      const main = await this.#sealed();
      await tx('readwrite', s => { s.put(main, 'vault'); s.delete('meta:' + id); s.delete('cache:' + id); });
    });
  }
  async changePassword(oldPw, newPw) {
    await Vault.open(oldPw);
    return this.write(async old => {
      const salt = crypto.getRandomValues(new Uint8Array(16)), key = await derive(newPw, salt), recs = [];
      for (const { id } of this.list) {
        recs.push(['meta:' + id, await seal(key, 'meta:' + id, await unseal(old, 'meta:' + id, await get('meta:' + id)))]);
        const c = await new Wallet(this, id).loadCache();
        if (c) recs.push(['cache:' + id, await sealCache(key, id, c)]);
      }
      const main = await this.#sealed(key, salt);
      await tx('readwrite', s => { s.clear(); s.put(main, 'vault'); for (const [k, r] of recs) s.put(r, k); });
      this.key = key; this.salt = salt;
    });
  }
}
