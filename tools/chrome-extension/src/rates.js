// The price of one XMR in US dollars: now and on past days. Off until the user
// turns it on. The whole price list is asked for, never the day or the amount
// of a payment: the exchange sees the IP address and that somebody wants the
// price of Monero, nothing about the wallet.
import { readRates, writeRates } from './platform.js';
import { XMR } from './amount.js';

const API = 'https://api.kraken.com/0/public/OHLC?pair=XMRUSD&interval=';
const DAY = 86400, WEEK = 7 * DAY, FRESH = 15 * 60000, PAUSE = 5 * 60000;

// Candles as [start in seconds, closing price], oldest first.
export function candles(j) {
  const rows = Object.entries(j?.result ?? {}).find(([k, v]) => k !== 'last' && Array.isArray(v))?.[1];
  const out = (rows ?? []).map(r => [+r[0], +r[4]]).filter(([t, p]) => t > 0 && p > 0 && Number.isFinite(p)).sort((a, b) => a[0] - b[0]);
  if (j?.error?.length || !out.length) throw Object.assign(new Error(j?.error?.[0] ?? 'no prices'), { code: 'rate' });
  return out;
}

export class Rates extends EventTarget {
  constructor() { super(); this.clear(); }
  clear() { Object.assign(this, { days: [], weeks: [], time: 0, tried: 0, failed: false }); }
  async load() { const c = await Promise.resolve().then(readRates).catch(() => null); if (c?.v === 1) Object.assign(this, { days: c.days, weeks: c.weeks, time: c.time }); }
  // Kraken gives the last 720 days by day and the last 720 weeks by week.
  async #ask(minutes) {
    const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 15000);
    try { return candles(await (await fetch(API + minutes, { signal: ctl.signal, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' })).json()); }
    catch (e) { throw Object.assign(new Error(e.message), { code: 'rate' }); } finally { clearTimeout(t); }
  }
  refresh(force) {
    if (this.busy) return this.busy;
    if (!force && Date.now() - this.tried < PAUSE) return Promise.resolve();
    this.tried = Date.now();
    return this.busy = (async () => {
      try {
        const days = await this.#ask(1440);
        // The weeks are only for payments older than the days reach.
        const last = this.weeks.at(-1)?.[0] ?? 0, weeks = last + WEEK > days[0][0] ? this.weeks : await this.#ask(10080);
        Object.assign(this, { days, weeks, time: Date.now(), failed: false });
        await Promise.resolve(writeRates({ v: 1, days, weeks, time: this.time })).catch(() => {});
      } catch (e) { this.failed = true; throw e; }
      finally { this.busy = null; this.dispatchEvent(new Event('changed')); }
    })();
  }
  // The price now, or nothing when it is too old to count with.
  now() { return Date.now() - this.time < FRESH ? this.days.at(-1)?.[1] ?? null : null; }
  // The price of the day of a payment; of its week when it is older than that.
  at(ms) {
    const s = ms / 1000, find = (list, len) => { const c = list.findLast(([t]) => t <= s); return c && s < c[0] + len ? c[1] : null; };
    return find(this.days, DAY) ?? find(this.weeks, WEEK);
  }
}
export const toUsd = (amount, price) => Number(amount) / 1e12 * price;
// Dollars, read with 12 digits like an amount, to XMR. Six digits are less
// than a cent and can be compared with the screen of the device.
export function fromUsd(usd, price) {
  const p = BigInt(Math.round(price * 1e8)), step = XMR / 1000000n;
  return (usd * 100000000n / p + step / 2n) / step * step;
}
