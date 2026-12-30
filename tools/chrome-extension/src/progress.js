// What the wallet is doing right now, for every wait that can take long: the
// name of the step, how many things it works on and, where it is known, the
// done part. Most steps are one call into the library, which says nothing until
// it ends. Then only the time is shown, next to how long it took here before.
export const steps = new EventTarget();
let cur = null, took = {}, keep = () => {};
export const current = () => cur;
// units: what the time grows with (addresses, coins); 1 where it does not.
export function step(name, count = 0, units = count || 1) {
  if (cur && cur.part == null) {
    const ms = Date.now() - cur.since;
    if (cur.ended !== false && ms > 1000) { took[cur.name] = Math.max(1, Math.round(ms / cur.units)); keep(took); }
  }
  if (cur) cur.ms = Date.now() - cur.since;
  cur = name ? { name, count, units, since: Date.now(), part: null, usual: took[name] * units || 0 } : null;
  steps.dispatchEvent(new Event('step'));
}
// A step that failed says nothing about how long it takes.
export function failed() { if (cur) cur.ended = false; step(null); }
export const part = (name, x) => { if (x >= 1) return cur?.name === name ? step(null) : undefined; if (cur?.name !== name) step(name); cur.part = x; };
export function remember(old, save) { took = { ...old }; keep = save; }
// The page is drawn before a step that keeps it busy.
export const drawn = () => new Promise(r => setTimeout(r, 40));
