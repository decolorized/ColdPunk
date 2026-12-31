// One tab at a time: two would overwrite each other's scan. The tab with the
// wallet holds a Web Lock. An extension can bring that tab to the front, see
// showOther in platform.js. A page cannot: there the tabs talk to each other,
// and the wallet moves to the tab the person is looking at.
//   look   a new tab: is the wallet open? The other one marks its title.
//   take   the person wants it here
//   leave  the answer: it is saved and closed, the lock is about to be free
//   busy   the answer: not now, a payment or the device
const NAME = 'coldpunk-wallet', me = Math.random().toString(36).slice(2);
let line = null, release = null, listener = () => {};
try {
  line = new BroadcastChannel(NAME);
  line.onmessage = ({ data }) => { if (data && (!data.to || data.to === me)) listener(data.say, data.from); };
} catch { /* the tabs do not hear each other, the lock still works */ }
export const say = (what, to) => line?.postMessage({ say: what, from: me, to });
export const listen = f => { listener = f; };
export const mine = () => !!release;
// true once the lock is ours; false if it is taken and wait is not set.
export const hold = wait => new Promise((ok, no) => {
  navigator.locks.request(NAME, wait ? {} : { ifAvailable: true }, async lock => {
    if (!lock) return ok(false);
    await new Promise(end => { release = end; ok(true); });
    release = null;
  }).catch(no);
});
export const leave = () => release?.();
