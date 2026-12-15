# End-to-end CPA1 simulation through the full modem and a channel model.
import sys, struct, time, json
sys.path.insert(0, '.')
import numpy as np
from cpa1_ref import FS
from cpa1_rx import find_bursts, receive, r_receive
from cpa1_proto import Endpoint, Session, DeviceApp, p3_parse, p3_message, R_TRIES
import channel as ch

GAP, T_REPLY = 0.15, 1.5

class Chan:
    def __init__(self, rng, room=None, ppm=0, gain_db=0.0, noise_dbfs=-50.0, tone=None, claps=0.0,
                 loss=0.0, echo=None):
        self.rng = rng; self.ppm = ppm; self.g = 10 ** (gain_db / 20); self.noise = 10 ** (noise_dbfs / 20)
        self.h = ch.room_ir(rng, *room) if room else None
        self.tone, self.claps, self.loss, self.echo = tone, claps, loss, echo
    def __call__(self, x):
        rng = self.rng
        x = np.concatenate([np.zeros(int(rng.integers(2000, 5000))), x, np.zeros(5000)])
        lost = rng.random() < self.loss
        if lost: x = x * 0
        if self.h is not None:
            x = ch.speaker_mic(x); x = ch.convolve(x, self.h)
        if self.echo: x = ch.echo(x, *self.echo)
        x = ch.clock(x, self.ppm) * self.g
        if self.tone: x = ch.tone(x, self.tone[0], 10 ** (self.tone[1] / 20), rng)
        if self.claps: x = ch.claps(x, self.claps, 0.08, 10 ** (-12 / 20), rng)
        x = ch.add_noise(x, self.noise, rng)
        return ch.quantize16(ch.clip(x, 1.0)), lost

def rx(y, masks):
    st = find_bursts(y)
    if not st: return {"ok": False}
    return receive(y, st[0], masks)

class PCApp:
    def __init__(self, ops): self.ops = list(ops); self.wait = None; self.results = {}; self.logs = []; self.log_t = []
    def next_request(self):
        if self.wait or not self.ops: return None
        op = self.ops[0]
        if op[0] == "INFO": self.wait = op; return p3_message(0x02, 0)
        if op[0] == "PUT": self.wait = op; return p3_message(0x03, 0xFE, op[1])
        if op[0] == "REQ": self.wait = op; return p3_message(0x07, op[1])
        if op[0] == "WAIT": self.wait = op; return p3_message(0x05, 0)
        if op[0] == "GET": self.wait = op; return p3_message(0x04, op[1])
        if op[0] == "CLEAR": self.wait = op; return p3_message(0x06, op[1])
    def on_msg(self, m, t):
        cmd, arg, pl = p3_parse(m)
        if cmd == 0x90: self.logs.append(pl.decode()); return
        op = self.wait; self.wait = None
        if op[0] == "WAIT":
            ol = struct.unpack("<5I", pl[20:40])
            if ol[op[1]] == 0: return            # poll again
        if cmd == 0xFF: self.results.setdefault("errors", []).append((op[0], arg, pl.decode())); self.ops.pop(0); return
        self.results.setdefault("done", []).append((op[0], round(t, 1)))
        if op[0] == "GET": self.results[f"file{op[1]}"] = pl
        if op[0] == "INFO": self.results["info"] = pl
        self.ops.pop(0)
    def done(self): return not self.ops and not self.wait

def r_rx(y):
    st = find_bursts(y)
    return r_receive(y, st[0]) if st else {"ok": False}

def call(pc, dev, chan_pd, chan_dp, t, stats, verbose=False):
    """§7.1 v6.0: the "R2-D2" call before the first OFDM burst. Returns the time."""
    for k in range(R_TRIES):
        x, lv = pc.call_burst(k); y, _ = chan_pd(x); t += len(x) / FS + GAP
        stats["calls"] = k + 1
        ans = dev.on_call(r_rx(y), t)
        if ans is None:
            t += T_REPLY; continue
        y2, _ = chan_dp(ans); t += len(ans) / FS + GAP
        r2 = r_rx(y2)
        if verbose: print("call", k, lv, "answer" if r2.get("ok") else "not heard", r2.get("snr"))
        if r2.get("ok") and r2["type"] == 0x72 and r2["link_id"] == pc.link_id:
            stats["call_level"] = lv; stats["answer_snr"] = round(r2["snr"], 1)
            return t
        t += 0 if r2.get("ok") else 0
    return t

def run(name, chan_pd, chan_dp, ops, seed=1, limit_s=900, user_delay=2, verbose=False, switch=None, do_call=True):
    """switch = (ops_left, chan_pd2, chan_dp2): the user moves the device once
    only `ops_left` operations remain (e.g. right after PUT of the tx to sign)."""
    rng = np.random.default_rng(seed)
    pc = Endpoint("pc", rng=rng); dev = Endpoint("dev", link_id=0, rng=np.random.default_rng(seed + 1))
    # v2 (0.3.40): the user reads the code on the device screen and types it on the PC first
    pc.session = Session("pc", pc.link_id, code=dev.code); pc._flush_session()
    app = PCApp(ops); dapp = DeviceApp()
    t = 0.0; turns = 0; timeouts = 0; consec_to = 0; user_wait = None
    hist = []
    stats = dict(bursts=0, lost=0, timeouts=0)
    first_heard = None; prog = []
    if do_call: t = call(pc, dev, chan_pd, chan_dp, t, stats, verbose)
    while t < limit_s and not app.done():
        if switch and len(app.ops) <= switch[0]:
            chan_pd, chan_dp = switch[1], switch[2]; stats["moved_at"] = round(t, 1); switch = None
        # PC side: application -> session
        if pc.session.state == "confirmed":
            req = app.next_request()
            if req is not None: pc.session.send_link(req); pc._flush_session()
        if pc.session.state in ("aborted", "closed"): break
        x, meta = pc.build(); stats["bursts"] += 1
        y, lost = chan_pd(x); stats["lost"] += lost
        t += len(x) / FS + GAP
        r = rx(y, dev.rx_masks)
        heard = dev.on_burst(r)
        if heard and first_heard is None: first_heard = dict(t=round(t, 1), pc_level=meta["level"])
        if heard:
            # device application
            s = dev.session
            if s and s.state == "confirmed":
                for m in s.links_in:
                    for resp in dapp.handle(m): s.send_link(resp)
                s.links_in.clear()
                for lg in dapp.tick(): s.send_link(lg)
            dev.busy = dapp.state == 3
            dev._flush_session()
            x2, meta2 = dev.build(); stats["bursts"] += 1
            y2, lost2 = chan_dp(x2); stats["lost"] += lost2
            t += len(x2) / FS + GAP
            r2 = rx(y2, pc.rx_masks)
            ok = pc.on_burst(r2)
        else:
            ok = False
        if ok:
            pc.on_answer()
        else:
            stats["timeouts"] += 1; t += T_REPLY
            pc.on_timeout()
        prog.append((round(t, 1), pc.tx.progress(), dev.rx.progress(), dev.tx.progress(), pc.rx.progress()))
        for m in pc.session.links_in: app.on_msg(m, t)
        pc.session.links_in.clear()
        hist.append(dict(t=round(t, 2), pc_prof=meta["prof"], pc_n=meta["nblk"], pc_lvl=round(meta["level"], 1),
                         dev_prof=dev.data_prof, dev_lvl=round(dev.level, 1), heard=bool(heard), ok=bool(ok),
                         snr_dev=round(r.get("snr_da", -99), 1) if r.get("ok") else None,
                         snr_pc=round(r2.get("snr_da", -99), 1) if heard and r2.get("ok") else None))
        if verbose: print(hist[-1], pc.session.state, dev.session.state if dev.session else None, app.wait and app.wait[0])
        # idle pacing
        if not pc.tx.has_data() and not dev.tx.has_data():
            if app.wait and app.wait[0] == "WAIT" or dev.busy: t += 1.0
            elif app.done(): pass
    res = dict(first_heard=first_heard, name=name, ok=app.done(), time_s=round(t, 1), stats=stats, session=pc.session.state,
               sas=pc.session.sas, results=app.results.get("done"), errors=app.results.get("errors"),
               pc_stats=pc.stats, dev_stats=dev.stats, last=hist[-1] if hist else None)
    res["hist"] = hist; res["progress"] = prog
    res["files"] = {k: len(v) for k, v in app.results.items() if k.startswith("file")}
    return res

UNSIGNED = b"Monero unsigned tx set\x05" + bytes(np.random.default_rng(7).integers(0, 256, 20000, dtype=np.uint8))
OPS = [("INFO",), ("REQ", 3), ("WAIT", 4), ("GET", 4), ("CLEAR", 4), ("PUT", UNSIGNED), ("WAIT", 3), ("GET", 3), ("CLEAR", 3)]

def scenarios(seed):
    R = lambda s: np.random.default_rng(s)
    touch = (0.3, 25); near = (0.3, 15); mid = (0.3, 6); far = (0.5, 0)
    return {
        "near_quiet":  (Chan(R(seed), near, 150, 0, -50), Chan(R(seed + 9), near, -150, 0, -50)),
        "near_noisy":  (Chan(R(seed), near, 150, 0, -36), Chan(R(seed + 9), near, -150, 0, -36)),
        "mid":         (Chan(R(seed), mid, -200, -3, -48), Chan(R(seed + 9), mid, 200, -3, -48)),
        "far":         (Chan(R(seed), far, 120, -10, -45), Chan(R(seed + 9), far, -120, -10, -45)),
        "near_tone_claps": (Chan(R(seed), near, 150, 0, -48, tone=(4000, -24), claps=1.0),
                            Chan(R(seed + 9), near, -150, 0, -48, tone=(4000, -24), claps=1.0)),
        "near_loss20": (Chan(R(seed), near, 150, 0, -48, loss=0.2), Chan(R(seed + 9), near, -150, 0, -48, loss=0.2)),
        "too_loud":    (Chan(R(seed), near, 150, 16, -40), Chan(R(seed + 9), near, -150, 16, -40)),
        "touch_quiet": (Chan(R(seed), touch, 150, 6, -50), Chan(R(seed + 9), touch, -150, 6, -50)),
        "touch_office": (Chan(R(seed), touch, 150, 6, -38), Chan(R(seed + 9), touch, -150, 6, -38)),
        "too_quiet":   (Chan(R(seed), near, 150, -22, -62), Chan(R(seed + 9), near, -150, -22, -62)),
    }

if __name__ == "__main__":
    names = sys.argv[1].split(",") if len(sys.argv) > 1 else list(scenarios(1))
    out = []
    for n in names:
        a, b = scenarios(11)[n] if n in scenarios(11) else (None, None)
        t0 = time.time()
        sw = None
        if n.startswith("moved_"):            # touch -> after PUT the device is moved away
            to = n.split("_", 1)[1]
            R = lambda s: np.random.default_rng(s)
            rooms = dict(near=((0.3, 15), 0, -50), mid=((0.3, 6), -3, -48), far=((0.5, 0), -10, -45))
            rm, g, nz = rooms[to]
            a, b = scenarios(11)["touch_quiet"]
            sw = (3, Chan(R(21), rm, 150, g, nz), Chan(R(29), rm, -150, g, nz))
        r = run(n, a, b, OPS, verbose="-v" in sys.argv, switch=sw)
        r["cpu_s"] = round(time.time() - t0)
        h = r.pop("hist")
        r["profiles_pc"] = [x["pc_prof"] for x in h]; r["profiles_dev"] = [x["dev_prof"] for x in h]
        r["levels_pc"] = [x["pc_lvl"] for x in h][::3]
        r["snr_dev"] = [x["snr_dev"] for x in h][::3]
        print(json.dumps(r, default=str), flush=True)
        out.append(r)
    json.dump(out, open("sim_%s.json" % ("all" if len(names) > 3 else "_".join(names)), "w"), default=str, indent=1)
