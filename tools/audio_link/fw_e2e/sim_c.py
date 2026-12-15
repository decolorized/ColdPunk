# End-to-end: Python PC endpoint  <->  C device endpoint (firmware code) through the channel model.
import sys, ctypes, struct, json, time
import os; HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, '..'))
import numpy as np
from cpa1_ref import FS
from cpa1_proto import Endpoint, Session, DeviceApp, p3_parse
from sim import Chan, rx, r_rx, PCApp, scenarios, OPS, GAP, T_REPLY
from cpa1_proto import R_TRIES
L = ctypes.CDLL(os.path.join(HERE, 'libdev.so'))
HF = ctypes.CFUNCTYPE(ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
L.dev_build.restype = ctypes.c_size_t; L.dev_call.restype = ctypes.c_size_t; L.dev_max.restype = ctypes.c_size_t; L.status_size.restype = ctypes.c_size_t
class St(ctypes.Structure):
    _fields_ = [("state", ctypes.c_int), ("abort_reason", ctypes.c_uint8), ("code", ctypes.c_char * 8),
                ("fails", ctypes.c_uint8), ("locked", ctypes.c_bool), ("peer_name", ctypes.c_char * 33),
                ("new_link", ctypes.c_bool), ("prof_tx", ctypes.c_uint8), ("prof_rx", ctypes.c_uint8), ("ctrl_tx", ctypes.c_uint8),
                ("level_dbfs", ctypes.c_float), ("snr_db", ctypes.c_float), ("bursts_rx", ctypes.c_uint32),
                ("rx_prog", ctypes.c_bool), ("rx_done", ctypes.c_uint32), ("rx_total", ctypes.c_uint32),
                ("tx_prog", ctypes.c_bool), ("tx_done", ctypes.c_uint32), ("tx_total", ctypes.c_uint32), ("acks_bad_tag", ctypes.c_uint32),
                ("paired", ctypes.c_bool), ("pair_name", ctypes.c_char * 33), ("pair_offer", ctypes.c_bool),
                ("pair_offer_pub", ctypes.c_uint8 * 32), ("pair_offer_name", ctypes.c_char * 33), ("pair_sent", ctypes.c_bool)]
assert ctypes.sizeof(St) == L.status_size(), (ctypes.sizeof(St), L.status_size())

def run(name, chan_pd, chan_dp, ops, limit_s=600, switch=None, verbose=False, wrong_code=None,
        pairing=None, tick=False, do_call=True):
    """pairing (0.3.41): None, or dict(priv, pub, devs) - devs given: paired HELLO, no code;
    devs empty: code session + PAIR_OFFER; tick: the device user ticks the box."""
    dapp = DeviceApp()
    pending_logs = []
    def handle(m, n, o, cap):
        msg = bytes(m[:n]); resp = dapp.handle(msg)[0]
        if len(resp) > cap: return 0
        ctypes.memmove(o, resp, len(resp)); return len(resp)
    cb = HF(handle)
    assert L.dev_create(cb, 70)
    if pairing is not None: L.dev_pairs_on()
    out = (ctypes.c_int16 * L.dev_max())()
    st = St(); L.dev_status(ctypes.byref(st))
    code = (wrong_code or st.code.decode())                 # the user types the code from the device screen
    pc = Endpoint("pc", rng=np.random.default_rng(1))
    if pairing and pairing.get("devs"):
        pc.session = Session("pc", pc.link_id, pair=pairing, name=b"mwpc1")
    else:
        pc.session = Session("pc", pc.link_id, code=code)
    pc._flush_session(); offered = False; ticked = False
    app = PCApp(ops); t = 0.0
    stats = dict(bursts=0, timeouts=0); hist = []; prog = []
    # v6.0: the "R2-D2" call, the C device answers
    for k in range(R_TRIES if do_call else 0):
        x, lv = pc.call_burst(k); y, _ = chan_pd(x); t += len(x) / FS + GAP; stats["calls"] = k + 1
        q = np.round(np.clip(y, -1, 32767 / 32768) * 32768).astype(np.int16)
        n = L.dev_call(q.ctypes.data_as(ctypes.c_void_p), ctypes.c_size_t(len(q)), ctypes.c_uint32(int(t * 1000)),
                       out, ctypes.c_size_t(len(out)))
        if not n: t += T_REPLY; continue
        x2 = np.frombuffer(out, dtype=np.int16, count=n).astype(float) / 32768
        y2, _ = chan_dp(x2); t += len(x2) / FS + GAP
        a = r_rx(y2)
        if a.get("ok") and a["link_id"] == pc.link_id:
            stats["call_level"] = lv; stats["answer_level"] = a["level"]; stats["answer_snr"] = round(a["snr"], 1); break
    while t < limit_s and not app.done():
        if switch and len(app.ops) <= switch[0]:
            chan_pd, chan_dp = switch[1], switch[2]; stats["moved_at"] = round(t, 1); switch = None
        if pc.session.state == "confirmed" and pairing is not None and not offered and not pc.session.paired:
            offered = True
            if pc.session.features & 1: pc.session.offer_pair(pairing["pub"], "Office"); pc._flush_session()
        if tick and not ticked:
            L.dev_status(ctypes.byref(st))
            if st.pair_offer: ticked = L.dev_accept() == 0
        if pc.session.state == "confirmed":
            req = app.next_request()
            if req is not None: pc.session.send_link(req); pc._flush_session()
        if pc.session.state in ("aborted", "closed"): break
        x, meta = pc.build(); stats["bursts"] += 1
        y, lost = chan_pd(x)
        t += len(x) / FS + GAP
        q = np.round(np.clip(y, -1, 32767 / 32768) * 32768).astype(np.int16)
        snr = ctypes.c_float(); hok = ctypes.c_int(); nok = ctypes.c_int(); nbad = ctypes.c_int()
        heard = L.dev_process(q.ctypes.data_as(ctypes.c_void_p), ctypes.c_size_t(len(q)), ctypes.c_uint32(int(t * 1000)),
                              ctypes.byref(snr), ctypes.byref(hok), ctypes.byref(nok), ctypes.byref(nbad)) == 1
        ok = False
        if heard:
            for lg in dapp.tick(): pass
            L.dev_set_busy(1 if dapp.state == 3 else 0)
            n = L.dev_build(out, ctypes.c_size_t(len(out)))
            x2 = np.frombuffer(out, dtype=np.int16, count=n).astype(float) / 32768
            stats["bursts"] += 1
            y2, lost2 = chan_dp(x2)
            t += len(x2) / FS + GAP
            r2 = rx(y2, pc.rx_masks)
            ok = pc.on_burst(r2)
        if ok: pc.on_answer()
        else:
            stats["timeouts"] += 1; t += T_REPLY; pc.on_timeout()
        L.dev_status(ctypes.byref(st))
        prog.append((round(t, 1), pc.tx.progress(), (st.rx_done, st.rx_total) if st.rx_prog else None,
                     (st.tx_done, st.tx_total) if st.tx_prog else None, pc.rx.progress()))
        for m in pc.session.links_in: app.on_msg(m, t)
        pc.session.links_in.clear()
        hist.append(dict(t=round(t, 1), pc_prof=meta["prof"], pc_lvl=meta["level"], dev_prof=st.prof_tx, dev_lvl=round(st.level_dbfs, 1),
                         heard=heard, ok=bool(ok), dev_state=st.state))
        if verbose: print(hist[-1], pc.session.state, app.wait and app.wait[0])
        if not pc.tx.has_data() and app.wait and app.wait[0] == "WAIT": t += 1.0
    L.dev_status(ctypes.byref(st))
    return dict(name=name, ok=app.done(), time_s=round(t, 1), stats=stats, results=app.results.get("done"), errors=app.results.get("errors"),
                files={k: len(v) for k, v in app.results.items() if k.startswith("file")}, pc_bad_tag=pc.stats["acks_bad_tag"],
                dev_bad_tag=st.acks_bad_tag, pc_state=pc.session.state, pc_abort=pc.session.abort_reason,
                dev_state=st.state, dev_abort=st.abort_reason, dev_fails=st.fails,
                paired=pc.session.paired, dev_paired=st.paired, paired_reply=pc.session.paired_reply,
                pc_features=pc.session.features, offered=offered, ticked=ticked, prof_max_dev=max(h["dev_prof"] for h in hist),
                prof_max_pc=max(h["pc_prof"] for h in hist),
                profs_pc=[h["pc_prof"] for h in hist], profs_dev=[h["dev_prof"] for h in hist],
                lvl_dev0=hist[0]["dev_lvl"] if hist else None, prog=prog, hist=hist, file3=app.results.get("file3"), file4=app.results.get("file4"))

def pair_flow(n="touch_quiet"):
    """0.3.41: code session + offer + tick -> PAIRED; then a paired session without code;
    then the device forgets the PC -> ABORT 10 (unknown) and the PC falls back."""
    import pair as pk
    priv, pub = pk.new_key()
    L.dev_pairs_clear()
    a, b = scenarios(11)[n]
    ops = [("INFO",), ("REQ", 3), ("WAIT", 4), ("GET", 4)]
    r1 = run(n, a, b, ops, pairing=dict(priv=priv, pub=pub, devs=[]), tick=True)
    dp = ctypes.create_string_buffer(32); L.dev_pub(dp)
    print(json.dumps(dict(step="code+offer", ok=r1["ok"], t=r1["time_s"], offered=r1["offered"], ticked=r1["ticked"],
                          paired_reply_ok=r1["paired_reply"] == dp.raw, features=r1["pc_features"])), flush=True)
    assert r1["ok"] and r1["ticked"] and r1["paired_reply"] == dp.raw and r1["pc_features"] == 1
    a, b = scenarios(12)[n]
    r2 = run(n, a, b, ops, pairing=dict(priv=priv, pub=pub, devs=[dp.raw]))
    print(json.dumps(dict(step="paired", ok=r2["ok"], t=r2["time_s"], paired=r2["paired"], dev_paired=r2["dev_paired"],
                          features=r2["pc_features"])), flush=True)
    assert r2["ok"] and r2["paired"] and r2["dev_paired"] and r2["pc_features"] == 3
    L.dev_pairs_clear()
    a, b = scenarios(13)[n]
    r3 = run(n, a, b, ops, pairing=dict(priv=priv, pub=pub, devs=[dp.raw]))
    print(json.dumps(dict(step="forgotten", pc_state=r3["pc_state"], pc_abort=r3["pc_abort"], dev_state=r3["dev_state"],
                          dev_fails=r3["dev_fails"])), flush=True)
    assert r3["pc_state"] == "aborted" and r3["pc_abort"] == 10 and r3["dev_state"] != 3 and r3["dev_fails"] == 0
    print("pairing e2e ok", flush=True)

if __name__ == "__main__":
    if sys.argv[1] == "pair":
        pair_flow(); sys.exit(0)
    names = sys.argv[1].split(",")
    for n in names:
        a, b = scenarios(11)[n]
        t0 = time.time()
        wrong = "000000" if "-wrong" in sys.argv else None
        r = run(n, a, b, OPS, verbose="-v" in sys.argv, wrong_code=wrong)
        r.pop("hist"); prog = r.pop("prog"); r.pop("file3"); r.pop("file4")
        r["cpu_s"] = round(time.time() - t0)
        print(json.dumps(r, default=str), flush=True)
