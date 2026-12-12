# PHY sweep: block error rate vs SNR for each profile and channel condition.
import sys, json, time
sys.path.insert(0, '.')
import numpy as np
from multiprocessing import Pool
from cpa1_ref import *
from cpa1_rx import find_bursts, receive
import channel as ch

NBLK = {0: 1, 1: 2, 2: 3, 3: 4, 4: 6, 5: 6, 6: 8, 7: 8, 8: 8, 9: 8}
TRIALS = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 6

def tx(dp, cp, n, rng):
    blocks = [data_block(i, bytes(rng.integers(0, 256, 215, dtype=np.uint8)), i) for i in range(n)]
    hdr = burst_header(0, dp, cp, 0, 1, 0x11223344, n, 0)
    x = make_burst(hdr, ctrl_block(bytes(52)), blocks, dp, cp).astype(float) / 32768
    return x

ROOMS = {"touch": (0.3, 25, 150), "near": (0.3, 15, 150), "mid": (0.3, 6, -200), "far": (0.5, 0, 120)}

def channel_apply(cond, x, snr_db, rng):
    pad = np.zeros(int(rng.integers(3000, 6000)))
    x = np.concatenate([pad, x, np.zeros(6000)])
    base = cond.split("+")[0]
    extra = cond.split("+")[1] if "+" in cond else ""
    if base != "awgn":
        rt, drr, ppm = ROOMS[base]
        x = ch.speaker_mic(x)
        x = ch.convolve(x, ch.room_ir(rng, rt60=rt, drr_db=drr))
        x = ch.clock(x, ppm)
    if extra == "echo": x = ch.echo(x, 0.012, -10)
    if extra == "wobble": x = ch.gain_wobble(x, 3, 3, rng)
    s = ch.level_rms(x[3000:-6000])
    if extra == "tone":
        x = ch.tone(x, 4000, s, rng); x = ch.tone(x, 7031, s * 0.5, rng)
    if extra == "claps": x = ch.claps(x, 1.0, 0.08, 3 * s, rng)
    x = ch.add_noise(x, s / 10 ** (snr_db / 20), rng)
    if extra == "clip":
        x = ch.clip(x / (s * 1.6))     # ADC clips at 1.6 x RMS: OFDM peaks (~11 dB) cut hard
    return ch.quantize16(x * 0.5 / max(np.max(np.abs(x)), 1e-9))

def trial(args):
    cond, dp, cp, snr, seed = args
    rng = np.random.default_rng(seed)
    n = NBLK[dp] if dp >= 0 else 0
    x = tx(max(dp, 0), cp, n, rng)
    y = channel_apply(cond, x, snr, rng)
    st = find_bursts(y)
    if not st: return (0, 0, 0, n, 0)
    r = receive(y, st[0])
    if not r["ok"]: return (1, 0, 0, n, 0)
    return (1, 1, int(r["ctrl"] is not None), n, len(r["blocks"]))

def curve(pool, cond, dp, cp, snrs):
    res = {}
    clean = 0
    for snr in snrs:
        jobs = [(cond, dp, cp, snr, hash((cond, dp, cp, snr, t)) & 0xFFFFFFFF) for t in range(TRIALS)]
        out = pool.map(trial, jobs)
        det = sum(o[0] for o in out); hdr = sum(o[1] for o in out); ctl = sum(o[2] for o in out)
        tot = sum(o[3] for o in out); ok = sum(o[4] for o in out)
        bler = 1 - ok / tot if tot else (1 - ctl / TRIALS)
        res[snr] = dict(det=det / TRIALS, hdr=hdr / TRIALS, ctrl=ctl / TRIALS, bler=bler)
        clean = clean + 1 if bler == 0 and hdr == TRIALS and ctl == TRIALS else 0
        if clean >= 2: break
    return res

if __name__ == "__main__":
    conds = sys.argv[1].split(",")
    PROFS = [int(a[2:]) for a in sys.argv if a.startswith("-p")] or list(range(10))
    CTRLS = range(3)
    start = {0: -8, 1: -6, 2: -4, 3: -2, 4: 2, 5: 6, 6: 8, 7: 10, 8: 12, 9: 14, -1: -8}
    out = {}
    t0 = time.time()
    with Pool(4) as pool:
        for cond in conds:
            for dp in PROFS:
                snrs = list(range(start[dp], 42, 2))
                out[f"{cond}/A{dp}"] = curve(pool, cond, dp, 2, snrs)
                print(cond, dp, {k: round(v["bler"], 2) for k, v in out[f"{cond}/A{dp}"].items()}, "%.0fs" % (time.time() - t0), flush=True)
            for cp in (CTRLS if "-noctrl" not in sys.argv else ()):
                snrs = list(range(-8, 42, 2))
                out[f"{cond}/C{cp}"] = curve(pool, cond, -1, cp, snrs)
                print(cond, "C%d" % cp, {k: round(v["bler"], 2) for k, v in out[f"{cond}/C{cp}"].items()}, flush=True)
    json.dump(out, open("sweep_%s%s.json" % ("_".join(conds), "_p" + "".join(map(str, PROFS)) if PROFS != list(range(10)) else ""), "w"), indent=1)
