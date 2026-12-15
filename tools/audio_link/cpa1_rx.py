#!/usr/bin/env python3
# ColdPunk audio link CPA1 - reference RECEIVER (not normative: any receiver
# that decodes the transmitter of cpa1_ref.py is fine).  numpy + reedsolo.
import struct
import numpy as np
import reedsolo
from cpa1_ref import (FS, NFFT, NCP, NSYM, BIN_LO, USED_BINS, PILOT_BINS, DATA_BINS,
                      CHIRP_UP_LEN, CHIRP_DOWN_LEN, CHIRP_F0, CHIRP_F1, SYNC_GAP, HDR_SYMS,
                      HDR_PROFILE, CTRL_PROFILES, DATA_PROFILES, SEED_HDR_PAD, SEED_CTRL,
                      PUNCT, chirp, training_spectrum, pilot_value, interleave, crc16, crc32,
                      scramble, data_seed, mask_bins, DATA_PAYLOAD,
                      R_TONES, R_SYM, R_GUARD, R_NSYM, R_NBITS, R_LEN, R_SEED, R_BURST_LEN,
                      R_CALL, R_ANSWER, R_VER, r_tone, scrambler_bits)

BACKOFF = 24                       # FFT window starts this many samples inside the CP
UP = chirp(CHIRP_F0, CHIRP_F1, CHIRP_UP_LEN)
DOWN = chirp(CHIRP_F1, CHIRP_F0, CHIRP_DOWN_LEN)
TRAIN = training_spectrum()
USED = np.array(USED_BINS)
PIDX = np.array([k - BIN_LO for k in PILOT_BINS])
RS32 = reedsolo.RSCodec(32, nsize=255, fcr=0, prim=0x11D, generator=2)
RS16 = reedsolo.RSCodec(16, nsize=255, fcr=0, prim=0x11D, generator=2)

# ----------------------------------------------------------------- correlation
def _xcorr(x, t):
    n = len(x) + len(t)
    nf = 1 << (n - 1).bit_length()
    c = np.fft.irfft(np.fft.rfft(x, nf) * np.conj(np.fft.rfft(t, nf)), nf)[:len(x) - len(t) + 1]
    e = np.concatenate([[0.0], np.cumsum(x * x)])
    win = np.sqrt(np.maximum(e[len(t):] - e[:-len(t)], 1e-12))
    return c / (win * np.linalg.norm(t))

def find_bursts(x, thr=0.25, min_gap=CHIRP_UP_LEN * 2):
    """Sample indices of up-chirp starts (normalized correlation peaks)."""
    if len(x) < CHIRP_UP_LEN: return []
    c = _xcorr(x, UP)
    idx, out = 0, []
    while True:
        cand = np.nonzero(c[idx:] > thr)[0]
        if len(cand) == 0: break
        i0 = idx + cand[0]
        seg = c[i0:i0 + CHIRP_UP_LEN]
        p = i0 + int(np.argmax(seg))
        out.append(p)
        idx = p + min_gap
        if idx >= len(c): break
    return out

def locate(x, t, center, span):
    a = max(0, center - span); b = min(len(x), center + span + len(t))
    if b - a < len(t): return None, 0.0
    c = _xcorr(x[a:b], t)
    i = int(np.argmax(c))
    # parabolic refinement
    frac = 0.0
    if 0 < i < len(c) - 1:
        y0, y1, y2 = c[i - 1], c[i], c[i + 1]
        d = y0 - 2 * y1 + y2
        if d != 0: frac = 0.5 * (y0 - y2) / d
    return a + i + frac, float(c[i])

# ----------------------------------------------------------------- viterbi
_NS = np.arange(64)
_B = _NS >> 5
_P0 = ((_NS & 31) << 1)
_P1 = _P0 | 1
def _par(v): return np.array([bin(int(a)).count("1") & 1 for a in v])
_REG0 = (_B << 6) | _P0
_REG1 = (_B << 6) | _P1
_A0, _B0 = _par(_REG0 & 0o133), _par(_REG0 & 0o171)
_A1, _B1 = _par(_REG1 & 0o133), _par(_REG1 & 0o171)
_SA0, _SB0, _SA1, _SB1 = 2 * _A0 - 1, 2 * _B0 - 1, 2 * _A1 - 1, 2 * _B1 - 1

def viterbi(llr_ab, nbits):
    """llr_ab: 2*(nbits+6) LLRs (A,B interleaved, 0 = erased; >0 favours 1)."""
    steps = nbits + 6
    la, lb = llr_ab[0::2], llr_ab[1::2]
    pm = np.full(64, -1e18); pm[0] = 0.0
    dec = np.zeros((steps, 64), dtype=np.uint8)
    for t in range(steps):
        m0 = pm[_P0] + _SA0 * la[t] + _SB0 * lb[t]
        m1 = pm[_P1] + _SA1 * la[t] + _SB1 * lb[t]
        d = m1 > m0
        dec[t] = d
        pm = np.where(d, m1, m0)
    s, bits = 0, np.zeros(steps, dtype=np.uint8)
    for t in range(steps - 1, -1, -1):
        bits[t] = s >> 5
        s = ((s & 31) << 1) | int(dec[t][s])
    return bits[:nbits]

def depuncture(llr, rate, nbits):
    p = PUNCT[rate]
    full = np.zeros(2 * (nbits + 6))
    pos = [i for i in range(len(full)) if p[i % len(p)]]
    full[np.array(pos)] = llr[:len(pos)]
    return full

def coded_len(nbytes, rate):
    p = PUNCT[rate]
    n = 2 * (nbytes * 8 + 6)
    return sum(p[i % len(p)] for i in range(n))

def bits_to_bytes(b):
    b = np.asarray(b, dtype=np.uint8).reshape(-1, 8)
    return bytes((b * (1 << np.arange(7, -1, -1))).sum(1).astype(np.uint8))

# ----------------------------------------------------------------- demod helpers
def demap(z, w, m):
    """z equalized symbols, w reliability weights -> LLRs, m bits per carrier."""
    if m == 1:
        return [np.real(z) * w]
    if m == 2:
        return [np.real(z) * w, np.imag(z) * w]
    if m == 4:
        zr, zi = np.real(z) * np.sqrt(10), np.imag(z) * np.sqrt(10)
        w2 = w / np.sqrt(10)
        return [zr * w2, (2 - np.abs(zr)) * w2, zi * w2, (2 - np.abs(zi)) * w2]
    zr, zi = np.real(z) * np.sqrt(42), np.imag(z) * np.sqrt(42)
    w2 = w / np.sqrt(42)
    return [zr * w2, (4 - np.abs(zr)) * w2, (2 - np.abs(np.abs(zr) - 4)) * w2,
            zi * w2, (4 - np.abs(zi)) * w2, (2 - np.abs(np.abs(zi) - 4)) * w2]

class BurstRx:
    def __init__(self, x, start, eps=0.0):
        self.x, self.start, self.eps = x, start, eps
        self.sym0 = start + CHIRP_UP_LEN + SYNC_GAP     # first training symbol
        self.H = None
        self.perr, self.pn = 0.0, 0

    def fft_at(self, i):        # i = OFDM symbol index counted from the first training symbol
        p = (self.sym0 + i * NSYM) * 1.0 + (i * NSYM + CHIRP_UP_LEN + SYNC_GAP) * self.eps + NCP - BACKOFF
        n = int(round(p)); r = p - n
        if n < 0 or n + NFFT > len(self.x): return None
        Y = np.fft.fft(self.x[n:n + NFFT])[USED]
        return Y * np.exp(2j * np.pi * USED * r / NFFT)

    def train(self):
        Y1, Y2 = self.fft_at(0), self.fft_at(1)
        if Y1 is None or Y2 is None: return False
        T = np.array([TRAIN[k] for k in USED_BINS])
        H1, H2 = Y1 / T, Y2 / T
        Hr = (H1 + H2) / 2
        # DFT-based denoising: keep only delays that fit in the cyclic prefix
        h = np.fft.ifft(Hr)
        keep = np.zeros(len(h), dtype=bool)
        keep[:44] = True; keep[-8:] = True                # 0..5.9 ms and -1 ms (backoff)
        Hs = np.fft.fft(np.where(keep, h, 0))
        Hs[:3], Hs[-3:] = Hr[:3], Hr[-3:]                  # band edges leak: keep raw
        self.H = Hs
        nv = np.abs(H1 - H2) ** 2 / 2                       # noise var per single obs
        k = np.ones(9) / 9
        self.nv = np.maximum(np.convolve(nv, k, mode="same"), 1e-12)
        sp = np.abs(self.H) ** 2
        self.snr_db = 10 * np.log10(np.maximum(sp / self.nv, 1e-6))
        return True

    def pilots(self, s):
        Y = self.fft_at(2 + s)
        if Y is None: return None, None
        pv = np.array([pilot_value(s, i) for i in range(len(PILOT_BINS))])
        return Y, Y[PIDX] / (self.H[PIDX] * pv)

    def section_llr(self, nbits, m, bins, sym_start, nsyms, track=4):
        di = np.array([k - BIN_LO for k in bins])
        Ys, Ps = [], []
        for s in range(sym_start, sym_start + nsyms):
            Y, P = self.pilots(s)
            if Y is None: return None
            Ys.append(Y); Ps.append(P)
        Ps = np.array(Ps)
        kp = USED[PIDX] - BIN_LO
        D = np.sum(Ps[:, 1:] * np.conj(Ps[:, :-1]), axis=1)          # per-symbol slope vector
        grid = []; zs = []; hs = []
        # impulsive noise (claps, knocks): per-symbol pilot error -> de-weight
        kp_ = USED[PIDX] - BIN_LO
        Dw = np.sum(Ps[:, 1:] * np.conj(Ps[:, :-1]), axis=1)
        e_sym = np.empty(nsyms)
        for i in range(nsyms):
            a0, a1 = max(0, i - track), min(nsyms, i + track + 1)
            bb = np.angle(np.sum(Dw[a0:a1])) / 8.0
            cc = np.sum(Ps[a0:a1] * np.exp(-1j * bb * kp_)) / (len(kp_) * (a1 - a0))
            e_sym[i] = np.mean(np.abs(Ps[i] * np.exp(-1j * bb * kp_) - cc) ** 2) / max(abs(cc) ** 2, 1e-9)
        self.e_hist = getattr(self, "e_hist", []) + list(e_sym)
        base = max(np.median(self.e_hist), 1e-4)
        factor = np.maximum(1.0, e_sym / (2.0 * base))
        for i in range(nsyms):
            a0, a1 = max(0, i - track), min(nsyms, i + track + 1)
            b = np.angle(np.sum(D[a0:a1])) / 8.0                       # smoothed timing slope
            rot = np.exp(-1j * b * kp)
            c_here = np.sum(Ps[i] * rot) / len(kp)
            c_win = np.sum(Ps[a0:a1] * rot) / (len(kp) * (a1 - a0))
            a = np.angle(c_win * 0.5 + c_here * 0.5)                   # common phase
            g = max(abs(c_here) * 0.5 + abs(c_win) * 0.5, 1e-3)        # common gain
            Heff = self.H * g * np.exp(1j * (a + b * (USED - BIN_LO)))
            e = Ps[i] * np.exp(-1j * (a + b * kp)) / g - 1.0
            self.perr += float(np.mean(np.abs(e) ** 2)); self.pn += 1
            z = Ys[i] / Heff
            w = np.abs(Heff) ** 2 / self.nv / factor[i] ** 2
            grid.append(demap(z[di], w[di], m)); zs.append(z[di]); hs.append(np.abs(Heff[di]) ** 2)
        self.last_z = zs; self.last_h = hs
        _, where = interleave([0] * nbits, len(bins), m, SEED_HDR_PAD)
        return np.array([grid[s][t][q] for (s, q, t) in where[:nbits]])

def decode_coded(llr, nbytes, profile):
    m, rate, rep = profile
    L = coded_len(nbytes, rate)
    c = llr[:L * rep].reshape(rep, L).sum(0)
    return bits_to_bytes(viterbi(depuncture(c, rate, nbytes * 8), nbytes * 8))

def nsyms_for(nbits, nc, m):
    return max(1, -(-nbits // (nc * m)))

def receive(x, start, masks=None, eps=None, est_eps=True):
    """Decode one burst whose up-chirp starts at `start` (float ok)."""
    masks = masks or {}
    out = {"ok": False, "start": start}
    start_i = int(round(start))
    rx = BurstRx(x, start_i, 0.0 if eps is None else eps)
    if not rx.train(): return out
    out["snr_db"] = rx.snr_db
    seg = x[start_i:start_i + CHIRP_UP_LEN]
    out["peak_dbfs"] = float(20 * np.log10(max(np.max(np.abs(seg)), 1e-9)))
    # header
    hp = HDR_PROFILE
    hbits = coded_len(16, hp[1]) * hp[2]
    llr = rx.section_llr(hbits, 1, DATA_BINS, 0, HDR_SYMS)
    if llr is None: return out
    h = decode_coded(llr, 16, hp)
    if h[0] != 0xA1 or crc16(h[:14]) != struct.unpack("<H", h[14:16])[0]:
        out["hdr_fail"] = True
        return out
    flags, prof, mask_id, seq, link_id, nblk, atten = h[1], h[2], h[3], *struct.unpack("<HIBB", h[4:12])
    dp, cp = prof & 15, prof >> 4
    out.update(ok=True, header=h, flags=flags, data_prof=dp, ctrl_prof=cp, mask_id=mask_id,
               seq=seq, link_id=link_id, nblk=nblk, atten=atten)
    cprof = CTRL_PROFILES[cp]
    cbits = coded_len(72, cprof[1]) * cprof[2]
    cs = nsyms_for(cbits, 140, cprof[0])
    dprof = DATA_PROFILES[dp]
    bins = mask_bins(masks.get(mask_id)) if mask_id else DATA_BINS
    dbits_blk = coded_len(255, dprof[1]) * dprof[2]
    ds = nsyms_for(dbits_blk * nblk, len(bins), dprof[0]) if nblk else 0
    # clock drift from the end chirp
    if est_eps and eps is None:
        nominal = start_i + CHIRP_UP_LEN + SYNC_GAP + (2 + HDR_SYMS + cs + ds) * NSYM
        pos, cc = locate(x, DOWN, nominal, 160)
        if pos is not None and cc > 0.2:
            span = nominal - start_i
            rx.eps = (pos - nominal) / span
            out["eps_ppm"] = rx.eps * 1e6
            rx.train()
            out["snr_db"] = rx.snr_db
    rx.perr, rx.pn = 0.0, 0                  # pilot quality measured from here on
    # data-aided SNR on the header: re-encode, compare with the equalized symbols
    from cpa1_ref import encode_section
    hb = encode_section(h, hp)
    _, where = interleave(hb, len(DATA_BINS), 1, SEED_HDR_PAD)
    full = list(hb) + __import__("cpa1_ref").scrambler_bits(SEED_HDR_PAD, len(where) - len(hb))
    ref = np.zeros((HDR_SYMS, len(DATA_BINS)))
    for i, (s_, q, t) in enumerate(where): ref[s_, q] = 2 * full[i] - 1
    rx.section_llr(hbits, 1, DATA_BINS, 0, HDR_SYMS)      # header again, with the drift known
    zz = np.array(rx.last_z); hh = np.array(rx.last_h)
    err = np.abs(zz - ref) ** 2 * hh                       # error in the received domain
    out["snr_da"] = float(10 * np.log10(max(np.sum(hh), 1e-12) / max(np.sum(err), 1e-12)))
    out["snr_da_carrier"] = 10 * np.log10(np.maximum(np.sum(hh, 0), 1e-12) / np.maximum(np.sum(err, 0), 1e-12))
    tr = x[rx.sym0:rx.sym0 + 2 * NSYM]
    out["sig_dbfs"] = float(20 * np.log10(max(np.sqrt(np.mean(tr ** 2)), 1e-9)))
    # ctrl
    llr = rx.section_llr(cbits, cprof[0], DATA_BINS, HDR_SYMS, cs)
    out["ctrl"] = None
    if llr is not None:
        cw = decode_coded(llr, 72, cprof)
        try:
            info = bytes(RS16.decode(cw)[0])
            info = scramble(info, SEED_CTRL)
            if crc32(info[:52]) == struct.unpack("<I", info[52:56])[0]:
                out["ctrl"] = info[:52]
        except reedsolo.ReedSolomonError:
            pass
    out["pilot_snr"] = float(-10 * np.log10(max(rx.perr / max(rx.pn, 1), 1e-6)))
    end = start_i + CHIRP_UP_LEN + SYNC_GAP + (2 + HDR_SYMS + cs + ds) * NSYM + CHIRP_DOWN_LEN
    out["clip"] = int(np.sum(np.abs(x[start_i:end]) >= 0.98))
    out["end"] = end
    # data
    out["blocks"] = []
    out["blocks_bad"] = 0
    if nblk:
        llr = rx.section_llr(dbits_blk * nblk, dprof[0], bins, HDR_SYMS + cs, ds)
        for b in range(nblk):
            if llr is None:
                out["blocks_bad"] += 1; continue
            cw = decode_coded(llr[b * dbits_blk:(b + 1) * dbits_blk], 255, dprof)
            try:
                dec = bytes(RS32.decode(cw)[0])
            except reedsolo.ReedSolomonError:
                out["blocks_bad"] += 1; continue
            full = scramble(dec, data_seed(b))
            ok = None
            if crc32(full[:219]) == struct.unpack("<I", full[219:223])[0] and 1 <= full[2] <= DATA_PAYLOAD:
                ok = (struct.unpack("<H", full[:2])[0], full[3], full[4:4 + full[2]])
            if ok: out["blocks"].append(ok)
            else: out["blocks_bad"] += 1
    return out


# ----------------------------------------------------------------- R frames (§6.7)
_RW = np.hanning(R_SYM - R_GUARD)
_RN = np.arange(R_SYM - R_GUARD)
_RE = {par: np.array([np.exp(-2j * np.pi * r_tone(k, par) * _RN / FS) * _RW for k in range(R_TONES)])
       for par in (0, 1)}

def r_receive(x, start, eps=None):
    """Decode a CALL / ANSWER frame whose up-chirp starts at `start`.
    Returns dict(ok, frame (12 bytes), type, link_id, try_no, level, b8, b9, snr)
    or dict(ok=False).  Timing drift: from the down-chirp when it is there."""
    xi = np.asarray(x)
    x = xi.astype(float) / 32768.0 if xi.dtype.kind == "i" else xi.astype(float)
    s0 = int(round(start)) + CHIRP_UP_LEN + SYNC_GAP
    if start + R_BURST_LEN > len(x): return dict(ok=False, short=True)
    if eps is None:
        exp_dn = s0 + R_NSYM * R_SYM
        p, c = locate(x, DOWN, exp_dn, 200)
        eps = (p - exp_dn) / (R_NSYM * R_SYM) if p is not None and c > 0.3 else 0.0
    E = np.zeros((R_NSYM, R_TONES))
    for s in range(R_NSYM):
        a = s0 + int(round((s * R_SYM + R_GUARD) * (1 + eps)))
        seg = x[a:a + R_SYM - R_GUARD]
        if len(seg) < R_SYM - R_GUARD: return dict(ok=False)
        E[s] = np.abs(_RE[s & 1] @ seg) ** 2
    nz = np.median(E, axis=1, keepdims=True) + 1e-12
    llr = np.zeros(R_NBITS)
    for i in range(R_NBITS):
        s, b = i % R_NSYM, 3 - i // R_NSYM
        on = [(k >> b) & 1 for k in range(R_TONES)]
        e1 = max(E[s][k] for k in range(R_TONES) if on[k])
        e0 = max(E[s][k] for k in range(R_TONES) if not on[k])
        llr[i] = np.clip((e1 - e0) / nz[s][0], -30, 30)
    w = np.array(scrambler_bits(R_SEED, R_NBITS))
    llr = llr * (1 - 2 * w)
    bits = viterbi(llr, 8 * R_LEN)
    fr = bits_to_bytes(bits)
    mx = E.max(axis=1)
    rest = (E.sum(axis=1) - mx) / (R_TONES - 1)
    snr = float(10 * np.log10(np.mean(mx) / (np.mean(rest) + 1e-12)))
    if crc16(fr[:R_LEN - 2]) != struct.unpack("<H", fr[R_LEN - 2:])[0]: return dict(ok=False, snr=snr)
    t, ver, link_id, try_no, lv, b8, b9 = struct.unpack("<BBIBbBB", fr[:R_LEN - 2])
    if ver != R_VER or t not in (R_CALL, R_ANSWER): return dict(ok=False, snr=snr)
    return dict(ok=True, frame=fr, type=t, link_id=link_id, try_no=try_no, level=lv, b8=b8, b9=b9,
                snr=snr, eps=eps, end=int(start + R_BURST_LEN * (1 + eps)))
