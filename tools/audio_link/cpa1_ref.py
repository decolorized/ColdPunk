#!/usr/bin/env python3
# ColdPunk audio link "CPA1" - reference implementation of the TRANSMIT side
# (bit-exact) + session crypto. Normative together with audio_link.md.
# Needs: numpy, cryptography.  No receiver here (receiver algorithms are free).
import hashlib, hmac, struct, zlib
import numpy as np
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

# ----------------------------------------------------------------- constants
FS          = 48000
NFFT        = 1024
NCP         = 256
NSYM        = NFFT + NCP            # 1280 samples per OFDM symbol
BIN_LO      = 32                    # 1500.0 Hz
BIN_HI      = 191                   # 8953.125 Hz (inclusive)
USED_BINS   = list(range(BIN_LO, BIN_HI + 1))          # 160
PILOT_BINS  = [k for k in USED_BINS if (k - BIN_LO) % 8 == 0]   # 20
DATA_BINS   = [k for k in USED_BINS if (k - BIN_LO) % 8 != 0]   # 140
CHIRP_UP_LEN   = 4096
CHIRP_DOWN_LEN = 2048
CHIRP_F0, CHIRP_F1 = 1500.0, 9000.0
CHIRP_FADE  = 64
SYNC_GAP    = 256
ZC_ROOT     = 7
ROT_K       = 37                    # per-symbol carrier rotation
HDR_LEN     = 16
HDR_SYMS    = 8
DATA_INFO   = 223                   # data block info bytes (before RS)
DATA_PAYLOAD= 215
DATA_NSYM_RS= 32                    # RS(255,223)
CTRL_INFO   = 56                    # 52 bytes ACK + CRC32
CTRL_NSYM_RS= 16                    # RS(72,56), shortened from RS(255,239)
SEED_HDR_PAD= 0x7F
SEED_CTRL   = 0x5D

# profile id -> (bits per carrier, code rate, repetition)
DATA_PROFILES = {
    0: (1, "1/2", 4),   # A0
    1: (1, "1/2", 2),   # A1
    2: (1, "1/2", 1),   # A2
    3: (2, "1/2", 1),   # A3
    4: (2, "3/4", 1),   # A4
    5: (4, "1/2", 1),   # A5
    6: (4, "2/3", 1),   # A6
    7: (4, "3/4", 1),   # A7
    8: (6, "2/3", 1),   # A8  64-QAM, close range only
    9: (6, "3/4", 1),   # A9  64-QAM, close range only
}
CTRL_PROFILES = {0: (1, "1/2", 4), 1: (1, "1/2", 2), 2: (2, "1/2", 2)}   # C0 C1 C2
HDR_PROFILE = (1, "1/2", 4)

# ----------------------------------------------------------------- checksums
def crc32(b):  return zlib.crc32(b) & 0xFFFFFFFF            # IEEE / zlib

def crc16(b):                                               # CRC-16/CCITT-FALSE
    c = 0xFFFF
    for x in b:
        c ^= x << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c

# ----------------------------------------------------------------- sequences
def scrambler_bits(seed, n):        # x^7 + x^4 + 1, 7-bit state, seed != 0
    s, out = seed & 0x7F, []
    for _ in range(n):
        fb = ((s >> 6) ^ (s >> 3)) & 1
        s = ((s << 1) | fb) & 0x7F
        out.append(fb)
    return out

def pn9_bits(n):                    # x^9 + x^5 + 1, state 0x1FF
    s, out = 0x1FF, []
    for _ in range(n):
        fb = ((s >> 8) ^ (s >> 4)) & 1
        s = ((s << 1) | fb) & 0x1FF
        out.append(fb)
    return out
PN9 = pn9_bits(511)

def bytes_to_bits(b):  return [(x >> (7 - i)) & 1 for x in b for i in range(8)]   # MSB first
def bits_to_bytes(bits):
    return bytes(sum(bits[i + j] << (7 - j) for j in range(8)) for i in range(0, len(bits), 8))

def scramble(data, seed):
    sb = bits_to_bytes(scrambler_bits(seed, 8 * len(data)))
    return bytes(a ^ b for a, b in zip(data, sb))

def data_seed(pos):  return (pos % 127) + 1          # pos = place of the block in its burst (0..63)

# ----------------------------------------------------------------- Reed-Solomon
GF_EXP, GF_LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    GF_EXP[_i] = _x; GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100: _x ^= 0x11D
for _i in range(255, 512): GF_EXP[_i] = GF_EXP[_i - 255]
def gf_mul(a, b):  return 0 if a == 0 or b == 0 else GF_EXP[GF_LOG[a] + GF_LOG[b]]

def rs_generator(nsym):             # prod_{i=0}^{nsym-1} (x - a^i), fcr = 0
    g = [1]
    for i in range(nsym):
        ng = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            ng[j] ^= c
            ng[j + 1] ^= gf_mul(c, GF_EXP[i])
        g = ng
    return g

def rs_encode(msg, nsym):           # systematic, parity appended
    g = rs_generator(nsym)
    buf = list(msg) + [0] * nsym
    for i in range(len(msg)):
        c = buf[i]
        if c:
            for j in range(1, len(g)):
                buf[i + j] ^= gf_mul(g[j], c)
    return bytes(msg) + bytes(buf[len(msg):])

# ----------------------------------------------------------------- convolutional
G0, G1 = 0o133, 0o171
PUNCT = {"1/2": [1, 1], "2/3": [1, 1, 1, 0], "3/4": [1, 1, 1, 0, 0, 1]}

def conv_encode(bits, rate):
    reg, out = 0, []
    for b in list(bits) + [0] * 6:                      # 6 tail bits
        reg = (reg >> 1) | (b << 6)                     # bit6 = newest input
        out.append(bin(reg & G0).count("1") & 1)        # A
        out.append(bin(reg & G1).count("1") & 1)        # B
    p = PUNCT[rate]
    return [c for i, c in enumerate(out) if p[i % len(p)]]

def encode_section(info_bytes, profile):
    m, rate, rep = profile
    c = conv_encode(bytes_to_bits(info_bytes), rate)
    return c * rep

# ----------------------------------------------------------------- blocks
def data_block(index, payload, pos, flags=0):
    assert len(payload) <= DATA_PAYLOAD
    info = struct.pack("<HBB", index & 0xFFFF, len(payload), flags) + payload.ljust(DATA_PAYLOAD, b"\0")
    info += struct.pack("<I", crc32(info))
    return rs_encode(scramble(info, data_seed(pos)), DATA_NSYM_RS)         # 255 bytes

def ctrl_block(ack52):
    assert len(ack52) == 52
    info = ack52 + struct.pack("<I", crc32(ack52))
    return rs_encode(scramble(info, SEED_CTRL), CTRL_NSYM_RS)              # 72 bytes

def burst_header(flags, data_prof, ctrl_prof, mask_id, seq, link_id, n_blocks, atten):
    h = struct.pack("<BBBBHIBBH", 0xA1, flags, (ctrl_prof << 4) | data_prof, mask_id,
                    seq & 0xFFFF, link_id, n_blocks, atten, 0)
    return h + struct.pack("<H", crc16(h))

# ----------------------------------------------------------------- mapping
def interleave(bits, nc, m, pad_seed):
    nb = nc * m
    S = max(1, -(-len(bits) // nb))
    T = S * nb
    full = list(bits) + scrambler_bits(pad_seed, T - len(bits))
    grid = [[[0] * m for _ in range(nc)] for _ in range(S)]
    where = []
    for i in range(T):
        s, r = i % S, i // S
        q = (r % nc + s * ROT_K) % nc
        t = r // nc
        grid[s][q][t] = full[i]
        where.append((s, q, t))
    return grid, where

SQ2, SQ10, SQ42 = np.sqrt(2.0), np.sqrt(10.0), np.sqrt(42.0)
QAM16 = {(0, 0): -3, (0, 1): -1, (1, 1): 1, (1, 0): 3}
QAM64 = {(0, 0, 0): -7, (0, 0, 1): -5, (0, 1, 1): -3, (0, 1, 0): -1,
         (1, 1, 0): 1, (1, 1, 1): 3, (1, 0, 1): 5, (1, 0, 0): 7}      # Gray, as 802.11a
def modulate(bits_of_carrier):
    b = bits_of_carrier
    if len(b) == 1: return complex(2 * b[0] - 1, 0)
    if len(b) == 2: return complex(2 * b[0] - 1, 2 * b[1] - 1) / SQ2
    if len(b) == 4: return complex(QAM16[(b[0], b[1])], QAM16[(b[2], b[3])]) / SQ10
    return complex(QAM64[(b[0], b[1], b[2])], QAM64[(b[3], b[4], b[5])]) / SQ42

def pilot_value(sym_index, pilot_i):  return 1.0 - 2.0 * PN9[(sym_index * 20 + pilot_i) % 511]

def training_spectrum():
    return {k: np.exp(-1j * np.pi * ZC_ROOT * (k - BIN_LO) ** 2 / 160.0) for k in USED_BINS}

def ofdm_symbol(spec):              # spec: {bin: complex}; returns 1280 float samples
    X = np.zeros(NFFT, dtype=complex)
    for k, v in spec.items():
        X[k] = v; X[NFFT - k] = np.conj(v)
    x = np.fft.ifft(X).real * NFFT / np.sqrt(2 * len(spec))  # unit-ish RMS
    return np.concatenate([x[-NCP:], x])

def data_spectrum(sym_index, carriers_values, active_bins):
    spec = {k: pilot_value(sym_index, i) for i, k in enumerate(PILOT_BINS)}
    for k in DATA_BINS: spec[k] = 0j                         # masked = silent
    for k, v in zip(active_bins, carriers_values): spec[k] = v
    return spec

def chirp(f0, f1, n):
    t = np.arange(n) / FS
    T = n / FS
    ph = 2 * np.pi * (f0 * t + (f1 - f0) * t * t / (2 * T))
    w = np.ones(n)
    ramp = 0.5 - 0.5 * np.cos(np.pi * np.arange(CHIRP_FADE) / CHIRP_FADE)
    w[:CHIRP_FADE] = ramp; w[-CHIRP_FADE:] = ramp[::-1]
    return np.sin(ph) * w * np.sqrt(2)                      # RMS ~1

def mask_bins(mask20):              # 20-byte mask, bit = (k-32), LSB first; None = all
    if mask20 is None: return DATA_BINS
    return [k for k in DATA_BINS if (mask20[(k - BIN_LO) // 8] >> ((k - BIN_LO) % 8)) & 1]

def section_symbols(bits, profile, bins, pad_seed, sym0):
    m = profile[0]
    grid, _ = interleave(bits, len(bins), m, pad_seed)
    return [ofdm_symbol(data_spectrum(sym0 + s, [modulate(c) for c in row], bins))
            for s, row in enumerate(grid)]

def make_burst(header16, ctrl72, data_blocks, data_prof, ctrl_prof, mask20=None, gain=0.25):
    parts = [chirp(CHIRP_F0, CHIRP_F1, CHIRP_UP_LEN), np.zeros(SYNC_GAP)]
    tr = ofdm_symbol(training_spectrum())
    parts += [tr, tr]
    syms = section_symbols(encode_section(header16, HDR_PROFILE), HDR_PROFILE, DATA_BINS, SEED_HDR_PAD, 0)
    syms += section_symbols(encode_section(ctrl72, CTRL_PROFILES[ctrl_prof]), CTRL_PROFILES[ctrl_prof],
                            DATA_BINS, SEED_HDR_PAD, len(syms))
    if data_blocks:
        p = DATA_PROFILES[data_prof]
        bits = [b for blk in data_blocks for b in encode_section(blk, p)]
        syms += section_symbols(bits, p, mask_bins(mask20), SEED_HDR_PAD, len(syms))
    parts += syms
    parts.append(chirp(CHIRP_F1, CHIRP_F0, CHIRP_DOWN_LEN))
    x = np.concatenate(parts) * gain
    return np.clip(np.round(x * 32767), -32768, 32767).astype(np.int16)

# ----------------------------------------------------------------- protocol 3 message
P3_MAGIC = bytes([0x4D, 0x57, 0x50, 0x4B, 0xC7, 0x3A, 0x5E, 0x91])
def p3_message(cmd, arg, payload=b""):
    h = P3_MAGIC + bytes([3, cmd, arg, 0]) + struct.pack("<I", len(payload))
    h += struct.pack("<I", crc32(h))
    m = h + payload
    return m + struct.pack("<I", crc32(m))

# ----------------------------------------------------------------- records
def record(rtype, body):  return struct.pack("<BI", rtype, len(body)) + body

def hkdf_extract(salt, ikm):  return hmac.new(salt, ikm, hashlib.sha256).digest()
def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:n]

def x25519_pub(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def x25519(sk, pk):
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))

def commit(pk_pc, nonce_pc):  return hashlib.sha256(b"cpa1 commit" + pk_pc + nonce_pc).digest()

def session_keys(shared, link_id, cmt, pk_dev, nonce_dev, pk_pc, nonce_pc):
    th = hashlib.sha256(b"ColdPunk-audio-v1" + struct.pack("<I", link_id) + cmt +
                        pk_dev + nonce_dev + pk_pc + nonce_pc).digest()
    prk = hkdf_extract(th, shared)
    k = {n: hkdf_expand(prk, ("cpa1 " + n).encode(), 32)
         for n in ("key pc->dev", "key dev->pc", "ack pc->dev", "ack dev->pc")}
    sas = struct.unpack(">I", hkdf_expand(prk, b"cpa1 sas", 4))[0] % 1000000
    return th, prk, k, "%06d" % sas

# --- handshake v2 (0.3.40, audio_link.md §10.2): the DEVICE checks the code (PAKE, pake.py)
HS_VERSION = 2
ABORT_CODE = 9                 # ABORT reason: the code typed on the PC is wrong
CI2 = b"cpa2"                  # PAKE channel id of the sound link
def hello2_body(link_id, nonce_pc, y_pc_share, name):
    return bytes([2, 0]) + struct.pack("<I", link_id) + nonce_pc + y_pc_share + bytes([len(name)]) + name
def hello2_parse(b):
    if len(b) < 55 or b[0] != 2 or b[1] != 0: raise ValueError("HELLO v2")
    m = min(b[54], 32, len(b) - 55)
    return struct.unpack("<I", b[2:6])[0], bytes(b[6:22]), bytes(b[22:54]), bytes(b[55:55 + m])
def hello2_sid(hello_b): return bytes(hello_b[2:22])           # link_id | nonce_pc
def hello2_r_body(y_dev_share, nonce_dev, max_profile, tag_dev):
    return bytes([2, 0]) + y_dev_share + nonce_dev + bytes([max_profile, 3]) + tag_dev
def hello2_r_parse(b):
    if len(b) < 68 or b[0] != 2 or b[1] != 0: raise ValueError("HELLO_R v2")
    return bytes(b[2:34]), bytes(b[34:50]), b[50], b[51], bytes(b[52:68])
def transcript2(link_id, hello_b, hello_r_b):
    """th = SHA-256("ColdPunk-audio-v2" | link_id u32 | HELLO | HELLO_R[0..52), i.e. without tag_dev)."""
    return hashlib.sha256(b"ColdPunk-audio-v2" + struct.pack("<I", link_id) + bytes(hello_b) +
                          bytes(hello_r_b[:52])).digest()
def session_keys2(isk, th):
    """-> (keys dict as session_keys, tag_dev 16, tag_pc 16)."""
    prk = hkdf_extract(th, isk)
    k = {n: hkdf_expand(prk, ("cpa2 " + n).encode(), 32)
         for n in ("key pc->dev", "key dev->pc", "ack pc->dev", "ack dev->pc")}
    return k, hkdf_expand(prk, b"cpa2 confirm dev", 16), hkdf_expand(prk, b"cpa2 confirm pc", 16)

# --- pairing (0.3.41, audio_link.md §10.8): a PC the device remembered needs no code.
# HELLO   2 | 1 | link_id u32 | nonce_pc[16] | E_pc[32] | pc_id[8] | m | name[m]
# HELLO_R 2 | 1 | E_dev[32] | nonce_dev[16] | max_profile | 3 | tag_dev[16]
# ISK = pair.py (both static keys + fresh ephemerals); th label "ColdPunk-audio-v2p".
HF_PAIRED = 0x01
E_PAIR = 10                    # ABORT: unknown PC (keeps listening) / failed proof
IN_PAIR_OFFER, IN_PAIRED = 4, 5
FEAT_PAIR, FEAT_PAIRED = 0x01, 0x02     # CONFIRMED byte 1 (0.3.41)
def hello_p_body(link_id, nonce_pc, e_pc_pub, pc_id8, name):
    return (bytes([2, HF_PAIRED]) + struct.pack("<I", link_id) + nonce_pc + e_pc_pub + pc_id8 +
            bytes([len(name)]) + name)
def hello_p_parse(b):
    if len(b) < 63 or b[0] != 2 or b[1] != HF_PAIRED: raise ValueError("HELLO paired")
    m = min(b[62], 32, len(b) - 63)
    return struct.unpack("<I", b[2:6])[0], bytes(b[6:22]), bytes(b[22:54]), bytes(b[54:62]), bytes(b[63:63 + m])
def hello_p_r_body(e_dev_pub, nonce_dev, max_profile, tag_dev):
    return bytes([2, HF_PAIRED]) + e_dev_pub + nonce_dev + bytes([max_profile, 3]) + tag_dev
def hello_p_r_parse(b):
    if len(b) < 68 or b[0] != 2 or b[1] != HF_PAIRED: raise ValueError("HELLO_R paired")
    return bytes(b[2:34]), bytes(b[34:50]), b[50], b[51], bytes(b[52:68])
def transcript2p(link_id, hello_b, hello_r_b):
    """th = SHA-256("ColdPunk-audio-v2p" | link_id u32 | HELLO | HELLO_R[0..52))."""
    return hashlib.sha256(b"ColdPunk-audio-v2p" + struct.pack("<I", link_id) + bytes(hello_b) +
                          bytes(hello_r_b[:52])).digest()
def pair_offer_inner(s_pc_pub, pc_name):
    n = pc_name.encode("ascii", "replace")[:32] if isinstance(pc_name, str) else bytes(pc_name)[:32]
    return bytes([IN_PAIR_OFFER]) + s_pc_pub + bytes([len(n)]) + n
def pair_offer_parse(inner):
    if len(inner) < 34 or inner[0] != IN_PAIR_OFFER or inner[33] > 32 or len(inner) != 34 + inner[33]:
        raise ValueError("PAIR_OFFER")
    return bytes(inner[1:33]), inner[34:].decode("ascii", "replace")
def paired_inner(s_dev_pub): return bytes([IN_PAIRED]) + s_dev_pub
def confirmed_features(inner):
    """CONFIRMED byte 1 (0.3.41); 0 for older firmware (CONFIRMED is 1 byte)."""
    return inner[1] if len(inner) > 1 else 0

def seal(key, link_id, ctr, inner):
    nonce = b"\0\0\0\0" + struct.pack("<Q", ctr)
    aad = b"CPA1" + struct.pack("<I", link_id) + b"\x10" + struct.pack("<Q", ctr)
    return record(0x10, struct.pack("<Q", ctr) + ChaCha20Poly1305(key).encrypt(nonce, inner, aad))

def ack_tag(akey, header16, ack52):
    return hmac.new(akey, header16[:14] + ack52[:44], hashlib.sha256).digest()[:8]


# ----------------------------------------------------------------- R frames ("R2-D2" call / answer)
# audio_link.md §6.7 (2026-12-15, doc v6.0): before the first OFDM burst the PC
# CALLs and the device ANSWERs with slow, whistling 16-tone FSK frames (~45 bit/s):
# the same up-chirp for sync, then 51 symbols of 40 ms, each a tone that glides
# for 5 ms from the previous tone, then the down-chirp.
R_TONES     = 16
R_F0        = 1500.0               # tone k = R_F0 + R_DF*k (+ R_DF/2 on odd symbols)
R_DF        = 375.0
R_SYM       = 1920                 # 40 ms
R_GLIDE     = 240                  # 5 ms frequency glide at the start of a symbol
R_GUARD     = 480                  # receiver skips the first 10 ms (glide + echo)
R_INFO      = 10                   # bytes before CRC-16
R_LEN       = R_INFO + 2           # 12 bytes
R_NBITS     = 2 * (8 * R_LEN + 6)  # 204 coded bits (conv K=7 r1/2 with tail)
R_NSYM      = R_NBITS // 4         # 51 symbols
R_SEED      = 0x2B                 # whitening of the coded bits (x^7+x^4+1)
R_CALL, R_ANSWER, R_VER = 0x52, 0x72, 1
R_BURST_LEN = CHIRP_UP_LEN + SYNC_GAP + R_NSYM * R_SYM + CHIRP_DOWN_LEN     # 104320 = 2.17 s

def r_tone(k, s):  return R_F0 + R_DF * k + (R_DF / 2 if s & 1 else 0.0)

def r_frame(ftype, link_id, try_no, level_dbfs, b8, b9=0):
    """CALL (PC): b8 = features (bit0: starts at A0/C0, smooth rate), b9 = 0.
    ANSWER (device): b8 = SNR of the CALL x2 (int8), b9 = max data profile."""
    lv = int(max(-128, min(127, round(level_dbfs))))
    i = struct.pack("<BBIBbBB", ftype, R_VER, link_id & 0xFFFFFFFF, try_no & 0xFF, lv, b8 & 0xFF, b9 & 0xFF)
    return i + struct.pack("<H", crc16(i))

def r_symbols(frame12):
    """Tone index of each of the 51 symbols: coded bit i -> symbol i % 51,
    tone bit 3 - i // 51 (bit 3 = MSB of the tone index), after whitening."""
    c = conv_encode(bytes_to_bits(frame12), "1/2")
    w = scrambler_bits(R_SEED, len(c))
    c = [a ^ b for a, b in zip(c, w)]
    tones = [0] * R_NSYM
    for i, b in enumerate(c):
        tones[i % R_NSYM] |= b << (3 - i // R_NSYM)
    return tones

def make_r_burst(frame12, gain=0.25):
    tones = r_symbols(frame12)
    f = np.empty(R_NSYM * R_SYM)
    prev = r_tone(tones[0], 0)
    for s, k in enumerate(tones):
        ft = r_tone(k, s)
        seg = np.full(R_SYM, ft)
        seg[:R_GLIDE] = prev + (ft - prev) * np.arange(R_GLIDE) / R_GLIDE
        f[s * R_SYM:(s + 1) * R_SYM] = seg
        prev = ft
    ph = np.concatenate([[0.0], np.cumsum(2 * np.pi * f[:-1] / FS)])
    w = np.ones(len(f))
    ramp = 0.5 - 0.5 * np.cos(np.pi * np.arange(CHIRP_FADE) / CHIRP_FADE)
    w[:CHIRP_FADE] = ramp; w[-CHIRP_FADE:] = ramp[::-1]
    body = np.sin(ph) * w * np.sqrt(2)
    x = np.concatenate([chirp(CHIRP_F0, CHIRP_F1, CHIRP_UP_LEN), np.zeros(SYNC_GAP), body,
                        chirp(CHIRP_F1, CHIRP_F0, CHIRP_DOWN_LEN)]) * gain
    return np.clip(np.round(x * 32767), -32768, 32767).astype(np.int16)
