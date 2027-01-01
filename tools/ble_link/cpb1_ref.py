#!/usr/bin/env python3
# ColdPunk BLE link "CPB1" - reference implementation of frames, records and
# the secure session. Normative together with ble_link.md. Needs: cryptography.
import hashlib, hmac, struct, zlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# ----------------------------------------------------------------- GATT
SVC_UUID  = "ac44b99c-f74b-4a07-8bda-81662550edd8"
RX_UUID   = "ac44b99c-f74b-4a07-8bda-81662550edd9"   # PC -> device, write / write without response
TX_UUID   = "ac44b99c-f74b-4a07-8bda-81662550edda"   # device -> PC, notify
INFO_UUID = "ac44b99c-f74b-4a07-8bda-81662550eddb"   # read, public
NAME_PREFIX = "ColdPunk "
W0 = 4096                    # credit both sides may use before the first CREDIT frame
MAX_BODY = 600000       # 300000 before firmware 0.3.89

# ----------------------------------------------------------------- checksums
def crc32(b): return zlib.crc32(b) & 0xFFFFFFFF

# ----------------------------------------------------------------- transport frames
F_DATA, F_CREDIT, F_CLOSE = 0x01, 0x02, 0x03
def frame_data(seq, chunk):         return bytes([F_DATA]) + struct.pack("<H", seq & 0xFFFF) + chunk
def frame_credit(consumed, window): return bytes([F_CREDIT]) + struct.pack("<II", consumed & 0xFFFFFFFF, window)
def frame_close(reason):            return bytes([F_CLOSE, reason])

def split_stream(data, mtu, seq0=0):
    """Cut stream bytes into DATA frames for an ATT MTU (value <= mtu-3)."""
    room = mtu - 3 - 3
    out, seq = [], seq0
    for i in range(0, len(data), room):
        out.append(frame_data(seq, data[i:i + room])); seq += 1
    return out

HS_VERSION = 2               # 0.3.40: device-checked code (PAKE); 1 = old SAS handshake
INFO_BUSY, INFO_PAIR = 0x01, 0x02    # INFO byte 5 (INFO_PAIR: 0.3.41, takes paired HELLOs)
def info_value(name, busy=False, hs=HS_VERSION, pair=None):
    if pair is None: pair = hs >= 2
    n = name.encode()
    return (b"CPB1" + bytes([hs, (INFO_BUSY if busy else 0) | (INFO_PAIR if pair else 0), 3]) +
            struct.pack("<HH", W0, 247) + bytes([len(n)]) + n)

# ----------------------------------------------------------------- protocol 3 message
P3_MAGIC = bytes([0x4D, 0x57, 0x50, 0x4B, 0xC7, 0x3A, 0x5E, 0x91])
def p3_message(cmd, arg, payload=b""):
    h = P3_MAGIC + bytes([3, cmd, arg, 0]) + struct.pack("<I", len(payload))
    h += struct.pack("<I", crc32(h))
    m = h + payload
    return m + struct.pack("<I", crc32(m))

# ----------------------------------------------------------------- records
def record(rtype, body): return struct.pack("<BI", rtype, len(body)) + body

def hello_body(link_id, cmt, prog):
    p = prog.encode(); return bytes([1, 0]) + struct.pack("<I", link_id) + cmt + bytes([len(p)]) + p
def hello_r_body(pk_dev, nonce_dev, dev_name):
    n = dev_name.encode(); return bytes([1, 0]) + pk_dev + nonce_dev + bytes([3, len(n)]) + n
def reveal_body(pk_pc, nonce_pc): return pk_pc + nonce_pc

# --- handshake v2 (0.3.40, ble_link.md §8): HELLO / HELLO_R / CONFIRM
R_HELLO, R_HELLO_R, R_CONFIRM, R_ABORT, R_SEALED = 0x01, 0x02, 0x03, 0x04, 0x10
ABORT_CODE = 9                # ABORT reason: the code typed on the PC is wrong
def hello2_body(link_id, nonce_pc, y_pc_share, prog):
    p = prog.encode()
    return bytes([2, 0]) + struct.pack("<I", link_id) + nonce_pc + y_pc_share + bytes([len(p)]) + p
def hello2_sid(hello_b): return bytes(hello_b[2:22])           # link_id | nonce_pc
def hello2_parse(b):
    if len(b) < 55 or b[0] != 2 or b[1] != 0 or len(b) != 55 + b[54]: raise ValueError("HELLO v2")
    return struct.unpack("<I", b[2:6])[0], bytes(b[6:22]), bytes(b[22:54]), b[55:].decode()
def hello2_r_body(y_dev_share, nonce_dev, tag_dev, dev_name):
    n = dev_name.encode()
    return bytes([2, 0]) + y_dev_share + nonce_dev + tag_dev + bytes([3, len(n)]) + n
def hello2_r_parse(b):
    if len(b) < 68 or b[0] != 2 or b[1] != 0 or len(b) != 68 + b[67]: raise ValueError("HELLO_R v2")
    return bytes(b[2:34]), bytes(b[34:50]), bytes(b[50:66]), b[66], b[68:].decode()
def transcript2(hello_b, hello_r_b):
    """th = SHA-256("ColdPunk-ble-v2" | u32 len | HELLO | u32 len | HELLO_R without tag_dev)."""
    r = bytes(hello_r_b[:50]) + bytes(hello_r_b[66:])
    h = hashlib.sha256(b"ColdPunk-ble-v2")
    h.update(struct.pack("<I", len(hello_b))); h.update(hello_b)
    h.update(struct.pack("<I", len(r))); h.update(r)
    return h.digest()
def ci2(dev_name): return b"cpb2 " + dev_name.encode()

# ----------------------------------------------------------------- pairing (0.3.41, §8.8)
# Paired HELLO: 2 | 1 | link_id | nonce_pc[16] | E_pc[32] | pc_id[8] | m | prog
# HELLO_R:      2 | 1 | E_dev[32] | nonce_dev[16] | tag_dev[16] | 3 | nn | name
# ISK from pair.py (both static keys + ephemerals), th label "ColdPunk-ble-v2p",
# the same key / confirm labels as the code handshake.
HF_PAIRED = 0x01
E_PAIR = 10
IN_CONFIRMED, IN_LINK, IN_CLOSE, IN_PAIR_OFFER, IN_PAIRED = 1, 2, 3, 4, 5
FEAT_PAIR, FEAT_PAIRED = 0x01, 0x02
def hello_p_body(link_id, nonce_pc, e_pc_pub, pc_id8, prog):
    p = prog.encode()
    return (bytes([2, HF_PAIRED]) + struct.pack("<I", link_id) + nonce_pc + e_pc_pub + pc_id8 +
            bytes([len(p)]) + p)
def hello_p_parse(b):
    if len(b) < 63 or b[0] != 2 or b[1] != HF_PAIRED or len(b) != 63 + b[62]: raise ValueError("HELLO paired")
    return struct.unpack("<I", b[2:6])[0], bytes(b[6:22]), bytes(b[22:54]), bytes(b[54:62]), b[63:].decode()
def hello_p_r_body(e_dev_pub, nonce_dev, tag_dev, dev_name):
    n = dev_name.encode()
    return bytes([2, HF_PAIRED]) + e_dev_pub + nonce_dev + tag_dev + bytes([3, len(n)]) + n
def hello_p_r_parse(b):
    if len(b) < 68 or b[0] != 2 or b[1] != HF_PAIRED or len(b) != 68 + b[67]: raise ValueError("HELLO_R paired")
    return bytes(b[2:34]), bytes(b[34:50]), bytes(b[50:66]), b[66], b[68:].decode()
def transcript2p(hello_b, hello_r_b):
    """th = SHA-256("ColdPunk-ble-v2p" | u32 len | HELLO | u32 len | HELLO_R without tag_dev)."""
    r = bytes(hello_r_b[:50]) + bytes(hello_r_b[66:])
    h = hashlib.sha256(b"ColdPunk-ble-v2p")
    h.update(struct.pack("<I", len(hello_b))); h.update(hello_b)
    h.update(struct.pack("<I", len(r))); h.update(r)
    return h.digest()
def pair_offer_inner(s_pc_pub, pc_name):
    n = pc_name.encode("ascii", "replace")[:32]
    return bytes([IN_PAIR_OFFER]) + s_pc_pub + bytes([len(n)]) + n
def pair_offer_parse(inner):
    if len(inner) < 34 or inner[0] != IN_PAIR_OFFER or inner[33] > 32 or len(inner) != 34 + inner[33]:
        raise ValueError("PAIR_OFFER")
    return bytes(inner[1:33]), inner[34:].decode("ascii", "replace")
def paired_inner(s_dev_pub): return bytes([IN_PAIRED]) + s_dev_pub
def paired_parse(inner):
    if len(inner) != 33 or inner[0] != IN_PAIRED: raise ValueError("PAIRED")
    return bytes(inner[1:])
def session_keys2(isk, th):
    """-> k_pd, k_dp, tag_dev (in HELLO_R), tag_pc (CONFIRM body)."""
    prk = hkdf_extract(th, isk)
    return (hkdf_expand(prk, b"cpb2 key pc->dev", 32), hkdf_expand(prk, b"cpb2 key dev->pc", 32),
            hkdf_expand(prk, b"cpb2 confirm dev", 16), hkdf_expand(prk, b"cpb2 confirm pc", 16))

# ----------------------------------------------------------------- crypto
def hkdf_extract(salt, ikm): return hmac.new(salt, ikm, hashlib.sha256).digest()
def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
def x25519_pub(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def x25519(sk, pk):
    s = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))
    if s == bytes(32): raise ValueError("zero shared secret")
    return s

def commit(pk_pc, nonce_pc): return hashlib.sha256(b"cpb1 commit" + pk_pc + nonce_pc).digest()

def transcript(hello_b, hello_r_b, reveal_b):
    h = hashlib.sha256(b"ColdPunk-ble-v1")
    for b in (hello_b, hello_r_b, reveal_b):
        h.update(struct.pack("<I", len(b))); h.update(b)
    return h.digest()

def session_keys(shared, th):
    prk = hkdf_extract(th, shared)
    k_pd = hkdf_expand(prk, b"cpb1 key pc->dev", 32)
    k_dp = hkdf_expand(prk, b"cpb1 key dev->pc", 32)
    sas = struct.unpack(">I", hkdf_expand(prk, b"cpb1 sas", 4))[0] % 1000000
    return prk, k_pd, k_dp, "%06d" % sas

def _nonce_aad(link_id, ctr):
    return b"\0\0\0\0" + struct.pack("<Q", ctr), b"CPB1" + struct.pack("<I", link_id) + b"\x10" + struct.pack("<Q", ctr)
def seal(key, link_id, ctr, inner):
    nonce, aad = _nonce_aad(link_id, ctr)
    return record(0x10, struct.pack("<Q", ctr) + ChaCha20Poly1305(key).encrypt(nonce, inner, aad))
def open_sealed(key, link_id, want_ctr, body):
    ctr = struct.unpack("<Q", body[:8])[0]
    if ctr != want_ctr: raise ValueError("ctr")
    nonce, aad = _nonce_aad(link_id, ctr)
    return ChaCha20Poly1305(key).decrypt(nonce, body[8:], aad)

def confirmed_inner(dev_id, features=None):
    """features (0.3.41): byte after the ID, FEAT_PAIR | FEAT_PAIRED; None = 0.3.40 form."""
    i = dev_id.encode(); return bytes([0x01, len(i)]) + i + (b"" if features is None else bytes([features]))
def confirmed_features(inner):
    """The features byte after the ID; 0 for firmware before 0.3.41 (no byte)."""
    k = 2 + inner[1]
    return inner[k] if len(inner) > k else 0
def confirmed_id(inner):
    if inner[0] != 0x01 or len(inner) < 2 or len(inner) < 2 + inner[1] or inner[1] > 16: raise ValueError("CONFIRMED")
    return inner[2:2 + inner[1]].decode("ascii")

import re
NAME_RE = re.compile(r"^ColdPunk (\?[0-9A-F]{4}|[0-9A-F]{4}(-[0-9A-F]{4})?)$")
def name_id(name):
    """ID part of an advertised name with ID, else None (no-ID / no-eFuse names)."""
    m = NAME_RE.match(name)
    if not m: raise ValueError("not a ColdPunk name")
    s = m.group(1); return s if len(s) == 9 else None

def progress_total(body_len, sealed_link=True):
    return body_len - 49 if sealed_link else body_len
