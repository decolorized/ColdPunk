"""Optional pairing of a PC with a ColdPunk device (0.3.41) - Python twin of
src/crypto/pair.c. In a session opened with the code (PAKE) the user ticks
"Запомнить этот ПК" on the device; the device keeps the PC's static X25519
public key S_pc and sends its own S_dev back. Later connections of that PC
need no code: Noise-KK-like proof of both static keys with fresh ephemerals.

  ee = X25519(e_pc, E_dev)  es = X25519(e_pc, S_dev)  se = X25519(s_pc, E_dev)
  ISK = SHA-512("ColdPunk-pair-1 isk" | lv(sid) | ee | es | se | E_pc | E_dev)[:32]
  pc_id = SHA-256("ColdPunk pair id" | S_pc)[:8]

The same file is in tools/ble_link and tools/audio_link (keep them identical).
"""
import hashlib, secrets
from pake import x25519

BASE = (9).to_bytes(32, "little")
MAX_PCS = 8

def pub(priv):
    return x25519(priv, BASE)

def new_key():
    k = secrets.token_bytes(32)
    return k, pub(k)

def pc_id(pc_pub):
    return hashlib.sha256(b"ColdPunk pair id" + bytes(pc_pub)).digest()[:8]

def _isk(ee, es, se, E_pc, E_dev, sid):
    for v in (ee, es, se):
        if v == bytes(32):
            raise ValueError("pairing: zero shared point")
    return hashlib.sha512(b"ColdPunk-pair-1 isk" + bytes([len(sid)]) + bytes(sid) + ee + es + se +
                          bytes(E_pc) + bytes(E_dev)).digest()[:32]

def isk_pc(e_pc, pc_priv, E_dev, S_dev, E_pc, sid):
    return _isk(x25519(e_pc, E_dev), x25519(e_pc, S_dev), x25519(pc_priv, E_dev), E_pc, E_dev, sid)

def isk_dev(e_dev, dev_priv, E_pc, S_pc, E_dev, sid):
    return _isk(x25519(e_dev, E_pc), x25519(dev_priv, E_pc), x25519(e_dev, S_pc), E_pc, E_dev, sid)
