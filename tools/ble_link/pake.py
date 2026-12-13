"""PAKE for the ColdPunk wireless links (0.3.40) - Python twin of
src/crypto/pake.c. The device shows a random 6-digit code, the user types it
on the PC, the DEVICE checks it. CPace-style balanced PAKE on X25519: the code
is the password, nothing that allows an offline guess crosses the channel.

  g   = Elligator2(SHA-512("ColdPunk-PAKE-1" | lv(code) | lv(ci) | lv(sid))[:32])
  Y   = X25519(y, g)
  K   = X25519(y, Y_peer)        (Y and K must not be all zero)
  ISK = SHA-512("ColdPunk-PAKE-1 isk" | lv(sid) | K | Y_pc | Y_dev)[:32]

lv(x) = one length byte, then x. The same file is in tools/ble_link and
tools/audio_link (keep them identical).
"""
import hashlib, secrets

P = 2**255 - 19
J = 486662
DSI = b"ColdPunk-PAKE-1"
DSI_ISK = b"ColdPunk-PAKE-1 isk"

def _lv(x):
    return bytes([len(x)]) + x

def elligator2(r32):
    """RFC 9380 6.7.1, u-coordinate only (bit 255 ignored)."""
    r = int.from_bytes(r32, "little") & ((1 << 255) - 1)
    r %= P
    x1 = (-J * pow(1 + 2 * r * r, P - 2, P)) % P
    gx = (x1 * (x1 * (x1 + J) + 1)) % P
    u = x1 if pow(gx, (P - 1) // 2, P) in (0, 1) else (-x1 - J) % P
    return u.to_bytes(32, "little")

def _x25519(k, u):
    """RFC 7748 X25519 (pure Python, any u - also used when the cryptography
    package is missing)."""
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % P; AA = A * A % P; B = (x2 - z2) % P; BB = B * B % P
        E = (AA - BB) % P; C = (x3 + z3) % P; D = (x3 - z3) % P
        DA = D * A % P; CB = C * B % P
        x3 = (DA + CB) ** 2 % P; z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P; z2 = E * (AA + 121665 * E) % P
    if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")

def x25519(k, u):
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        try:
            return X25519PrivateKey.from_private_bytes(bytes(k)).exchange(
                X25519PublicKey.from_public_bytes(bytes(u)))
        except ValueError:          # the library refuses an all-zero result
            return bytes(32)
    except ImportError:
        return _x25519(k, u)

def generator(code, ci, sid):
    if isinstance(code, str): code = code.encode()
    if isinstance(ci, str): ci = ci.encode()
    if len(code) != 6 or not code.isdigit(): raise ValueError("code: 6 digits")
    d = hashlib.sha512(DSI + _lv(code) + _lv(ci) + _lv(bytes(sid))).digest()
    return elligator2(d[:32])

def share(y, g):
    Y = x25519(y, g)
    if Y == bytes(32): raise ValueError("zero share")
    return Y

def isk(y, Y_peer, Y_pc, Y_dev, sid):
    if Y_peer == bytes(32): raise ValueError("zero share")
    K = x25519(y, Y_peer)
    if K == bytes(32): raise ValueError("zero shared point")
    return hashlib.sha512(DSI_ISK + _lv(bytes(sid)) + K + Y_pc + Y_dev).digest()[:32]

def random_code():
    return "%06d" % secrets.randbelow(1000000)

def code_from_random(take):
    """The device's way (pake.c): take(4) -> u32 LE, retry while >= 4294000000,
    then % 10^6. For test vectors with fixed random bytes."""
    while True:
        v = int.from_bytes(take(4), "little")
        if v < 4294000000: return "%06d" % (v % 1000000)
