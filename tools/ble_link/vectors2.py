# Vectors of the CPB1 handshake v2 (ble_link.md appendix B, 0.3.40): the
# device-checked code (PAKE). Run: python3 vectors2.py <dir of cpb1_ref.py>
import sys, struct; sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else ".")
from cpb1_ref import *
import pake
H = lambda b: b.hex()
rnd_dev = bytes([0x10, 0x32, 0x54, 0x06]) + bytes(range(0x21, 0x41)) + bytes(range(0xB0, 0xC0))
pos = [0]
def take(n): b = rnd_dev[pos[0]:pos[0] + n]; pos[0] += n; return b
code = pake.code_from_random(take)
y_dev, n_dev = take(32), take(16)
y_pc, n_pc = bytes(range(1, 33)), bytes(range(0xA0, 0xB0))
link, dev, prog = 0x11223344, "ColdPunk 1A2B-3C4D", "mwpc1"
sid = struct.pack("<I", link) + n_pc
g = pake.generator(code, ci2(dev), sid)
Y_pc, Y_dev = pake.share(y_pc, g), pake.share(y_dev, g)
isk = pake.isk(y_pc, Y_dev, Y_pc, Y_dev, sid); assert isk == pake.isk(y_dev, Y_pc, Y_pc, Y_dev, sid)
hb = hello2_body(link, n_pc, Y_pc, prog)
assert hello2_sid(hb) == sid
hr0 = hello2_r_body(Y_dev, n_dev, bytes(16), dev)
th = transcript2(hb, hr0)
kpd, kdp, tdev, tpc = session_keys2(isk, th)
hrb = hello2_r_body(Y_dev, n_dev, tdev, dev)
assert transcript2(hb, hrb) == th
print("code", code)
for n, v in [("g", g), ("Y_pc", Y_pc), ("Y_dev", Y_dev), ("isk", isk), ("th", th), ("k_pd", kpd), ("k_dp", kdp),
             ("tag_dev", tdev), ("tag_pc", tpc)]: print(n, H(v))
print("HELLO", H(record(R_HELLO, hb)))
print("HELLO_R", H(record(R_HELLO_R, hrb)))
print("CONFIRM", H(record(R_CONFIRM, tpc)))
conf = seal(kdp, link, 0, confirmed_inner("1A2B-3C4D", 0)); print("CONFIRMED", H(conf))
ping = p3_message(1, 0x2A, b"hi"); print("SEALED_PING", H(seal(kpd, link, 0, b"\x02" + ping)))
print("CLOSE_dev_ctr1", H(seal(kdp, link, 1, b"\x03\x04")))
print("INFO", H(info_value(dev)))   # 0.3.41: flags byte 0x02 (pairing)
print("frames_mtu23", [H(f) for f in split_stream(record(R_HELLO, hb), 23)])
# wrong code: other generator -> other ISK -> tags differ
g2 = pake.generator("000000" if code != "000000" else "000001", ci2(dev), sid)
isk2 = pake.isk(y_pc, Y_dev, pake.share(y_pc, g2), Y_dev, sid)
assert session_keys2(isk2, th)[2] != tdev
