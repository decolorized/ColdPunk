# Vectors of the CPB1 pairing (ble_link.md appendix A.5, 0.3.41): paired HELLO,
# HELLO_R, CONFIRM, CONFIRMED with features, PAIR_OFFER and PAIRED.
# Run: python3 vectors3.py <dir of cpb1_ref.py>
import sys, struct; sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else ".")
from cpb1_ref import *
import pair
H = lambda b: b.hex()
k = lambda b: bytes((b + i) & 0xFF for i in range(32))
pc_priv, dev_priv, e_pc, e_dev = k(0x11), k(0x41), k(0x71), k(0x21)
S_pc, S_dev, E_pc, E_dev = pair.pub(pc_priv), pair.pub(dev_priv), pair.pub(e_pc), pair.pub(e_dev)
n_pc, n_dev = bytes(range(0xA0, 0xB0)), bytes(range(0xB0, 0xC0))
link, dev, prog, dev_id = 0x11223344, "ColdPunk 1A2B-3C4D", "mwpc1", "1A2B-3C4D"
hb = hello_p_body(link, n_pc, E_pc, pair.pc_id(S_pc), prog)
sid = hb[2:22]
isk = pair.isk_pc(e_pc, pc_priv, E_dev, S_dev, E_pc, sid)
assert isk == pair.isk_dev(e_dev, dev_priv, E_pc, S_pc, E_dev, sid)
hr0 = hello_p_r_body(E_dev, n_dev, bytes(16), dev)
th = transcript2p(hb, hr0)
kpd, kdp, tdev, tpc = session_keys2(isk, th)
hrb = hello_p_r_body(E_dev, n_dev, tdev, dev)
for n, v in [("S_pc", S_pc), ("S_dev", S_dev), ("E_pc", E_pc), ("E_dev", E_dev), ("pc_id", pair.pc_id(S_pc)),
             ("isk", isk), ("th", th), ("k_pd", kpd), ("k_dp", kdp), ("tag_dev", tdev), ("tag_pc", tpc)]:
    print(n, H(v))
print("HELLO", H(record(R_HELLO, hb)))
print("HELLO_R", H(record(R_HELLO_R, hrb)))
print("CONFIRM", H(record(R_CONFIRM, tpc)))
print("CONFIRMED_paired", H(seal(kdp, link, 0, confirmed_inner(dev_id, FEAT_PAIR | FEAT_PAIRED))))
print("PAIR_OFFER_inner", H(pair_offer_inner(S_pc, "Office")))
print("PAIRED_inner", H(paired_inner(S_dev)))
print("INFO", H(info_value(dev)))
