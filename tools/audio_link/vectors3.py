# Vectors of the CPA1 pairing (audio_link.md appendix A.10b, 0.3.41): paired
# HELLO, HELLO_R, CONFIRM, CONFIRMED with features, PAIR_OFFER, PAIRED.
# Run: python3 vectors3.py
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cpa1_ref import *
import pair
H = lambda b: b.hex()
k = lambda b: bytes((b + i) & 0xFF for i in range(32))
pc_priv, dev_priv, e_pc, e_dev = k(0x11), k(0x41), k(0x71), k(0x21)
S_pc, S_dev, E_pc, E_dev = pair.pub(pc_priv), pair.pub(dev_priv), pair.pub(e_pc), pair.pub(e_dev)
n_pc, n_dev = bytes(range(0xA0, 0xB0)), bytes(range(0xB0, 0xC0))
link, name = 0x11223344, b"mwpc1"
hb = hello_p_body(link, n_pc, E_pc, pair.pc_id(S_pc), name)
sid = hb[2:22]
isk = pair.isk_pc(e_pc, pc_priv, E_dev, S_dev, E_pc, sid)
assert isk == pair.isk_dev(e_dev, dev_priv, E_pc, S_pc, E_dev, sid)
hr0 = hello_p_r_body(E_dev, n_dev, 9, bytes(16))
th = transcript2p(link, hb, hr0)
keys, tdev, tpc = session_keys2(isk, th)
hrb = hello_p_r_body(E_dev, n_dev, 9, tdev)
for n, v in [("E_dev", E_dev), ("isk", isk), ("th", th), ("key pc->dev", keys["key pc->dev"]),
             ("key dev->pc", keys["key dev->pc"]), ("tag_dev", tdev), ("tag_pc", tpc)]:
    print(n, H(v))
print("HELLO", H(record(1, hb)))
print("HELLO_R", H(record(2, hrb)))
print("CONFIRM", H(record(3, tpc)))
print("CONFIRMED_paired", H(seal(keys["key dev->pc"], link, 0, bytes([1, FEAT_PAIR | FEAT_PAIRED]))))
print("PAIR_OFFER_inner", H(pair_offer_inner(S_pc, "Office")))
print("PAIRED_inner", H(paired_inner(S_dev)))
