# Self-test of the CPB1 reference: full handshake over DATA frames with credits,
# protocol 3 inside SEALED, and the checks that must fail.
import sys, os, struct; sys.path.insert(0, sys.argv[1])
from cpb1_ref import *

class Stream:                      # receiver side of one direction (ble_link.md §6.3)
    def __init__(s, window): s.buf=b""; s.seq=0; s.consumed=0; s.window=window; s.limit=W0
    def on_frame(s, f):
        if f[0]!=F_DATA or len(f)<4: raise ValueError("frame")
        if struct.unpack("<H",f[1:3])[0]!=s.seq: raise ValueError("seq")
        s.seq=(s.seq+1)&0xFFFF
        if s.consumed+len(f)-3>s.limit: raise ValueError("credit")
        s.buf+=f[3:]; s.consumed+=len(f)-3     # counted PER FRAME: moved into the record store at once
    def records(s):
        out=[]
        while len(s.buf)>=5:
            t,n=struct.unpack("<BI",s.buf[:5])
            if n>MAX_BODY: raise ValueError("too big")
            if len(s.buf)<5+n: break
            out.append((t,s.buf[5:5+n])); s.buf=s.buf[5+n:]
        return out
    def credit(s): s.limit=s.consumed+s.window; return frame_credit(s.consumed,s.window)

def send(rx, frames):
    """Sender honouring credit: a CREDIT comes back once half the window is used."""
    for f in frames:
        if rx.consumed+len(f)-3>rx.limit: rx.credit()
        rx.on_frame(f)

def run(mtu=23, size=20000, tamper=None, prog="mwpc1", dev="ColdPunk 1A2B-3C4D", want=None, real_id="1A2B-3C4D"):
    want = want or dev
    sk_pc,n_pc,sk_dev,n_dev=os.urandom(32),os.urandom(16),os.urandom(32),os.urandom(16)
    link=struct.unpack("<I",os.urandom(4))[0] or 1
    pk_pc=x25519_pub(sk_pc); c=commit(pk_pc,n_pc)
    to_dev=Stream(32768); to_pc=Stream(400000)
    hb=hello_body(link,c,prog)
    for f in split_stream(record(1,hb),mtu): to_dev.on_frame(f)
    (t,b),=to_dev.records(); assert t==1 and b==hb
    pk_dev=x25519_pub(sk_dev); hrb=hello_r_body(pk_dev,n_dev,dev)
    if tamper=="hello_r_name": hrb=hello_r_body(pk_dev,n_dev,"ColdPunk FFFF-FFFF")
    for f in split_stream(record(2,hrb),mtu): to_pc.on_frame(f)
    (t,b),=to_pc.records(); got_name=b[52:52+b[51]].decode()
    if got_name!=want: return "abort8"
    rb=reveal_body(pk_pc,n_pc)
    if tamper=="commit": rb=reveal_body(x25519_pub(os.urandom(32)),n_pc)
    # device side
    if commit(rb[:32],rb[32:])!=c: return "abort1"
    th_d=transcript(hb,hrb,rb); _,kpd_d,kdp_d,sas_d=session_keys(x25519(sk_dev,rb[:32]),th_d)
    th_p=transcript(hb,b,rb if tamper!="commit" else reveal_body(pk_pc,n_pc))
    _,kpd_p,kdp_p,sas_p=session_keys(x25519(sk_pc,b[2:34]),th_p)
    if sas_d!=sas_p: return "sas_mismatch"
    conf=seal(kdp_d,link,0,confirmed_inner(real_id))
    cid=confirmed_id(open_sealed(kdp_p,link,0,conf[5:]))
    if name_id(got_name) is not None and cid!=name_id(got_name): return "id_mismatch"
    big=os.urandom(size)
    put=seal(kpd_p,link,0,b"\x02"+p3_message(3,0xFE,big))
    if tamper=="bitflip": put=put[:100]+bytes([put[100]^1])+put[101:]
    if tamper=="ctr": put=seal(kpd_p,link,1,b"\x02"+p3_message(3,0xFE,big))
    frames=split_stream(put,mtu,to_dev.seq); assert progress_total(len(put)-5)==len(big)
    send(to_dev, frames)
    recs=to_dev.records()
    try: inner=open_sealed(kpd_d,link,0,recs[0][1])
    except Exception: return "drop"
    assert inner[1:]==p3_message(3,0xFE,big)
    return "ok"

assert run()=="ok"; assert run(mtu=247)=="ok"
assert run(mtu=247, size=100000)=="ok"              # record bigger than the 32 KiB window
assert run(mtu=23, size=MAX_BODY-49)=="ok"           # largest record, smallest MTU
assert run(tamper="commit")=="abort1"
assert run(tamper="hello_r_name")=="abort8"
assert run(want="ColdPunk 0000-0000")=="abort8"
assert run(tamper="bitflip")=="drop"; assert run(tamper="ctr")=="drop"
assert run(dev="ColdPunk 7F3A")=="ok"                       # no-ID name, ID only in CONFIRMED
assert run(dev="ColdPunk ?7F3A", real_id="")=="ok"           # no eFuse key
assert run(real_id="0000-0000")=="id_mismatch"
assert name_id("ColdPunk 1A2B-3C4D")=="1A2B-3C4D" and name_id("ColdPunk 7F3A") is None
for bad in ("ColdPunk 1a2b-3c4d","ColdPunk","Coldpunk 1A2B-3C4D","ColdPunk 1A2B-3C4D "):
    try: name_id(bad); raise SystemExit("bad name accepted: "+bad)
    except ValueError: pass
# credit overflow is a transport error
s=Stream(100)
try:
    for f in split_stream(os.urandom(5000),247): s.on_frame(f)
    raise SystemExit("credit not enforced")
except ValueError: pass
# seq gap is a transport error
s=Stream(100); fr=split_stream(os.urandom(500),247)
try: s.on_frame(fr[0]); s.on_frame(fr[2]); raise SystemExit("seq not enforced")
except ValueError: pass
# zero shared secret refused
try: x25519(os.urandom(32), bytes(32)); raise SystemExit("zero not refused")
except ValueError: pass
# handshake v2 (PAKE): same code -> same keys and tags; wrong code, other
# device name (relay) or other session -> the tags differ; low-order shares refused
import pake
def hs2(code_pc, code_dev, name_pc="ColdPunk 1A2B-3C4D", name_dev="ColdPunk 1A2B-3C4D"):
    link = 7; n_pc = os.urandom(16); sid = struct.pack("<I", link) + n_pc
    y1, y2 = os.urandom(32), os.urandom(32)
    Ypc = pake.share(y1, pake.generator(code_pc, ci2(name_pc), sid))
    Ydev = pake.share(y2, pake.generator(code_dev, ci2(name_dev), sid))
    hb = hello2_body(link, n_pc, Ypc, "mwpc1")
    hr = hello2_r_body(Ydev, os.urandom(16), bytes(16), name_dev)
    kp = session_keys2(pake.isk(y1, Ydev, Ypc, Ydev, sid), transcript2(hb, hr))
    kd = session_keys2(pake.isk(y2, Ypc, Ypc, Ydev, sid), transcript2(hb, hr))
    return kp == kd
for _ in range(20):
    c = pake.random_code(); assert len(c) == 6 and c.isdigit()
    assert hs2(c, c)
    assert not hs2(c, "%06d" % ((int(c) + 1) % 1000000))
    assert not hs2(c, c, name_pc="ColdPunk 9999-9999")
for bad in (bytes(32), b"\x01" + bytes(31)):
    try: pake.isk(os.urandom(32), bad, bad, bad, b"s"); raise SystemExit("low order not refused")
    except ValueError: pass
r = iter([b"\xff\xff\xff\xff", bytes([0x10, 0x32, 0x54, 0x06])])
assert pake.code_from_random(lambda n: next(r)) == "181136"     # 0xffffffff is rejected, like pake.c
print("all CPB1 reference tests passed")
