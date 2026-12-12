import sys; sys.path.insert(0,'/home/user/ref')
from cpa1_ref import *
import math
def coded(info_bytes, prof):
    m,rate,rep=prof
    n=(info_bytes*8+6)*2
    if rate=="2/3": n=n*3//4
    if rate=="3/4": n=n*2//3
    return n*rep
pre = CHIRP_UP_LEN+SYNC_GAP+2*NSYM+HDR_SYMS*NSYM+CHIRP_DOWN_LEN
for c,p in CTRL_PROFILES.items():
    print("ctrl C%d syms"%c, math.ceil(coded(72,p)/(140*p[0])))
ctrl_syms = math.ceil(coded(72,CTRL_PROFILES[2])/(280))
ack_burst = (pre+ctrl_syms*NSYM)/FS
gap=0.15
import sys
MAXS=float(sys.argv[1]) if len(sys.argv)>1 else 8.0
print("overhead per burst (C2) s", round(ack_burst,3))
for a,p in DATA_PROFILES.items():
    m=p[0]; cb=coded(255,p); bps_sym=140*m
    maxsym=int(MAXS*37.5)
    nb=max(1,min(64, (maxsym*bps_sym)//cb))
    syms=math.ceil(nb*cb/bps_sym)
    burst=ack_burst+syms*NSYM/FS
    cycle=burst+ack_burst+2*gap
    net=nb*215*8/cycle
    raw=bps_sym*37.5
    print(f"A{a} m={m} r={p[1]} R={p[2]} coded/blk={cb} blocks={nb} datasyms={syms} burst={burst:.2f}s cycle={cycle:.2f}s raw={raw:.0f} net={net:.0f}")
