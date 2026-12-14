import asyncio, ctypes, sys, os
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, ".."))
from cpb1_client import Cpb1Client, Cpb1Error
L = ctypes.CDLL(os.path.join(HERE, "libdev.so"))
L.shim_next.restype = ctypes.c_size_t
buf = ctypes.create_string_buffer(70000)
class CLink:
    def __init__(l, mtu): l.mtu = mtu; l.on_notify = None; l.closed = False; l.info_flags = 2
    def pump(l):
        out = []
        while True:
            n = L.shim_next(buf, len(buf))
            if not n: break
            out.append(buf.raw[:n])
        loop = asyncio.get_running_loop()
        for f in out: loop.call_soon(l.on_notify, f)
    async def write(l, f):
        await asyncio.sleep(0); L.shim_frame(f, len(f)); l.pump()
    async def disconnect(l): l.closed = True
async def sess(mtu, get_len, name, did, chosen, typed=None):
    assert L.shim_open(name.encode(), did.encode(), mtu, get_len) == 0
    link = CLink(mtu); prog = []; logs = []
    async def ask(i):
        await asyncio.sleep(0.01)
        code = ctypes.create_string_buffer(8); L.shim_code(code)   # read from the device screen
        return typed or code.value.decode()
    c = Cpb1Client(link, chosen, ask_code=ask, on_progress=lambda *a: prog.append(a))
    c.on_log = lambda lv, t: logs.append(t)
    try:
        got = await c.connect()
        assert await c.request(0x01, 7, b"ping") == (0x81, 7, b"ping")
        r = await c.request(0x03, 1, os.urandom(150000)); assert r[0] == 0x83, r
        r = await c.request(0x04, 3); assert r[0] == 0x84 and len(r[2]) == get_len
        assert r[2] == bytes((i*31) & 255 for i in range(get_len))
        await c.close()
        return "ok", got, logs, prog[-1] if prog else None
    except Cpb1Error as e: return e.code, None, logs, None
E_OK = 'ok'
RES = []
def check(r, want=None):
    print(r[:2] if r[0] != 'ok' else (r[0], r[1], r[3])); RES.append(r)
run = lambda *a, **k: asyncio.run(sess(*a, **k))
check(run(23, 3000, "ColdPunk 1A2B-3C4D", "1A2B-3C4D", "ColdPunk 1A2B-3C4D"))
check(run(247, 250000, "ColdPunk 1A2B-3C4D", "1A2B-3C4D", "ColdPunk 1A2B-3C4D"))
check(run(247, 100, "ColdPunk 7F3A", "1A2B-3C4D", "ColdPunk 7F3A"))
check(run(247, 100, "ColdPunk 1A2B-3C4D", "1A2B-3C4D", "ColdPunk 0000-0000"))
check(run(247, 100, "ColdPunk 1A2B-3C4D", "1A2B-3C4D", "ColdPunk 1A2B-3C4D", typed="000001"))
assert L.shim_end_reason() == 9 and not L.shim_confirmed()     # the device saw ABORT 9, no session
check(run(247, 100, "ColdPunk 1A2B-3C4D", "1A2B-3C4D", "ColdPunk 1A2B-3C4D", typed="12 34 56"))

want = ['ok','ok','ok',3,8,None]
got = [r[0] for r in RES]
# the last one: "123456" is right only by chance (1 in 10^6)
assert got[:5] == want[:5] and got[5] in ('ok', 8), got

# ---- pairing (0.3.41, §8.8): offer -> tick on the device -> PAIRED; then no code
sys.path.insert(0, os.path.join(HERE, ".."))
import pair
pc_priv, pc_pub = pair.new_key()
async def pair_sess(tick, pair_devs=None, priv=None):
    assert L.shim_open(b"ColdPunk 1A2B-3C4D", b"1A2B-3C4D", 247, 100) == 0
    L.shim_pairs_on()
    link = CLink(247); got = []; asked = []
    async def ask(i):
        asked.append(i); code = ctypes.create_string_buffer(8); L.shim_code(code); return code.value.decode()
    c = Cpb1Client(link, "ColdPunk 1A2B-3C4D", ask_code=ask, pair_key=(priv or pc_priv, pc_pub),
                   pair_devs=pair_devs, pc_name="Office", on_paired=got.append)
    try:
        did = await c.connect()
        offer = ctypes.create_string_buffer(32); nm = ctypes.create_string_buffer(40)
        if tick:
            assert L.shim_offer(offer, nm) == 1 and offer.raw == pc_pub and nm.value == b"Office"
            assert L.shim_accept() == 0
        assert await c.request(0x01, 7, b"ping") == (0x81, 7, b"ping")   # PAIRED read on the way
        await c.close()
        return "ok", did, got, c.paired, asked
    except Cpb1Error as e: return e.code, None, got, c.paired, asked
L.shim_pairs_clear()
r = asyncio.run(pair_sess(True)); print("pair offer", r[0], len(r[2]), r[3], r[4])
dev_pub = ctypes.create_string_buffer(32); L.shim_dev_pub(dev_pub)
assert r[0] == "ok" and r[2] == [dev_pub.raw] and not r[3] and r[4] == [0]
r = asyncio.run(pair_sess(False, [dev_pub.raw])); print("paired", r[0], r[3], r[4])
nm = ctypes.create_string_buffer(40)
assert r[0] == "ok" and r[3] and r[4] == [] and L.shim_paired(nm) and nm.value == b"Office"
r = asyncio.run(pair_sess(False, [os.urandom(32), dev_pub.raw])); print("paired, 2 keys", r[0], r[3])
assert r[0] == "ok" and r[3]
r = asyncio.run(pair_sess(False, [pair.pub(os.urandom(32))])); print("fake device", r[0])
assert r[0] == 11                                  # E_PAIR_FAIL: no fallback to the code
other, _ = pair.new_key()
r = asyncio.run(pair_sess(False, [dev_pub.raw], priv=other)); print("pc id without key", r[0])
assert r[0] == 11 and L.shim_end_reason() == 10
L.shim_pairs_clear()
r = asyncio.run(pair_sess(False, [dev_pub.raw])); print("forgotten on the device", r[0])
assert r[0] == 10 and L.shim_end_reason() == 10       # E_UNPAIRED: the caller uses the code
print('all CPB1 C-device e2e scenarios ok')
