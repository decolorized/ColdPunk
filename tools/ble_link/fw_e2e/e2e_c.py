import asyncio, ctypes, sys, os
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, ".."))
from cpb1_client import Cpb1Client, Cpb1Error
L = ctypes.CDLL(os.path.join(HERE, "libdev.so"))
L.shim_next.restype = ctypes.c_size_t
buf = ctypes.create_string_buffer(70000)
class CLink:
    def __init__(l, mtu): l.mtu = mtu; l.on_notify = None; l.closed = False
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
async def sess(mtu, get_len, name, did, chosen, ok=True, typed=None):
    assert L.shim_open(name.encode(), did.encode(), mtu, get_len) == 0
    link = CLink(mtu); prog = []; logs = []
    async def ask(i):
        await asyncio.sleep(0.01)
        sas = ctypes.create_string_buffer(8); L.shim_sas(sas)
        L.shim_answer(1 if ok else 0); link.pump()
        return typed or sas.value.decode()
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
check(run(247, 100, "ColdPunk 1A2B-3C4D", "1A2B-3C4D", "ColdPunk 1A2B-3C4D", ok=False))
check(run(247, 100, "ColdPunk 1A2B-3C4D", "1A2B-3C4D", "ColdPunk 1A2B-3C4D", typed="000001"))

want = ['ok','ok','ok',3,4,8]
assert [r[0] for r in RES] == want, [r[0] for r in RES]
print('all CPB1 C-device e2e scenarios ok')
