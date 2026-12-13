# The reference client against a simulated device (the device side written
# straight from ble_link.md with cpb1_ref): handshake v2 (device-checked code,
# PAKE) and the old v1 (SAS, firmware 0.3.39), PUT 20 KB with progress, GET,
# LOG, wrong device, wrong code, rejected code (v1), tampering, CLOSE.
import sys, os, asyncio, struct; sys.path.insert(0, sys.argv[1])
import pake
from cpb1_ref import *
from cpb1_client import *

class SimDevice:
    def __init__(d, name="ColdPunk 1A2B-3C4D", dev_id="1A2B-3C4D", answer=True, mtu=23, window=8192, tamper=None,
                 reply=None, hs=2):
        d.name, d.id, d.answer, d.mtu, d.window, d.tamper, d.hs = name, dev_id, answer, mtu, window, tamper, hs
        d.code = pake.random_code() if hs == 2 else None      # on the screen from the connection on
        d.aborted = None
        d.reply = reply; d.buf = b""; d.seq_in = 0; d.seq_out = 0; d.consumed = 0
        d.limit = W0; d.peer_limit = W0; d.sent = 0; d.state = "hello"; d.ctr_in = d.ctr_out = 0
        d.client_cb = None; d.closed = False; d.got = []
    def attach(d, cb): d.client_cb = cb
    def notify(d, f): asyncio.get_event_loop().call_soon(d.client_cb, f)
    def send(d, data):
        room = d.mtu - 6
        for i in range(0, len(data), room):
            d.notify(frame_data(d.seq_out, data[i:i + room])); d.seq_out = (d.seq_out + 1) & 0xFFFF
    def rx(d, f):
        if d.closed: return
        if f[0] == F_CREDIT: d.peer_limit = sum(struct.unpack("<II", f[1:9])); return
        assert f[0] == F_DATA and struct.unpack("<H", f[1:3])[0] == d.seq_in; d.seq_in += 1
        assert d.consumed + len(f) - 3 <= d.limit, "client broke credit"
        d.consumed += len(f) - 3; d.buf += f[3:]     # moved at once into the record store (PSRAM)
        done = []
        while len(d.buf) >= 5:
            t, n = struct.unpack("<BI", d.buf[:5])
            if len(d.buf) < 5 + n: break
            done.append((t, d.buf[5:5 + n])); d.buf = d.buf[5 + n:]
        if done or d.consumed - getattr(d, "granted_at", 0) >= d.window // 2 or d.limit == W0:
            d.granted_at = d.consumed; d.limit = d.consumed + d.window; d.notify(frame_credit(d.consumed, d.window))
        for t, body in done: d.on_record(t, body)
    def on_record(d, t, b):
        if d.hs == 2: return d.on_record2(t, b)
        if t == 0x01:
            d.hb = b; d.sk = os.urandom(32); d.nonce = os.urandom(16)
            d.hrb = hello_r_body(x25519_pub(d.sk), d.nonce, d.name); d.link = struct.unpack("<I", b[2:6])[0]
            d.send(record(0x02, d.hrb))
        elif t == 0x03:
            if commit(b[:32], b[32:]) != d.hb[6:38]: d.send(record(0x04, b"\x01")); return
            _, d.kpd, d.kdp, d.sas = session_keys(x25519(d.sk, b[:32]), transcript(d.hb, d.hrb, b))
            if not d.answer: d.send(record(0x04, b"\x02")); return
            inner = confirmed_inner(d.id)
            d.send(seal(d.kdp, d.link, 0, inner)); d.ctr_out = 1
        elif t == 0x04: d.closed = True; d.aborted = b[0]
        elif t == 0x10: d.on_sealed(b)
    def on_record2(d, t, b):
        if t == 0x01:
            if b[0] != 2: d.send(record(0x04, b"\x03")); d.closed = True; return
            d.hb = b; link, _n, Y_pc, _p = hello2_parse(b); d.link = link; sid = hello2_sid(b)
            g = pake.generator(d.code, ci2(d.name), sid); y = os.urandom(32); Y_dev = pake.share(y, g)
            isk = pake.isk(y, Y_pc, Y_pc, Y_dev, sid)
            r0 = hello2_r_body(Y_dev, os.urandom(16), bytes(16), d.name)
            d.kpd, d.kdp, tdev, d.tpc = session_keys2(isk, transcript2(b, r0))
            if d.tamper == "tag_dev": tdev = bytes(16)
            d.send(record(0x02, hello2_r_body(Y_dev, r0[34:50], tdev, d.name)))
        elif t == 0x03:
            if b != d.tpc: d.send(record(0x04, b"\x09")); d.closed = True; return
            d.send(seal(d.kdp, d.link, 0, confirmed_inner(d.id))); d.ctr_out = 1
        elif t == 0x04: d.closed = True; d.aborted = b[0]
        elif t == 0x10: d.on_sealed(b)
    def on_sealed(d, b):
        if True:
            inner = open_sealed(d.kpd, d.link, d.ctr_in, b); d.ctr_in += 1
            if inner[0] == 0x03: d.closed = True; return
            cmd, arg, pl = p3_parse(inner[1:]); d.got.append((cmd, arg, len(pl)))
            outs = []
            if cmd == 0x03: outs = [(0x90, 0, b"[put] got %d" % len(pl)), (0x83, 2, b"")]
            elif cmd == 0x04: outs = [(0x84, arg, d.reply or b"")]
            elif cmd == 0x01: outs = [(0x81, arg, pl)]
            for c, a, p in outs:
                rec = seal(d.kdp, d.link, d.ctr_out, b"\x02" + p3_message(c, a, p)); d.ctr_out += 1
                if d.tamper == "flip": rec = rec[:-3] + bytes([rec[-3] ^ 1]) + rec[-2:]
                d.send(rec)

class SimLink:
    def __init__(l, dev): l.dev = dev; l.mtu = dev.mtu; l.on_notify = None; l.closed = False
    async def write(l, f):
        if l.dev.client_cb is None: l.dev.attach(l.on_notify)
        await asyncio.sleep(0); l.dev.rx(f)
    async def disconnect(l): l.closed = True

async def session(**kw):
    chosen = kw.pop("chosen", "ColdPunk 1A2B-3C4D"); kw_more = kw.pop("more", 0)
    typing = kw.pop("typing", ["right"])                  # what the user types, try by try
    dev = SimDevice(**kw); link = SimLink(dev); events = []; prog = []
    async def ask(i):
        await asyncio.sleep(0.01)                          # the user reads the device screen
        w = typing[min(i, len(typing) - 1)]
        if w == "cancel": return None
        if w == "short": typing.pop(0); return "12 34"
        shown = dev.code if dev.hs == 2 else dev.sas
        return shown[:3] + " " + shown[3:] if w == "right" else "000000" if shown != "000000" else "111111"
    c = Cpb1Client(link, chosen, ask_code=ask, on_code=events.append, on_progress=lambda *a: prog.append(a),
                   hs=dev.hs)
    session.dev = dev
    try:
        did = await c.connect()
        assert events[-1] == ("ok" if dev.hs == 2 else "ok_press")
        r = await c.request(0x01, 0x2A, b"hi"); assert r == (0x81, 0x2A, b"hi")
        f = os.urandom(20000); logs = []; c.on_log = lambda lv, t: logs.append(t)
        r = await c.request(0x03, 0xFE, f); assert r[0] == 0x83 and logs == ["[put] got 20000"]
        outs = [p for p in prog if p[0] == "out"]
        assert outs and outs[-1] == ("out", 20000, 20000) and all(a[1] <= b[1] for a, b in zip(outs, outs[1:]))
        r = await c.request(0x04, 3); assert r[0] == 0x84
        for _ in range(kw_more):                         # more than one client window in total
            r = await c.request(0x04, 3); assert r[0] == 0x84 and len(r[2]) == len(dev.reply)
        ins = [p for p in prog if p[0] == "in"]
        if dev.reply and len(dev.reply) >= 1024: assert ins[-1] == ("in", len(dev.reply), len(dev.reply))
        await c.close(); assert dev.closed and link.closed
        return "ok", did
    except Cpb1Error as e:
        return e.code, None

def run(**kw): return asyncio.run(session(**kw))
def run1(**kw): return run(hs=1, **kw)

# handshake v2: the device checks the code
assert run() == ("ok", "1A2B-3C4D")
assert run(mtu=247, reply=os.urandom(9000)) == ("ok", "1A2B-3C4D")
assert run(mtu=23, reply=os.urandom(3000), window=4096) == ("ok", "1A2B-3C4D")
assert run(mtu=247, reply=os.urandom(200000), more=3) == ("ok", "1A2B-3C4D")   # 800 KB device->PC
assert run(name="ColdPunk 7F3A", chosen="ColdPunk 7F3A") == ("ok", "1A2B-3C4D")      # no-ID name
assert run(name="ColdPunk ?7F3A", chosen="ColdPunk ?7F3A", dev_id="")[0] == "ok"      # no eFuse key
assert run(chosen="ColdPunk 0000-0000")[0] == E_WRONG_DEVICE
assert run(dev_id="FFFF-FFFF")[0] == E_WRONG_DEVICE
assert run(tamper="flip")[0] == E_CRYPTO
assert run(typing=["short", "right"]) == ("ok", "1A2B-3C4D")              # 4 digits: asked again, no try used
assert run(typing=["wrong"])[0] == E_CODE                                  # one wrong code ends this connection
assert session.dev.aborted == 9 and session.dev.closed                     # ABORT 9 to the device
assert run(tamper="tag_dev")[0] == E_CODE                                  # a device without the code
assert run(typing=["cancel"])[0] == E_CANCELLED
# handshake v1 (firmware 0.3.39): SAS compared on the PC
assert run1() == ("ok", "1A2B-3C4D")
assert run1(mtu=247, reply=os.urandom(9000)) == ("ok", "1A2B-3C4D")
assert run1(mtu=23, reply=os.urandom(3000), window=4096) == ("ok", "1A2B-3C4D")
assert run1(mtu=247, reply=os.urandom(200000), more=3) == ("ok", "1A2B-3C4D")   # 800 KB device->PC
assert run1(name="ColdPunk 7F3A", chosen="ColdPunk 7F3A") == ("ok", "1A2B-3C4D")      # no-ID name
assert run1(name="ColdPunk ?7F3A", chosen="ColdPunk ?7F3A", dev_id="")[0] == "ok"      # no eFuse key
assert run1(chosen="ColdPunk 0000-0000")[0] == E_WRONG_DEVICE
assert run1(dev_id="FFFF-FFFF")[0] == E_WRONG_DEVICE
assert run1(answer=False)[0] == E_REJECTED
assert run1(tamper="flip")[0] == E_CRYPTO
assert run1(typing=["wrong", "right"]) == ("ok", "1A2B-3C4D")              # a typo, then right
assert run1(typing=["wrong"])[0] == E_CODE                                  # 3 wrong: fake device / MITM
assert run1(typing=["cancel"])[0] == E_CANCELLED
assert run1(answer=False, typing=["right"])[0] == E_REJECTED               # device pressed "No match"

print("all CPB1 client tests passed")
