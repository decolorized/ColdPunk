"""Bluetooth stand-in for BleTransport tests: a CPB1 device written straight
from tools/docs/ble_link.md with tools/ble_link/cpb1_ref.py (as in
tools/ble_link/test_client.py), with a toy protocol-3 wallet behind it
("borya": INFO, PING, STATUS, PUT -> result in the outbox, GET, CLEAR, REQ).
No radio: SimLink passes the GATT frames in memory.

    dev = SimBleDevice()                 handshake v2 (0.3.40): the device checks the code
    dev = SimBleDevice(hs=1, answer=True) old firmware 0.3.39: SAS + "Совпадает"
    tr = BleTransport(scan_fn=dev.scan_fn(), link_factory=dev.link, ask_code=...)
    dev.shown    the code on the device screen (v2: new for every connection)
    dev = SimBleDevice(pair=True, tick=True)  0.3.41: takes PAIR_OFFER, "ticks" the box
                 (PAIRED with its static key), takes paired HELLOs of known PCs
"""
import asyncio
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.normpath(os.path.join(HERE, "..", "..", "..", "ble_link"))
if REF not in sys.path:
    sys.path.insert(0, REF)

from cpb1_ref import (W0, F_DATA, F_CREDIT, F_CLOSE, frame_data, frame_credit,  # noqa: E402
                      record, hello_r_body, x25519_pub, x25519, commit, session_keys,
                      transcript, confirmed_inner, seal, open_sealed, p3_message,
                      hello2_parse, hello2_sid, hello2_r_body, transcript2, ci2, session_keys2,
                      hello_p_parse, hello_p_r_body, transcript2p, pair_offer_parse,
                      paired_inner, FEAT_PAIR, FEAT_PAIRED, INFO_PAIR)
import pake                                                                      # noqa: E402
import pair                                                                      # noqa: E402

def p3_parse(m):
    n = struct.unpack("<I", m[12:16])[0]
    return m[9], m[10], m[20:20 + n]


class ToyWallet:
    def __init__(self):
        self.outbox = {}
        self.pending = []

    def handle(self, msg):
        cmd, arg, pl = p3_parse(msg)
        if cmd == 0x01:
            return [p3_message(0x81, arg, pl)]
        if cmd == 0x02:
            info = bytearray(128); info[0] = 3; info[1] = (1 << 3) | (1 << 4) | (1 << 6) | (1 << 7)
            info[2] = 2; info[4:8] = struct.pack("<I", 262144); info[11] = 5
            info[12:12 + 6] = b"0.3.39"; info[28:28 + 7] = b"ES3C28P"; info[60:60 + 5] = b"borya"
            return [p3_message(0x82, 0, bytes(info))]
        if cmd == 0x05:
            ol = [len(self.outbox.get(k, b"")) for k in range(5)]
            return [p3_message(0x85, 0, struct.pack("<5I5IBBBBI", 0, 0, 0, 0, 0, *ol, 2, 0, 5, 0, 1))]
        if cmd == 0x03:
            kind = 0 if pl.startswith(b"Monero output export") else 2 if pl.startswith(b"Monero unsigned tx set") else -1
            if kind < 0:
                return [p3_message(0xFF, 9, b"unrecognised file")]
            out_kind = 1 if kind == 0 else 3
            h = hashlib.sha256(pl).digest()
            body = (b"Monero key image export\x02" if out_kind == 1 else b"Monero signed tx set\x05") + h * (len(pl) // 64 + 1)
            self.outbox[out_kind] = body[:max(200, len(pl) // 2)]
            return [p3_message(0x90, 0, b"[link] file received: %d bytes" % len(pl)), p3_message(0x83, kind)]
        if cmd == 0x04:
            if arg not in self.outbox:
                return [p3_message(0xFF, 4, b"empty")]
            return [p3_message(0x84, arg, self.outbox[arg])]
        if cmd == 0x06:
            if arg == 0xFF:
                self.outbox.clear()
            else:
                self.outbox.pop(arg, None)
            return [p3_message(0x83, arg)]
        return [p3_message(0xFF, 1, b"bad command")]


class SimLink:
    """GATT link stand-in with the BleakLink interface."""
    def __init__(self, dev):
        self.dev = dev; self.mtu = dev.mtu; self.on_notify = None; self.on_lost = None
        self.closed = False

    async def open(self):
        self.dev.attach(self)
        self.hs = self.dev.hs
        self.info_flags = INFO_PAIR if self.dev.pair else 0
        return b"CPB1" + bytes([self.dev.hs, self.info_flags])

    async def write(self, f):
        if self.closed:
            raise ConnectionError("not connected")
        await asyncio.sleep(0)
        self.dev.rx(f)

    async def disconnect(self):
        self.closed = True


class SimBleDevice:
    def __init__(self, name="ColdPunk 1A2B-3C4D", dev_id="1A2B-3C4D", answer=True, mtu=247,
                 window=32768, others=(), hs=2, pair=False, tick=False):
        self.name, self.id, self.answer, self.mtu, self.window = name, dev_id, answer, mtu, window
        self.hs = hs
        self.pair, self.tick = pair, tick        # 0.3.41
        self.dev_priv = None; self.pcs = {}      # pc_id -> (pc_pub, name)
        self.paired_sessions = 0; self.offers = []
        self.others = list(others)
        self.wallet = ToyWallet()
        self.lk = None; self.close_seen = False
        self.got = []; self.aborts = []; self.connections = 0; self.fails = 0; self.codes = []
        self._reset()

    def _reset(self):
        """A new connection: fresh link state and (v2) a new code on the screen."""
        self.buf = b""; self.seq_in = self.seq_out = 0; self.consumed = 0; self.limit = W0
        self.granted_at = 0; self.ctr_in = self.ctr_out = 0
        self.sas = None; self.closed = False; self.paired_now = False
        self.code = pake.random_code() if self.hs == 2 else None

    @property
    def shown(self):
        return self.code if self.hs == 2 else self.sas

    def scan_fn(self):
        async def scan(seconds):
            found = {self.name: (self, -50)}
            for i, n in enumerate(self.others):
                found[n] = (n, -70 - i)
            return found
        return scan

    def link(self, devobj):
        assert devobj is self, "connected to the wrong device"
        return SimLink(self)

    def attach(self, lk):
        if self.fails >= 3:
            raise ConnectionError("device stopped advertising after 3 failed attempts")
        self.connections += 1
        self._reset()
        self.codes.append(self.code)
        self.lk = lk
        self.loop = asyncio.get_event_loop()

    def notify(self, f):
        asyncio.get_event_loop().call_soon(self.lk.on_notify, f)

    def send(self, data):
        room = self.mtu - 6
        for i in range(0, len(data), room):
            self.notify(frame_data(self.seq_out, data[i:i + room])); self.seq_out = (self.seq_out + 1) & 0xFFFF

    def rx(self, f):
        if self.closed:
            return
        if f[0] == F_CREDIT:
            return
        if f[0] == F_CLOSE:
            self.closed = True; return
        assert f[0] == F_DATA and struct.unpack("<H", f[1:3])[0] == self.seq_in
        self.seq_in = (self.seq_in + 1) & 0xFFFF
        assert self.consumed + len(f) - 3 <= self.limit, "client broke credit"
        self.consumed += len(f) - 3; self.buf += f[3:]
        done = []
        while len(self.buf) >= 5:
            t, n = struct.unpack("<BI", self.buf[:5])
            if len(self.buf) < 5 + n:
                break
            done.append((t, self.buf[5:5 + n])); self.buf = self.buf[5 + n:]
        if done or self.consumed - self.granted_at >= self.window // 2 or self.limit == W0:
            self.granted_at = self.consumed; self.limit = self.consumed + self.window
            self.notify(frame_credit(self.consumed, self.window))
        for t, body in done:
            self.on_record(t, body)

    def on_record(self, t, b):
        if self.hs == 2:
            return self.on_record2(t, b)
        if t == 0x01:
            self.hb = b; self.sk = os.urandom(32); self.nonce = os.urandom(16)
            self.hrb = hello_r_body(x25519_pub(self.sk), self.nonce, self.name)
            self.link_id = struct.unpack("<I", b[2:6])[0]
            self.send(record(0x02, self.hrb))
        elif t == 0x03:
            if commit(b[:32], b[32:]) != self.hb[6:38]:
                self.send(record(0x04, b"\x01")); return
            _, self.kpd, self.kdp, self.sas = session_keys(x25519(self.sk, b[:32]), transcript(self.hb, self.hrb, b))
            if not self.answer:
                self.send(record(0x04, b"\x02")); return
            self.send(seal(self.kdp, self.link_id, 0, confirmed_inner(self.id))); self.ctr_out = 1
        elif t == 0x04:
            self.aborts.append(b[0]); self.closed = True
        elif t == 0x10:
            self.on_sealed(b)

    def features(self):
        return (FEAT_PAIR if self.pair else 0) | (FEAT_PAIRED if self.paired_now else 0)

    def dev_pub(self):
        return pair.pub(self.dev_priv)

    def on_record2(self, t, b):
        if t == 0x01 and b[:2] == b"\x02\x01":
            if not self.pair:
                self.send(record(0x04, b"\x03")); self.closed = True; return
            self.link_id, nonce, E_pc, pid, _p = hello_p_parse(b); sid = b[2:22]
            ent = self.pcs.get(pid) if self.dev_priv else None
            if not ent:
                self.aborts.append(10); self.send(record(0x04, b"\x0a")); self.closed = True; return
            e = os.urandom(32); E_dev = pair.pub(e)
            isk = pair.isk_dev(e, self.dev_priv, E_pc, ent[0], E_dev, sid)
            r0 = hello_p_r_body(E_dev, os.urandom(16), bytes(16), self.name)
            th = transcript2p(b, r0)
            self.kpd, self.kdp, tdev, self.tpc = session_keys2(isk, th)
            self.paired_now = True
            self.send(record(0x02, hello_p_r_body(E_dev, r0[34:50], tdev, self.name)))
            return
        if t == 0x01:
            if b[0] != 2:
                self.send(record(0x04, b"\x03")); self.closed = True; return
            self.link_id, _n, y_pc, _p = hello2_parse(b); sid = hello2_sid(b)
            g = pake.generator(self.code, ci2(self.name), sid); y = os.urandom(32)
            y_dev = pake.share(y, g); isk = pake.isk(y, y_pc, y_pc, y_dev, sid)
            r0 = hello2_r_body(y_dev, os.urandom(16), bytes(16), self.name)
            self.kpd, self.kdp, tdev, self.tpc = session_keys2(isk, transcript2(b, r0))
            self.send(record(0x02, hello2_r_body(y_dev, r0[34:50], tdev, self.name)))
        elif t == 0x03:
            if b != self.tpc:
                r = 10 if self.paired_now else 9
                self.fails += 1; self.aborts.append(r)
                self.send(record(0x04, bytes([r]))); self.closed = True; return
            if self.paired_now:
                self.paired_sessions += 1
            else:
                self.fails = 0
            inner = confirmed_inner(self.id, self.features() if self.pair else None)
            self.send(seal(self.kdp, self.link_id, 0, inner)); self.ctr_out = 1
        elif t == 0x04:
            self.aborts.append(b[0]); self.closed = True
            if b[0] == 9:
                self.fails += 1
        elif t == 0x10:
            self.on_sealed(b)

    def on_sealed(self, b):
        if True:
            inner = open_sealed(self.kpd, self.link_id, self.ctr_in, b); self.ctr_in += 1
            if inner[0] == 0x03:
                self.close_seen = True; self.closed = True; return
            if inner[0] == 0x04:
                if not self.pair or self.paired_now:
                    return
                pub, nm = pair_offer_parse(inner)
                self.offers.append((pub, nm))
                if self.tick:
                    if self.dev_priv is None:
                        self.dev_priv = os.urandom(32)
                    self.pcs[pair.pc_id(pub)] = (pub, nm)
                    self.send(seal(self.kdp, self.link_id, self.ctr_out, paired_inner(self.dev_pub())))
                    self.ctr_out += 1
                return
            msg = inner[1:]
            self.got.append(p3_parse(msg)[0])
            for out in self.wallet.handle(msg):
                self.send(seal(self.kdp, self.link_id, self.ctr_out, b"\x02" + out)); self.ctr_out += 1

    def drop(self):
        """The radio link breaks (device switched Bluetooth off)."""
        self.closed = True
        if self.lk and self.lk.on_lost:
            self.loop.call_soon_threadsafe(self.lk.on_lost)
