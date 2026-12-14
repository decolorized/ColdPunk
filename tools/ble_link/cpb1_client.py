#!/usr/bin/env python3
# ColdPunk BLE link "CPB1" - reference CLIENT core (the PC side), asyncio.
# Normative together with ble_client.md / ble_link.md. Radio-agnostic: a
# GATT adapter (bleak below, or WinRT / Android / Web Bluetooth) gives it
#   await link.write(frame: bytes)       one Write Without Response to RX
#   link.on_notify = callback(bytes)     every TX notification, in order
#   link.mtu                             negotiated ATT MTU (23..517)
#   await link.disconnect()
# Needs: cryptography (and bleak only for BleakLink).
import asyncio, hmac, os, secrets, struct
from cpb1_ref import *
import pake
import pair

class Cpb1Error(Exception):
    def __init__(s, code, text): super().__init__(text); s.code = code

# error codes of the client (what the UI shows, ble_client.md §8)
E_TRANSPORT, E_ABORT, E_WRONG_DEVICE, E_REJECTED, E_CRYPTO, E_TIMEOUT, E_CLOSED, E_CODE, E_CANCELLED = range(1, 10)
# 0.3.41 pairing (ble_link.md §8.8):
#   E_UNPAIRED   the device does not know this PC (ABORT 10 to a paired HELLO):
#                the caller reconnects with the code
#   E_PAIR_FAIL  the device answered a paired HELLO but did not prove the key
#                kept for it: NOT the paired device, no fallback to the code
E_UNPAIRED, E_PAIR_FAIL = 10, 11
E_CODE_REASON = 9           # ABORT reason on the wire: wrong code (cpb1_ref ABORT_CODE)

class Cpb1Client:
    T_HELLO_R = 10.0          # HELLO -> HELLO_R
    T_SAS     = 125.0         # v1: REVEAL -> CONFIRMED and the code typed (device waits 120 s)
    T_CODE    = 115.0         # v2: the code typed before HELLO (device waits 120 s from connect)
    T_CONFIRMED = 10.0        # v2: CONFIRM -> CONFIRMED
    CODE_TRIES = 3            # typos allowed (v2: each try is a new connection and a new code)
    T_REPLY   = 30.0          # protocol 3 request -> reply (PUT of 256 KiB on BT 4.0 fits)
    RX_WINDOW = MAX_BODY + 64

    def __init__(s, link, chosen_name, program="mwpc 1.0", ask_code=None, on_code=None,
                 on_progress=None, on_log=None, hs=None, try_no=0,
                 pair_key=None, pair_devs=None, pc_name=None, on_paired=None):
        # ask_code(try_no) -> awaitable str (6 digits typed from the DEVICE screen) or None = cancel.
        # on_code(event): "ok" (v2: the device checked the code), "ok_press" (v1: right,
        #   now "Совпадает" on the device), "wrong", "format" (not 6 digits, asked again).
        # hs: handshake version from INFO byte 4 (link.hs after BleakLink.open; default 2).
        #   2 (0.3.40+): the device checks the code itself (PAKE, ble_link.md §8); a wrong
        #     code ends this connection with E_CODE, the caller reconnects (new code).
        #   1 (0.3.39): old SAS handshake; the PC compares the typed code (3 tries).
        # try_no: which try this connection is (v2), passed to ask_code.
        # Pairing (0.3.41, §8.8), all optional:
        #   pair_key   (priv, pub) of this PC's static X25519 key
        #   pair_devs  the device static keys kept for this device: when given
        #              (and INFO says the device pairs) connect() tries the
        #              paired handshake, no code; E_UNPAIRED / E_PAIR_FAIL
        #   pc_name    shown on the device in the offer ("Запомнить этот ПК")
        #   on_paired(dev_pub)  the user ticked the box on the device
        # After a code session with a device that pairs, the offer is sent
        # when pair_key is given.
        s.link, s.chosen, s.program = link, chosen_name, program.encode()[:32].decode("utf-8", "ignore")
        s.ask_code, s.on_code, s.on_progress, s.on_log = ask_code, on_code, on_progress, on_log
        s.tx_seq = 0; s.rx_seq = 0
        s.sent = 0; s.peer_limit = W0; s.peer_consumed = 0
        s.rx_buf = bytearray(); s.rx_consumed = 0; s.rx_limit = s.RX_WINDOW
        s.records = asyncio.Queue(); s.credit_evt = asyncio.Event()
        s.ctr_tx = s.ctr_rx = 0; s.k_pd = s.k_dp = None; s.link_id = 0
        s.device_id = None; s.failed = None; s.cur_in = None
        s.hs = hs if hs is not None else getattr(link, "hs", HS_VERSION); s.try_no = try_no
        s.pair_key, s.pair_devs, s.on_paired = pair_key, list(pair_devs or []), on_paired
        s.pc_name = (pc_name or "PC")[:32]
        s.paired = False; s.paired_dev = None; s.features = 0; s.offered = False
        link.on_notify = s._on_frame
        if hasattr(link, "on_lost"):            # the radio link dropped (out of range, device off)
            link.on_lost = lambda: s._fail(E_CLOSED, "the Bluetooth connection was lost")

    # ---------------------------------------------------------- transport
    def _fail(s, code, text):
        if not s.failed:
            s.failed = Cpb1Error(code, text); s.records.put_nowait(None); s.credit_evt.set()

    def _on_frame(s, f):
        try:
            if not f: raise ValueError("empty frame")
            t = f[0]
            if t == F_DATA:
                if len(f) < 4: raise ValueError("short DATA")
                if struct.unpack("<H", f[1:3])[0] != s.rx_seq: raise ValueError("seq")
                s.rx_seq = (s.rx_seq + 1) & 0xFFFF
                if s.rx_consumed + len(s.rx_buf) + len(f) - 3 > s.rx_limit:
                    raise ValueError("device broke our credit")
                s.rx_buf += f[3:]; s._parse()
                if s.rx_consumed + s.RX_WINDOW - s.rx_limit >= s.RX_WINDOW // 2:
                    s.rx_limit = s.rx_consumed + s.RX_WINDOW      # re-grant (never goes back)
                    asyncio.ensure_future(s.link.write(frame_credit(s.rx_consumed, s.RX_WINDOW)))
            elif t == F_CREDIT:
                if len(f) < 9: raise ValueError("short CREDIT")
                c, w = struct.unpack("<II", f[1:9])
                if c + w < s.peer_limit or c < s.peer_consumed: raise ValueError("credit went back")
                s.peer_consumed, s.peer_limit = c, c + w; s.credit_evt.set()
                s._progress_out()
            elif t == F_CLOSE:
                s._fail(E_CLOSED, "device closed the link (%d)" % (f[1] if len(f) > 1 else 0))
            else: raise ValueError("frame type")
        except ValueError as e:
            s._fail(E_TRANSPORT, "transport error: %s" % e)

    def _parse(s):
        while len(s.rx_buf) >= 5:
            t, n = struct.unpack("<BI", s.rx_buf[:5])
            if t not in (0x02, 0x04, 0x10) or n > MAX_BODY: raise ValueError("record")
            if s.on_progress and n >= 1024 + 49:
                y = progress_total(n, t == 0x10); x = min(len(s.rx_buf), 5 + n) * y // (5 + n)
                s.on_progress("in", min(x, y - 1) if len(s.rx_buf) < 5 + n else x, y)
            if len(s.rx_buf) < 5 + n: break
            body = bytes(s.rx_buf[5:5 + n]); del s.rx_buf[:5 + n]; s.rx_consumed += 5 + n
            s.records.put_nowait((t, body))

    async def _send_stream(s, data):
        room = s.link.mtu - 6; i = 0
        s.cur_out = (len(data), s.sent)
        while i < len(data):
            while s.sent >= s.peer_limit:
                s.credit_evt.clear()
                if s.failed: raise s.failed
                await s.credit_evt.wait()
            if s.failed: raise s.failed
            n = min(room, len(data) - i, s.peer_limit - s.sent)
            await s.link.write(frame_data(s.tx_seq, data[i:i + n]))
            s.tx_seq = (s.tx_seq + 1) & 0xFFFF; s.sent += n; i += n

    def _progress_out(s):
        if s.on_progress and getattr(s, "cur_out", None):
            total, start = s.cur_out
            if total >= 1024 + 54:
                y = total - 54; done = max(0, min(s.peer_consumed - start, total))
                s.on_progress("out", done * y // total, y)

    async def _record(s, timeout):
        if s.failed and s.records.empty(): raise s.failed
        try: r = await asyncio.wait_for(s.records.get(), timeout)
        except asyncio.TimeoutError: raise Cpb1Error(E_TIMEOUT, "no answer from the device")
        if r is None: raise s.failed
        return r

    async def _abort(s, code, text=""):
        try: await s._send_stream(record(0x04, bytes([code]) + text.encode()[:64]))
        except Exception: pass
        await s.link.disconnect()

    # ---------------------------------------------------------- session
    async def connect(s):
        if s.hs == 1: return await s._connect_v1()
        if s.hs != 2: raise Cpb1Error(E_TRANSPORT, "unknown handshake version %d" % s.hs)
        if s.pair_key and s.pair_devs and (getattr(s.link, "info_flags", 0) & INFO_PAIR):
            return await s._connect_paired()
        await s.link.write(frame_credit(0, s.RX_WINDOW))
        # 1. The code from the device screen, before anything is sent: the device
        #    only checks it (PAKE), it never travels over the radio in any form
        #    that lets an eavesdropper or a fake device test guesses offline.
        if not s.ask_code: raise Cpb1Error(E_CODE, "no way to type the code")
        try: code = await asyncio.wait_for(s._ask6(), s.T_CODE)
        except asyncio.TimeoutError: await s._abort(5); raise Cpb1Error(E_TIMEOUT, "code not typed in time")
        if code is None: await s._abort(2); raise Cpb1Error(E_CANCELLED, "cancelled")
        # 2. HELLO v2 with the PAKE share made from the code.
        s.link_id = 0
        while s.link_id == 0: s.link_id = struct.unpack("<I", secrets.token_bytes(4))[0]
        nonce = secrets.token_bytes(16); sid = struct.pack("<I", s.link_id) + nonce
        g = pake.generator(code, ci2(s.chosen), sid); y = secrets.token_bytes(32)
        Y_pc = pake.share(y, g); code = g = None
        hb = hello2_body(s.link_id, nonce, Y_pc, s.program)
        await s._send_stream(record(R_HELLO, hb))
        t, hrb = await s._record(s.T_HELLO_R)
        if t == R_ABORT:
            r = hrb[0] if hrb else 0
            raise Cpb1Error(E_ABORT, "device refused (%d)%s" % (r, " - firmware too old/new" if r == 3 else ""))
        try: Y_dev, _n, tag_dev, proto, name = hello2_r_parse(hrb)
        except (ValueError, UnicodeDecodeError):
            await s._abort(7); raise Cpb1Error(E_TRANSPORT, "bad HELLO_R")
        if name != s.chosen:
            await s._abort(8); raise Cpb1Error(E_WRONG_DEVICE, "another device answered: " + name)
        try: isk = pake.isk(y, Y_dev, Y_pc, Y_dev, sid)
        except ValueError: await s._abort(6); raise Cpb1Error(E_CRYPTO, "bad device share")
        y = None
        s.k_pd, s.k_dp, tdev, tpc = session_keys2(isk, transcript2(hb, hrb)); isk = None
        # 3. The device proved the same code (or it was mistyped / another device).
        if not hmac.compare_digest(tdev, tag_dev):
            s.k_pd = s.k_dp = None
            if s.on_code: s.on_code("wrong")
            await s._abort(E_CODE_REASON); raise Cpb1Error(E_CODE, "wrong code (or not this device)")
        if s.on_code: s.on_code("ok")
        await s._send_stream(record(R_CONFIRM, tpc))
        t, body = await s._record(s.T_CONFIRMED)
        if t == R_ABORT:
            r = body[0] if body else 0
            if r == E_CODE_REASON: raise Cpb1Error(E_CODE, "the device did not accept the code")
            raise Cpb1Error(E_ABORT, "device aborted (%d)" % r)
        if t != R_SEALED: await s._abort(7); raise Cpb1Error(E_TRANSPORT, "unexpected record")
        try: inner = open_sealed(s.k_dp, s.link_id, 0, body); s.device_id = confirmed_id(inner)
        except Exception: await s.link.disconnect(); raise Cpb1Error(E_CRYPTO, "check failed")
        nid = name_id(name)
        if nid is not None and nid != s.device_id:
            await s.link.disconnect(); raise Cpb1Error(E_WRONG_DEVICE, "ID mismatch")
        s.features = confirmed_features(inner)
        s.ctr_rx = 1
        if s.pair_key and (s.features & FEAT_PAIR):
            # §8.8: the device may remember this PC; it shows the check box now
            await s._send_stream(seal(s.k_pd, s.link_id, s.ctr_tx,
                                      pair_offer_inner(s.pair_key[1], s.pc_name)))
            s.ctr_tx += 1; s.offered = True
        return s.device_id

    async def _connect_paired(s):
        """§8.8: paired HELLO with this PC's static key, no code. The device's
        proof is checked against every key kept for it (one round trip)."""
        await s.link.write(frame_credit(0, s.RX_WINDOW))
        s.link_id = 0
        while s.link_id == 0: s.link_id = struct.unpack("<I", secrets.token_bytes(4))[0]
        nonce = secrets.token_bytes(16); sid = struct.pack("<I", s.link_id) + nonce
        e = secrets.token_bytes(32); E_pc = pair.pub(e)
        priv, pub = s.pair_key
        hb = hello_p_body(s.link_id, nonce, E_pc, pair.pc_id(pub), s.program)
        await s._send_stream(record(R_HELLO, hb))
        t, hrb = await s._record(s.T_HELLO_R)
        if t == R_ABORT:
            r = hrb[0] if hrb else 0
            if r in (E_PAIR, 3):        # 3: a device that cannot pair (0.3.40)
                raise Cpb1Error(E_UNPAIRED, "the device does not know this PC (%d)" % r)
            raise Cpb1Error(E_ABORT, "device refused (%d)" % r)
        try: E_dev, _n, tag_dev, proto, name = hello_p_r_parse(hrb)
        except (ValueError, UnicodeDecodeError):
            await s._abort(7); raise Cpb1Error(E_TRANSPORT, "bad HELLO_R")
        if name != s.chosen:
            await s._abort(8); raise Cpb1Error(E_WRONG_DEVICE, "another device answered: " + name)
        th = transcript2p(hb, hrb); found = None
        for S_dev in s.pair_devs:
            try: isk = pair.isk_pc(e, priv, E_dev, S_dev, E_pc, sid)
            except ValueError: continue
            k = session_keys2(isk, th); isk = None
            if hmac.compare_digest(k[2], tag_dev): found = (S_dev, k); break
        e = None
        if not found:
            await s._abort(E_PAIR)
            raise Cpb1Error(E_PAIR_FAIL, "the device did not prove the paired key")
        s.paired_dev, (s.k_pd, s.k_dp, _tdev, tpc) = found
        await s._send_stream(record(R_CONFIRM, tpc))
        t, body = await s._record(s.T_CONFIRMED)
        if t == R_ABORT:
            r = body[0] if body else 0
            if r == E_PAIR: raise Cpb1Error(E_UNPAIRED, "the device did not accept this PC")
            raise Cpb1Error(E_ABORT, "device aborted (%d)" % r)
        if t != R_SEALED: await s._abort(7); raise Cpb1Error(E_TRANSPORT, "unexpected record")
        try: inner = open_sealed(s.k_dp, s.link_id, 0, body); s.device_id = confirmed_id(inner)
        except Exception: await s.link.disconnect(); raise Cpb1Error(E_CRYPTO, "check failed")
        nid = name_id(name)
        if nid is not None and nid != s.device_id:
            await s.link.disconnect(); raise Cpb1Error(E_WRONG_DEVICE, "ID mismatch")
        s.features = confirmed_features(inner)
        s.paired = True
        s.ctr_rx = 1
        return s.device_id

    def _take_paired(s, inner):
        """SEALED PAIRED from the device: the user ticked the box (§8.8)."""
        try: S_dev = paired_parse(inner)
        except ValueError: return
        if S_dev == bytes(32) or not s.offered: return
        if s.on_paired:
            try: s.on_paired(S_dev)
            except Exception: pass

    async def _ask6(s):
        """Six digits typed by the user; anything else is asked again (not a try)."""
        while True:
            got = await s.ask_code(s.try_no)
            if got is None: return None
            code = "".join(ch for ch in got if ch.isdigit())
            if len(code) == 6: return code
            if s.on_code: s.on_code("format")

    async def _connect_v1(s):
        """Firmware 0.3.39 (INFO handshake 1): commit + SAS, compared here."""
        await s.link.write(frame_credit(0, s.RX_WINDOW))
        sk = secrets.token_bytes(32); pk = x25519_pub(sk); nonce = secrets.token_bytes(16)
        s.link_id = 0
        while s.link_id == 0: s.link_id = struct.unpack("<I", secrets.token_bytes(4))[0]
        hb = hello_body(s.link_id, commit(pk, nonce), s.program)
        await s._send_stream(record(0x01, hb))
        t, hrb = await s._record(s.T_HELLO_R)
        if t == 0x04: raise Cpb1Error(E_ABORT, "device refused (%d)" % hrb[0])
        if t != 0x02 or len(hrb) < 52 or hrb[0] != 1 or len(hrb) != 52 + hrb[51]:
            await s._abort(7); raise Cpb1Error(E_TRANSPORT, "bad HELLO_R")
        name = hrb[52:].decode("ascii", "replace")
        if name != s.chosen:
            await s._abort(8); raise Cpb1Error(E_WRONG_DEVICE, "another device answered: " + name)
        pk_dev = hrb[2:34]
        rb = reveal_body(pk, nonce)
        await s._send_stream(record(0x03, rb))
        try: shared = x25519(sk, pk_dev)
        except ValueError: await s._abort(6); raise Cpb1Error(E_CRYPTO, "bad device key")
        _, s.k_pd, s.k_dp, sas = session_keys(shared, transcript(hb, hrb, rb))
        sk = shared = None
        # Both, in any order: CONFIRMED from the device AND the right code typed on the PC.
        conf = asyncio.ensure_future(s._record(s.T_SAS))
        typed = asyncio.ensure_future(asyncio.wait_for(s._type_code(sas), s.T_SAS))
        await asyncio.wait({conf, typed}, return_when=asyncio.FIRST_COMPLETED)
        if not typed.done():                               # the device answered first
            if conf.exception() is None and conf.result()[0] == 0x10:
                await asyncio.wait({typed})                # CONFIRMED is held until the code is typed
            else:
                typed.cancel()                             # ABORT or failure: stop asking
        if typed.done() and not typed.cancelled() and typed.exception() is not None:
            conf.cancel()
            if isinstance(typed.exception(), asyncio.TimeoutError):
                await s._abort(5); raise Cpb1Error(E_TIMEOUT, "code not typed in time")
            raise typed.exception()
        t, body = await conf
        if t == 0x04:
            raise Cpb1Error(E_REJECTED if body[:1] == b"\x02" else E_ABORT, "device: code rejected" if body[:1] == b"\x02" else "device aborted (%d)" % body[0])
        if t != 0x10: await s._abort(7); raise Cpb1Error(E_TRANSPORT, "unexpected record")
        try: inner = open_sealed(s.k_dp, s.link_id, 0, body); s.device_id = confirmed_id(inner)
        except Exception: await s.link.disconnect(); raise Cpb1Error(E_CRYPTO, "check failed")
        nid = name_id(name)
        if nid is not None and nid != s.device_id:
            await s.link.disconnect(); raise Cpb1Error(E_WRONG_DEVICE, "ID mismatch")
        s.ctr_rx = 1
        return s.device_id

    async def _type_code(s, sas):
        if not s.ask_code: raise Cpb1Error(E_CODE, "no way to type the code")
        for i in range(s.CODE_TRIES):
            got = await s.ask_code(i)
            if got is None:
                await s._abort(2); raise Cpb1Error(E_CANCELLED, "cancelled")
            digits = "".join(ch for ch in got if ch.isdigit()).encode()
            if hmac.compare_digest(digits, sas.encode()):
                if s.on_code: s.on_code("ok_press")      # v1: "Совпадает" on the device still needed
                return
            if s.on_code: s.on_code("wrong")
        await s._abort(2); raise Cpb1Error(E_CODE, "code typed wrong %d times" % s.CODE_TRIES)

    async def send_link(s, msg):
        """One whole protocol 3 message (built by the caller) -> the device, sealed."""
        if s.k_pd is None: raise Cpb1Error(E_CLOSED, "no session")
        ctr = s.ctr_tx; s.ctr_tx += 1                     # reserved before the first await
        await s._send_stream(seal(s.k_pd, s.link_id, ctr, b"\x02" + bytes(msg)))

    def _open_next(s, t, body):
        if t != 0x10: raise Cpb1Error(E_CRYPTO, "plain record after CONFIRMED")
        try: inner = open_sealed(s.k_dp, s.link_id, s.ctr_rx, body)
        except Exception: raise Cpb1Error(E_CRYPTO, "check failed")
        s.ctr_rx += 1
        return inner

    async def recv_link(s, timeout=None):
        """The next protocol 3 message from the device (LOG events included), raw."""
        loop = asyncio.get_running_loop()
        end = loop.time() + (timeout or s.T_REPLY)
        while True:
            t, body = await s._record(max(0.01, end - loop.time()))
            try: inner = s._open_next(t, body)
            except Cpb1Error: await s.link.disconnect(); raise
            if inner[0] == IN_PAIRED: s._take_paired(inner); continue
            break
        if inner[0] == 0x03:
            s.k_pd = None; await s.link.disconnect()
            raise Cpb1Error(E_CLOSED, "device closed the session (%d)" % (inner[1] if len(inner) > 1 else 0))
        if inner[0] != 0x02: await s.link.disconnect(); raise Cpb1Error(E_CRYPTO, "bad inner")
        return inner[1:]

    async def request(s, cmd, arg=0, payload=b"", timeout=None):
        """One protocol 3 request -> reply (LOG events go to on_log)."""
        await s.send_link(p3_message(cmd, arg, payload))
        while True:
            rc, ra, rp = p3_parse(await s.recv_link(timeout))
            if rc == 0x90:
                if s.on_log: s.on_log(ra, rp.decode("utf-8", "replace"))
                continue
            return rc, ra, rp

    def poll_paired(s):
        """Opens what already arrived while no request runs; a PAIRED is taken,
        anything else stays queued in order for recv_link()."""
        if not s.k_dp or not s.offered: return
        keep = []
        while not s.records.empty():
            r = s.records.get_nowait()
            if r is None or keep: keep.append(r); continue
            t, body = r
            if t == 0x10:
                try:
                    ctr = struct.unpack("<Q", body[:8])[0]
                    if ctr == s.ctr_rx:
                        inner = open_sealed(s.k_dp, s.link_id, ctr, body)
                        if inner[:1] == bytes([IN_PAIRED]):
                            s.ctr_rx += 1; s._take_paired(inner); continue
                except Exception: pass
            keep.append(r)
        for r in keep: s.records.put_nowait(r)

    async def close(s):
        try:
            s.poll_paired()
        except Exception: pass
        try:
            if s.k_pd and not s.failed:
                await s._send_stream(seal(s.k_pd, s.link_id, s.ctr_tx, b"\x03\x00")); s.ctr_tx += 1
        finally:
            s.k_pd = s.k_dp = None
            await s.link.disconnect()

def p3_parse(m):
    if len(m) < 24 or m[:8] != P3_MAGIC or m[8] != 3: raise Cpb1Error(E_CRYPTO, "bad message")
    n = struct.unpack("<I", m[12:16])[0]
    if struct.unpack("<I", m[16:20])[0] != crc32(m[:16]) or len(m) != 24 + n or \
       struct.unpack("<I", m[20 + n:24 + n])[0] != crc32(m[:20 + n]): raise Cpb1Error(E_CRYPTO, "bad CRC")
    return m[9], m[10], m[20:20 + n]

# -------------------------------------------------------------- bleak adapter
# (not run in the cloud; Windows / Linux / macOS through bleak >= 0.22)
async def scan(seconds=5.0):
    from bleak import BleakScanner
    found = {}
    def cb(dev, adv):
        n = adv.local_name or dev.name or ""
        try: name_id(n)
        except ValueError:
            if SVC_UUID not in [u.lower() for u in adv.service_uuids]: return
        found[n or dev.address] = (dev, adv.rssi)
    async with BleakScanner(cb, scanning_mode="active"):
        await asyncio.sleep(seconds)
    return found                                # name -> (BLEDevice, rssi)

class BleakLink:
    def __init__(s, device):
        from bleak import BleakClient
        import threading
        s._cb = None; s._early = []; s._mu = threading.Lock(); s._loop = None
        s.on_lost = None; s.mtu = 23; s.closing = False; s.hs = HS_VERSION; s.info_flags = 0
        # No services= filter: it makes Windows 11 use Find By Type Value, and
        # NimBLE answers it with end handle 0xFFFF for the last service (legal
        # per spec), which Windows 11 rejects: "[WinError -2147024874] the
        # device does not recognize the command" (bleak issue #1968).
        s.cl = BleakClient(device, disconnected_callback=s._lost)
    # The device may notify right after the subscription (CREDIT), before the
    # Cpb1Client is built and sets on_notify: keep such frames and hand them
    # over, in order, on the event loop once on_notify is set.
    @property
    def on_notify(s): return s._cb
    @on_notify.setter
    def on_notify(s, fn):
        with s._mu:
            s._cb = fn
            if not (fn and s._early): return
        if s._loop: s._loop.call_soon_threadsafe(s._flush)
        else: s._flush()
    def _flush(s):                              # on the event loop, like _rx
        with s._mu:
            batch, s._early = s._early, []
            cb = s._cb
        for f in batch: cb(f)
    def _rx(s, _c, d):
        f = bytes(d)
        with s._mu:
            cb = s._cb
            if cb is None or s._early:          # keep the order behind held frames
                s._early.append(f); return
        cb(f)
    def _lost(s, _client):
        if s.on_lost and not s.closing: s.on_lost()
    async def open(s):
        s._loop = asyncio.get_running_loop()
        await s.cl.connect()                    # no pair(): CPB1 never pairs
        s.mtu = max(23, min(getattr(s.cl, "mtu_size", 23), 247))
        info = await s.cl.read_gatt_char(INFO_UUID)
        if info[:4] != b"CPB1" or info[4] not in (1, 2):
            raise Cpb1Error(E_TRANSPORT, "not a CPB1 device this program knows (update it)")
        s.hs = info[4]                          # 2: device-checked code, 1: firmware 0.3.39
        s.info_flags = info[5] if len(info) > 5 else 0      # bit 1: pairs (0.3.41)
        await s.cl.start_notify(TX_UUID, s._rx)
        return info
    async def write(s, frame):
        await s.cl.write_gatt_char(RX_UUID, frame, response=False)
    async def disconnect(s):
        s.closing = True
        try: await s.cl.disconnect()
        except Exception: pass
