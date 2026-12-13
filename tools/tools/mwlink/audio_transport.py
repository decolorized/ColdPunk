"""Sound transport for mwlink (0.3.38): the link protocol 3 over the CPA1
sound link, tools/docs/audio_link.md.

The PC is the initiator (§7.1): open the wallet on the device, choose
"Обмен звуком" there (the device only listens), then connect here. The PC
sends its first bursts quietly and raises the volume until the device
answers (§8.4), both sides derive the session keys. 2026-12-13 (audio_link
v4.4 §10.1, §10.4, same as Bluetooth): the device shows a 6-digit code and the
user TYPES it here (3 tries; this program never shows its own code), then
presses "Совпадает" on the device. Nothing is sealed before BOTH the device's
CONFIRMED and the right code; a wrong code 3 times or "cancel" ends the
session (ABORT 2, or a sealed CLOSE if the device had already confirmed). From then on every protocol-3 message (PING, INFO, PUT, GET,
REQ, LOG ...) travels sealed (ChaCha20-Poly1305) inside CPA1 bursts, so
Wallet / Exchange of mwlink.py work as over USB, only slower.

The modem, the protocol engine and the session are the reference code of
tools/audio_link (cpa1_ref.py, cpa1_rx.py, cpa1_proto.py); this file only
drives it with a sound card.

Dependencies: numpy scipy cryptography reedsolo (the reference) and
sounddevice (pip install sounddevice) for the sound card.

Half duplex, PC master: each turn the PC sends one burst and listens for the
device's answer. While nothing moves the PC polls every IDLE_POLL_S seconds
(the device sends only in answer to a PC burst).
"""
import hmac
import os
import sys
import threading
import time
from collections import deque

import numpy as np

_HERE = os.path.dirname(os.path.abspath(__file__))
_REF = os.path.normpath(os.path.join(_HERE, "..", "..", "audio_link"))
if _REF not in sys.path:
    sys.path.insert(0, _REF)

from cpa1_ref import FS, CHIRP_UP_LEN, record          # noqa: E402
from cpa1_rx import find_bursts, receive               # noqa: E402
from cpa1_proto import (Endpoint, Session, max_level_dbfs,  # noqa: E402
                        IN_CLOSE, REC_ABORT, MAX_VOL_DEFAULT_PCT)

REPLY_WAIT_S = 2.0      # §7.3 T_REPLY 1.5 s + sound card latency
MAX_BURST_S = 11.0      # 8 s of data + header, chirps, ctrl
IDLE_POLL_S = 2.0       # nothing to move: one empty burst every 2 s
HANDSHAKE_S = 180.0     # quiet start + T_SAS (120 s) for the user
CODE_TRIES = 3          # §10.4: typos allowed when the code is typed on the PC
CLOSE_TURNS = 4         # turns spent delivering our ABORT / CLOSE before giving up
ABORT_NAMES = {1: "commitment mismatch", 2: "the user said the code does not match",
               3: "protocol version", 4: "the screen was closed on the device",
               5: "timeout", 6: "crypto / counter error", 7: "bad record or order"}


def _link_errors():
    import mwlink
    return mwlink.LinkError, mwlink.LinkTimeout, mwlink.LinkDisconnected


# ---------------------------------------------------------------------------
# Sound card
# ---------------------------------------------------------------------------
class SoundDeviceIO:
    """Microphone always on (a capture ring), speaker for one burst at a time.
    input/output: sounddevice device ids or names (None = system default)."""

    def __init__(self, input=None, output=None):
        import sounddevice as sd
        self.sd = sd
        self.output = output
        self._lock = threading.Lock()
        self._chunks = deque()
        self._base = 0          # absolute index of the first kept sample
        self._total = 0         # samples captured so far
        self.overflows = 0

        def cb(indata, frames, _t, status):
            if status and status.input_overflow:
                self.overflows += 1
            with self._lock:
                self._chunks.append(indata[:, 0].astype(np.float32).copy())
                self._total += frames

        self.stream = sd.InputStream(samplerate=FS, channels=1, dtype="float32",
                                     device=input, callback=cb, blocksize=1024)
        self.stream.start()

    def describe(self):
        try:
            i = self.sd.query_devices(self.stream.device, "input")["name"]
            o = self.sd.query_devices(self.output, "output")["name"]
            return "sound (in: %s, out: %s)" % (i, o)
        except Exception:
            return "sound"

    def now(self):
        return time.monotonic()

    def sleep(self, s):
        time.sleep(s)

    def position(self):
        with self._lock:
            return self._total

    def capture(self, since):
        """Samples from absolute index `since` to now; drops older ones."""
        with self._lock:
            while self._chunks and self._base + len(self._chunks[0]) <= since:
                self._base += len(self._chunks.popleft())
            if not self._chunks:
                return np.zeros(0, np.float32)
            x = np.concatenate(list(self._chunks))
            base = self._base
        return x[max(0, since - base):]

    def play(self, x):
        self.sd.play(np.asarray(x, np.float32), FS, device=self.output, blocking=True)

    def close(self):
        try:
            self.stream.stop()
            self.stream.close()
        except Exception:
            pass


def list_sound_devices():
    import sounddevice as sd
    return str(sd.query_devices())


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------
class AudioTransport:
    """mwlink transport: send(msg) / recv(timeout) of protocol-3 messages.

    ask_code(try_no, tries, name) -> str typed from the DEVICE screen, or None =
                     cancel (worker thread; may block). Default: console input.
    on_code(event, tries_left)  "ok" after a right code, "wrong" after a wrong one
    on_status(text)  short state lines (volume, profile, progress), optional
    max_volume_pct   upper limit of the PC speaker (§8.3), default 70 %
    io               SoundDeviceIO or a test stand-in (tests: SimAudioIO)
    """
    name = "audio"

    def __init__(self, timeout=120.0, ask_code=None, on_code=None, on_status=None,
                 max_volume_pct=None, io=None, input=None, output=None, handshake_s=HANDSHAKE_S):
        LinkError, _, _ = _link_errors()
        self.timeout = max(float(timeout), 120.0)   # a PUT of 20 KB takes 15..60 s
        self.port = "audio"
        self._ask = ask_code or _ask_console
        self._on_code = on_code
        self._code = None            # None: not asked yet; "asking"; "ok"; or the failure text
        self.on_status = on_status
        self.io = io if io is not None else SoundDeviceIO(input, output)
        self.ep = Endpoint("pc")
        self.ep.max_level = max_level_dbfs(max_volume_pct or MAX_VOL_DEFAULT_PCT)
        self.ep.session = Session("pc", self.ep.link_id, name=b"mwlink")
        self.ep._flush_session()
        self._outq = deque()
        self._inq = deque()
        self._cv = threading.Condition()
        self._stop = False
        self._awaiting = 0           # messages sent, answers not yet back
        self._error = None
        self._last_prog = None
        self.turns = 0
        self._thread = threading.Thread(target=self._run, name="cpa1", daemon=True)
        self._thread.start()
        # The transport is usable once the user confirmed the code.
        deadline = self.io.now() + handshake_s
        with self._cv:
            while True:
                st = self.ep.session.state
                if st == "confirmed" and self._code == "ok":
                    break
                if self._code not in (None, "asking", "ok"):
                    why = self._code
                    self._end_handshake()
                    raise LinkError("sound link: %s" % why)
                if self._error or st in ("aborted", "closed"):
                    why = self._error or ABORT_NAMES.get(self.ep.session.abort_reason,
                                                         "session %s" % st)
                    self._shutdown()
                    raise LinkError("sound link: %s" % why)
                if self.io.now() > deadline:
                    self._shutdown()
                    raise LinkError("sound link: no answer from the device (is 'Обмен звуком' "
                                    "open on it, the volume up, the device next to the PC?)")
                self._cv.wait(0.2)

    # ---- code typed on the PC (§10.4)
    def _start_code_entry(self):
        """Called under _cv once the session keys exist (after REVEAL)."""
        self._code = "asking"
        threading.Thread(target=self._code_worker, name="cpa1-code", daemon=True).start()

    def _code_worker(self):
        sas = self.ep.session.sas.encode()
        wrong = 0
        result = None
        for i in range(CODE_TRIES):
            try:
                got = self._ask(i, CODE_TRIES, "")
            except Exception:
                got = None
            with self._cv:
                if self._code != "asking":       # the session already ended
                    return
            if got is None:
                result = "cancelled"
                break
            digits = "".join(ch for ch in got if ch.isdigit()).encode()
            if hmac.compare_digest(digits, sas):
                result = "ok"
                self._notify_code("ok", CODE_TRIES - wrong)
                break
            wrong += 1
            self._notify_code("wrong", CODE_TRIES - wrong)
        if result is None:
            result = ("the code was typed wrong %d times - this may be a different device"
                      % CODE_TRIES)
        with self._cv:
            if self._code == "asking":
                self._code = result
            self._cv.notify_all()

    def _notify_code(self, ev, left):
        if self._on_code:
            try:
                self._on_code(ev, left)
            except Exception:
                pass

    def _end_handshake(self):
        """Wrong code / cancel: ABORT(2); and a sealed CLOSE once the device's
        CONFIRMED is (or turns out to be) open here, because after CONFIRMED the
        device ignores plain records (§10.4). The session state is kept so a
        CONFIRMED already on its way is still opened. Called under _cv."""
        s = self.ep.session
        if s.state not in ("aborted", "closed", "confirmed"):
            s.out.append(record(REC_ABORT, bytes([2])))
        self._closing = True
        self._seal_close_if_confirmed()
        self.ep._flush_session()
        self._cv.notify_all()
        t_end = time.monotonic() + 30.0
        while self._thread.is_alive() and time.monotonic() < t_end and not self._error:
            self._cv.wait(0.1)
        self._cv.release()
        try:
            self._shutdown()
        finally:
            self._cv.acquire()

    def _seal_close_if_confirmed(self):
        s = self.ep.session
        if s.state == "confirmed" and not getattr(self, "_close_sealed", False):
            s.seal(bytes([IN_CLOSE, 2]))
            self._close_sealed = True

    # ---- mwlink transport interface
    def describe(self):
        return self.io.describe() if hasattr(self.io, "describe") else "sound"

    def send(self, msg):
        _, _, LinkDisconnected = _link_errors()
        with self._cv:
            if self._error:
                raise LinkDisconnected("sound link: %s" % self._error)
            self._outq.append(bytes(msg))
            self._awaiting += 1
            self._cv.notify_all()

    def recv(self, timeout=None):
        _, LinkTimeout, LinkDisconnected = _link_errors()
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        with self._cv:
            while not self._inq:
                if self._error:
                    raise LinkDisconnected("sound link: %s" % self._error)
                left = deadline - time.monotonic()
                if left <= 0:
                    raise LinkTimeout("timeout waiting for the device over sound")
                self._cv.wait(min(left, 0.2))
            return self._inq.popleft()

    def close(self):
        with self._cv:
            if self.ep.session.state == "confirmed" and not self._error:
                self.ep.session.seal(bytes([IN_CLOSE, 0]))   # §10.5: "close" to the device
                self.ep._flush_session()
                self._closing = True
                self._cv.notify_all()
        # one more turn carries the CLOSE
        t_end = time.monotonic() + 15.0
        while self._thread.is_alive() and getattr(self, "_closing", False) and \
                self.ep.tx.has_data() and time.monotonic() < t_end:
            time.sleep(0.1)
        self._shutdown()

    def _shutdown(self):
        with self._cv:
            self._stop = True
            self._cv.notify_all()
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=MAX_BURST_S + 5)
        try:
            self.io.close()
        except Exception:
            pass

    # ---- the half-duplex loop
    def _active(self):
        ep = self.ep
        return (self._outq or ep.tx.has_data() or self._awaiting > 0
                or ep.session.state != "confirmed"
                or getattr(ep, "peer_more", False) or getattr(ep, "peer_busy", False))

    def _run(self):
        try:
            while True:
                with self._cv:
                    if self._stop:
                        return
                    if not self._active():
                        self._cv.wait(IDLE_POLL_S)
                        if self._stop:
                            return
                    if self.ep.session.state == "confirmed" and self._code == "ok":
                        while self._outq:
                            self.ep.session.send_link(self._outq.popleft())
                        self.ep._flush_session()
                    closing = getattr(self, "_closing", False) and self._code != "ok"
                    if closing:
                        self._seal_close_if_confirmed()
                        self.ep._flush_session()
                self._turn()
                if closing:
                    # a refused code: a few turns deliver ABORT / CLOSE, then stop
                    self._close_turns = getattr(self, "_close_turns", 0) + 1
                    done = not self.ep.tx.has_data() and self._close_turns >= 2
                    if done or self._close_turns >= CLOSE_TURNS or \
                            self.ep.session.state in ("aborted", "closed"):
                        with self._cv:
                            self._error = "closed"
                            self._cv.notify_all()
                        return
                st = self.ep.session.state
                if st in ("aborted", "closed"):
                    with self._cv:
                        self._error = ABORT_NAMES.get(self.ep.session.abort_reason,
                                                      "session %s" % st)
                        self._cv.notify_all()
                    return
        except Exception as e:          # never leave a caller waiting forever
            with self._cv:
                self._error = "internal error: %r" % (e,)
                self._cv.notify_all()

    def _turn(self):
        ep, io = self.ep, self.io
        x, meta = ep.build()
        p0 = io.position()
        io.play(x)
        # Listen from a little before our own burst ended (sound card latency):
        # our own chirp is at its start and is skipped either way.
        r = self._listen(p0 + max(0, len(x) - int(0.3 * FS)))
        ok = ep.on_burst(r) if r is not None else False
        if ok:
            ep.on_answer()
        else:
            ep.on_timeout()
        self.turns += 1
        with self._cv:
            s = ep.session
            if s.sas and self._code is None and s.state in ("wait_confirm", "confirmed"):
                self._start_code_entry()
            if s.links_in:
                self._inq.extend(s.links_in)
                self._awaiting = max(0, self._awaiting - sum(
                    1 for m in s.links_in if len(m) > 9 and m[9] != 0x90))
                s.links_in.clear()
            self._cv.notify_all()
        self._report(meta, r, ok)

    def _listen(self, since):
        """The device's answer: None when nothing started within REPLY_WAIT_S,
        else the receive() result (ok False with hdr_fail = heard, not decoded)."""
        io = self.io
        t0 = io.now()
        start = None
        tried = 0
        while True:
            io.sleep(0.1)
            buf = io.capture(since)
            if start is None:
                st = find_bursts(buf) if len(buf) > CHIRP_UP_LEN else []
                if st:
                    start = st[0]
                elif io.now() - t0 > REPLY_WAIT_S:
                    return None
                continue
            if len(buf) - tried < int(0.25 * FS) and io.now() - t0 < REPLY_WAIT_S + MAX_BURST_S:
                continue
            tried = len(buf)
            r = receive(buf, start, self.ep.rx_masks)
            if r.get("ok") and r.get("end", 1 << 60) <= len(buf):
                return r
            if not r.get("ok") and len(buf) > start + 2 * FS:
                r.setdefault("hdr_fail", True)
                return r
            if io.now() - t0 > REPLY_WAIT_S + MAX_BURST_S:
                return r

    def _report(self, meta, r, ok):
        if not self.on_status:
            return
        ep = self.ep
        prog = ep.tx.progress() or ep.rx.progress()
        if prog:
            way = "sent" if ep.tx.progress() else "received"
            text = "%s %d KB of %d KB" % (way, (prog[0] + 1023) // 1024, (prog[1] + 1023) // 1024)
            if text != self._last_prog:
                self._last_prog = text
                self.on_status(text)
            return
        self._last_prog = None
        if ep.session.state != "confirmed" or not ok:
            snr = r.get("snr_da") if r and r.get("ok") else None
            self.on_status("sound: %s, A%d/C%d, %.0f dBFS%s" % (
                "answer" if ok else "no answer", meta["prof"], meta["ctrl"], meta["level"],
                (", SNR %.0f dB" % snr) if snr is not None else ""))


def _ask_console(try_no, tries, name):
    """CLI: the code is typed from the device screen (it is never printed here)."""
    try:
        return input("Type the 6-digit code shown on the device (try %d of %d, empty = cancel): "
                     % (try_no + 1, tries)).strip() or None
    except (EOFError, KeyboardInterrupt):
        return None
