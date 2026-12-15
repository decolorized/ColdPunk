"""Sound transport for mwlink (0.3.38): the link protocol 3 over the CPA1
sound link, tools/docs/audio_link.md.

The PC is the initiator (§7.1): open the wallet on the device, choose
"Обмен звуком" there (the device only listens and shows a 6-digit code).

Handshake v2 (firmware 0.3.40+, audio_link.md v5.0 §10.2): the PC calls
quietly and raises the volume until the device answers (§8.4), then the user
TYPES the code from the device screen here. The DEVICE checks the code (PAKE):
the code never goes over the sound in any form, nothing is pressed on the
device. A wrong code: the PC sends ABORT 9, the device shows a NEW code, the
user types again (3 tries; the device stops answering after 3 failures).

The call (v6.0, firmware 0.3.42+, §6.7/§7.1) starts with "R2-D2" CALL
bursts: 16-tone FSK at ~45 bit/s (2.2 s each), quiet first (-36 dBFS) and
+6 dB per try (up to 7 tries). The device ANSWERs at the same level; then the
user types the code and the v2 handshake starts at that level and at the
slowest profile A0/C0; during the session the profile moves by one step at a
time (up while the bursts come through clean, down on losses).

No ANSWER after 7 CALLs (firmware 0.3.38..0.3.41): a v1 HELLO as a probe:
firmware 0.3.40+ answers it with ABORT 3 (no try spent) and the v2 handshake
follows; firmware 0.3.38/0.3.39 goes on
with handshake v1: the device shows the code after the key exchange, the user types it here (3 tries; compared here), then presses
"Совпадает" on the device (a wrong code 3 times or "cancel": ABORT 2, or a
sealed CLOSE if the device had already confirmed).

Pairing (0.3.41, optional, §10.8): after a session with the code this side
offers the device to remember this PC (pairing.py keeps the keys); when the
user ticks "Запомнить этот ПК" on the device, the next calls need no code:
after the v1 probe the PC sends a paired HELLO, both sides prove their static
keys. A device that forgot this PC answers ABORT 10 and keeps listening, so
the code follows in the same call; a device that does not prove the key kept
for it is refused (no fallback).

From then on every protocol-3 message (PING, INFO, PUT, GET, REQ, LOG ...)
travels sealed (ChaCha20-Poly1305) inside CPA1 bursts, so Wallet / Exchange
of mwlink.py work as over USB, only slower.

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

from cpa1_ref import FS, CHIRP_UP_LEN, record, R_ANSWER, R_BURST_LEN  # noqa: E402
from cpa1_rx import find_bursts, receive, r_receive    # noqa: E402
from cpa1_proto import (Endpoint, Session, max_level_dbfs,  # noqa: E402
                        IN_CLOSE, REC_ABORT, MAX_VOL_DEFAULT_PCT, FEAT_PAIR, R_TRIES)

REPLY_WAIT_S = 2.0      # §7.3 T_REPLY 1.5 s + sound card latency
MAX_BURST_S = 11.0      # 8 s of data + header, chirps, ctrl
# 2026-12-14 diagnostics: MWLINK_AUDIO_DUMP=<folder> saves what the PC heard
# after each of its bursts as cpa1_pc_N.wav (48 kHz mono 16 bit, at most
# DUMP_MAX files); the status line always shows the loudest 0.1 s heard.
DUMP_MAX = 20
IDLE_POLL_S = 2.0       # nothing to move: one empty burst every 2 s
HANDSHAKE_S = 180.0     # quiet start + T_SAS (120 s) for the user
CODE_TRIES = 3          # §10.4: typos allowed when the code is typed on the PC
CLOSE_TURNS = 4         # turns spent delivering our ABORT / CLOSE before giving up
ABORT_NAMES = {1: "commitment mismatch", 2: "the user said the code does not match",
               3: "protocol version", 4: "the screen was closed on the device",
               5: "timeout", 6: "crypto / counter error", 7: "bad record or order",
               9: "wrong code", 10: "pairing not accepted"}
PAIR_FAIL = ("the device did NOT prove the pairing key kept for it: this is not the paired device "
             "(or it was reset). If you reset the device, forget the pairing on this PC "
             "(mwlink --forget-pairing) and connect with the code")
WRONG_3 = "the code was typed wrong %d times - this may be a different device" % CODE_TRIES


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
    on_code(event, tries_left)  "ok" (v2: the device checked the code), "ok_press" (v1: right,
                     press "Совпадает" on the device), "wrong", "format" (not 6 digits)
    on_status(text)  short state lines (volume, profile, progress), optional
    max_volume_pct   upper limit of the PC speaker (§8.3), default 70 %
    io               SoundDeviceIO or a test stand-in (tests: SimAudioIO)
    pairing          pairing.PairStore or None (0.3.41): a paired device needs no code;
                     after a code session the device is offered to remember this PC
    """
    name = "audio"

    def __init__(self, timeout=120.0, ask_code=None, on_code=None, on_status=None,
                 max_volume_pct=None, io=None, input=None, output=None, handshake_s=HANDSHAKE_S,
                 pairing=None):
        LinkError, _, _ = _link_errors()
        self.timeout = max(float(timeout), 120.0)   # a PUT of 20 KB takes 15..60 s
        self.port = "audio"
        self._ask = ask_code or _ask_console
        self._on_code = on_code
        self._code = None            # None: not asked yet; "asking"; "ok"; or the failure text
        self.on_status = on_status
        self.io = io if io is not None else SoundDeviceIO(input, output)
        self._max_level = max_level_dbfs(max_volume_pct or MAX_VOL_DEFAULT_PCT)
        self._cv = threading.Condition()
        self._thread = None
        self.hs = 2
        self.turns = 0
        self.pairing = pairing
        self.paired = False          # this session: no code, the pairing keys
        self._offered = False
        self._pair_saved = False
        try:
            self._open(handshake_s)
        except LinkError:
            self._close_io()
            raise

    def _open(self, handshake_s):
        """v6.0: "R2-D2" CALLs first (§7.1). An ANSWER (firmware 0.3.42+): the
        v2 handshake at the level the device heard. No ANSWER: the old way,
        a v1 HELLO as a probe: firmware 0.3.38/0.3.39 goes on with the v1
        handshake in the same call; 0.3.40/0.3.41 answer ABORT 3 at once (no
        try spent, no message on the device) and then the code is typed and
        the v2 handshake runs (§10.2)."""
        LinkError, _, _ = _link_errors()
        self._new_link()
        level = self._call()
        if level is None:
            self._status("sound: no answer to the call - trying the older firmware handshake")
            self.hs = 1
            out = self._attempt(Session("pc", self._new_link(), name=b"mwlink", hs=1), handshake_s)
            if out == "ok":
                return                           # old firmware, v1 session confirmed
            if out != "new":
                raise LinkError("sound link: %s" % out)
            level = self.ep.level                # the device heard us at this level
        self.hs = 2
        if self._paired_first(handshake_s, level):
            return
        level = self.ep.level                    # a paired try may have raised it
        self._code_loop(handshake_s, level)

    def _code_loop(self, handshake_s, level):
        """v2: the code typed here, checked by the device; 3 tries."""
        LinkError, _, _ = _link_errors()
        wrong = 0
        while True:
            code = self._ask6(wrong)
            if code is None:
                self._status("sound: cancelled")
                raise LinkError("sound link: cancelled")
            self._status("sound: checking the code with the device...")
            out = self._attempt(Session("pc", self._new_link(level), name=b"mwlink", code=code),
                                handshake_s)
            if out == "ok":
                self._notify_code("ok", CODE_TRIES - wrong)
                self._offer()
                return
            if out == "wrong":
                wrong += 1
                self._notify_code("wrong", CODE_TRIES - wrong)
                if wrong >= CODE_TRIES:
                    raise LinkError("sound link: " + WRONG_3)
                level = self.ep.level
                continue
            raise LinkError("sound link: %s" % out)

    def _call(self):
        """§7.1 v6.0: CALL try 0..R_TRIES-1 (-36 dBFS, +6 dB per try, up to
        the pre-confirm cap). Returns the level the device answered, or None."""
        ep, io = self.ep, self.io
        for k in range(R_TRIES):
            x, lv = ep.call_burst(k)
            self._status("sound: calling the device (R2-D2), try %d of %d, %.0f dBFS"
                         % (k + 1, R_TRIES, lv))
            p0 = io.position()
            io.play(x)
            r = self._listen_r(p0 + max(0, len(x) - int(0.3 * FS)))
            if r is not None and r.get("ok") and r["type"] == R_ANSWER and \
                    r["link_id"] == ep.link_id:
                self._status("sound: the device answered the call (heard at %.0f dBFS, "
                             "SNR here %.0f dB)" % (lv, r.get("snr", 0.0)))
                return lv
            heard = getattr(self, "_heard", None)
            if r is not None or heard is not None:
                self._status("sound: call %d: %s%s" % (
                    k + 1, "no answer" if r is None else "heard, not decoded",
                    (", heard max %.0f dBFS" % heard) if heard is not None else ""))
        return None

    def _listen_r(self, since):
        """The ANSWER to a CALL: None when no chirp within REPLY_WAIT_S."""
        io = self.io
        t0 = io.now()
        start = None
        r = None
        self._heard = None
        while True:
            io.sleep(0.1)
            buf = io.capture(since)
            if start is None:
                st = find_bursts(buf) if len(buf) > CHIRP_UP_LEN else []
                if st:
                    start = st[0]
                elif io.now() - t0 > REPLY_WAIT_S:
                    break
                continue
            if len(buf) >= start + R_BURST_LEN + 300 or \
                    io.now() - t0 > REPLY_WAIT_S + R_BURST_LEN / FS + 1.0:
                r = r_receive(buf, start)
                break
        try:
            self._heard_stats(io.capture(since))
        except Exception:
            pass
        return r

    def _paired_first(self, handshake_s, level):
        """0.3.41: a paired device without the code. True = connected."""
        LinkError, _, _ = _link_errors()
        if not self.pairing:
            return False
        try:
            cands = self.pairing.candidates("audio")
            key = self.pairing.key(create=False) if cands else None
        except Exception as e:      # a locked file (another PC / user): the code as usual
            self._status("sound: pairing not used: %s" % e)
            cands, key = [], None
        if not cands or not key:
            return False
        self._status("sound: checking the pairing with the device...")
        sess = Session("pc", self._new_link(level), name=b"mwlink",
                       pair=dict(priv=key[0], pub=key[1], devs=cands))
        out = self._attempt(sess, handshake_s)
        if out == "ok":
            self.paired = True
            self._status("sound: connected to the paired device (no code)")
            return True
        if out == "unpaired":
            self._status("sound: the device does not know this PC any more; type the code")
            return False
        if out == "pairfail":
            raise LinkError("sound link: " + PAIR_FAIL)
        raise LinkError("sound link: %s" % out)

    def _offer(self):
        """After a code session with a device that pairs: "remember this PC"."""
        s = self.ep.session
        if not self.pairing or not (s.features & FEAT_PAIR):
            return
        try:
            from pairing import pc_name
            key = self.pairing.key()
            name = pc_name()
        except Exception as e:
            self._status("sound: pairing store not usable (%s)" % e)
            return
        with self._cv:
            if s.state == "confirmed":
                s.offer_pair(key[1], name)
                self.ep._flush_session()
                self._offered = True
                self._cv.notify_all()

    def _take_paired(self, s):
        """Called under _cv after each turn: the user ticked the box on the device."""
        if not self._offered or self._pair_saved or not s.paired_reply:
            return
        self._pair_saved = True
        try:
            self.pairing.remember("audio", s.paired_reply)
            self._status("sound: the device remembered this PC - next time no code")
        except Exception as e:
            self._status("sound: could not save the pairing: %s" % e)

    def _new_link(self, level=None):
        self.ep = Endpoint("pc")
        self.ep.max_level = self._max_level
        if level is not None:
            self.ep.level = level
        return self.ep.link_id

    def _ask6(self, try_no):
        """v2: six digits from the device screen, BEFORE anything is sent."""
        while True:
            try:
                got = self._ask(try_no, CODE_TRIES, "")
            except Exception:
                got = None
            if got is None:
                return None
            code = "".join(ch for ch in got if ch.isdigit())
            if len(code) == 6:
                return code
            self._notify_code("format", CODE_TRIES - try_no)

    def _status(self, text):
        if self.on_status:
            try:
                self.on_status(text)
            except Exception:
                pass

    def _attempt(self, session, handshake_s):
        """One session with the device: "ok", "new" (v1 probe answered with
        ABORT 3: firmware 0.3.40+), "wrong" (v2: the code did not fit) or the
        failure text."""
        self.ep.session = session
        self.ep._flush_session()
        self._outq = deque()
        self._inq = deque()
        self._stop = False
        self._awaiting = 0           # messages sent, answers not yet back
        self._error = None
        self._last_prog = None
        self._closing = False
        self._close_turns = 0
        self._close_sealed = False
        self._code = "ok" if session.hs == 2 else None   # v1: None, "asking", "ok" or the failure
        self._thread = threading.Thread(target=self._run, name="cpa1", daemon=True)
        self._thread.start()
        deadline = self.io.now() + handshake_s
        with self._cv:
            while True:
                st = self.ep.session.state
                if st == "confirmed" and self._code == "ok":
                    return "ok"
                if session.hs == 1 and st == "aborted" and session.abort_reason == 3 and \
                        self._code is None:
                    self._finish_attempt()
                    return "new"
                if session.hs == 1 and self._code not in (None, "asking", "ok"):
                    why = self._code
                    self._end_handshake()
                    return why
                if st in ("aborted", "closed") and session.paired_try:
                    if session.pair_fail:
                        self._finish_attempt()     # the ABORT 10 goes out first
                        return "pairfail"
                    if session.abort_reason in (3, 10) and st == "aborted":
                        self._finish_attempt()
                        return "unpaired"          # 0.3.40 / forgotten: the code follows
                if st in ("aborted", "closed") and session.hs == 2:
                    r = session.abort_reason
                    if session.wrong_code or r == 9:
                        self._finish_attempt()     # the ABORT 9 goes out first
                        return "wrong"
                if self._error or st in ("aborted", "closed"):
                    why = self._error or ABORT_NAMES.get(self.ep.session.abort_reason,
                                                         "session %s" % st)
                    self._finish_attempt()
                    return why
                if self.io.now() > deadline:
                    self._finish_attempt()
                    return ("no answer from the device (is 'Обмен звуком' open on it, the "
                            "volume up, the device next to the PC?)")
                self._cv.wait(0.2)

    def _finish_attempt(self):
        """Called under _cv: let the loop deliver what is queued (ABORT 9) and stop it."""
        t_end = time.monotonic() + MAX_BURST_S * 2
        while self._thread.is_alive() and time.monotonic() < t_end:
            self._cv.wait(0.1)
        self._stop = True
        self._cv.notify_all()
        th = self._thread
        self._cv.release()
        try:
            if th is not threading.current_thread():
                th.join(timeout=MAX_BURST_S + 5)
        finally:
            self._cv.acquire()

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
                self._notify_code("ok_press", CODE_TRIES - wrong)
                break
            wrong += 1
            self._notify_code("wrong", CODE_TRIES - wrong)
        if result is None:
            result = WRONG_3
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
        self._stop = True
        self._cv.notify_all()
        th = self._thread
        self._cv.release()
        try:
            if th is not threading.current_thread():
                th.join(timeout=MAX_BURST_S + 5)
        finally:
            self._cv.acquire()

    def _seal_close_if_confirmed(self):
        s = self.ep.session
        if s.state == "confirmed" and not getattr(self, "_close_sealed", False):
            s.seal(bytes([IN_CLOSE, 2]))
            self._close_sealed = True

    # ---- mwlink transport interface
    def describe(self):
        d = self.io.describe() if hasattr(self.io, "describe") else "sound"
        return d + (" (paired, no code)" if self.paired else "")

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
        if self._thread is not None and threading.current_thread() is not self._thread:
            self._thread.join(timeout=MAX_BURST_S + 5)
        self._close_io()

    def _close_io(self):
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
                s = self.ep.session
                if st == "aborted" and (s.wrong_code or s.pair_fail) and self.ep.tx.has_data() and \
                        self._close_turns < CLOSE_TURNS:
                    self._close_turns += 1      # v2: carry ABORT 9 so the device shows a new code
                    continue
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
            self._take_paired(s)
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
        self._heard = None
        r = self._listen_inner(since)
        try:
            self._heard_stats(self.io.capture(since))
        except Exception:
            pass
        return r

    def _heard_stats(self, buf):
        """Loudest 0.1 s of the listen window (dBFS) + optional WAV dump."""
        buf = np.asarray(buf, np.float32)
        n = int(0.1 * FS)
        if len(buf) >= n:
            k = len(buf) // n
            e = np.mean(buf[:k * n].reshape(k, n) ** 2, axis=1)
            self._heard = 10.0 * np.log10(float(np.max(e)) + 1e-12)
        d = os.environ.get("MWLINK_AUDIO_DUMP")
        cnt = getattr(self, "_dumps", 0)
        if d and cnt < DUMP_MAX and len(buf):
            import wave
            os.makedirs(d, exist_ok=True)
            pcm = (np.clip(buf, -1.0, 1.0) * 32767.0).astype("<i2").tobytes()
            path = os.path.join(d, "cpa1_pc_%d.wav" % cnt)
            with wave.open(path, "wb") as w:
                w.setnchannels(1)
                w.setsampwidth(2)
                w.setframerate(FS)
                w.writeframes(pcm)
            self._dumps = cnt + 1

    def _listen_inner(self, since):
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
            what = "answer" if ok else ("no answer" if r is None else
                                        "heard, not decoded" if not r.get("ok") else "not accepted")
            heard = getattr(self, "_heard", None)
            self.on_status("sound: %s, A%d/C%d, %.0f dBFS%s%s" % (
                what, meta["prof"], meta["ctrl"], meta["level"],
                (", SNR %.0f dB" % snr) if snr is not None else "",
                (", heard max %.0f dBFS" % heard) if heard is not None else ""))


def _ask_console(try_no, tries, name):
    """CLI: the code is typed from the device screen (it is never printed here)."""
    try:
        return input("Type the 6-digit code shown on the device (try %d of %d, empty = cancel): "
                     % (try_no + 1, tries)).strip() or None
    except (EOFError, KeyboardInterrupt):
        return None
