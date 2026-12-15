"""Sound stand-in for AudioTransport tests: a virtual sound card whose
"room" holds the reference device of tools/audio_link (Endpoint "dev" +
Session + DeviceApp, protocol 3) behind the channel model. Time is virtual:
sleep() advances the clock, so a whole session runs in seconds of CPU.

SimAudioIO(user="yes"|"no"|"never", chan="near"|"touch"|"silent", hs=2|1)
hs=2 (0.3.40): the device shows `io.code` and checks it itself (user unused).
hs=1 (0.3.38/0.3.39): the old device; `user` answers "Совпадает" / "Не совпадает".
call=False: firmware before 0.3.42 (no answer to the "R2-D2" CALL; hs=1 implies it).
pair=True (0.3.41): the device takes PAIR_OFFER and paired HELLOs; tick=True: the
user ticks "Запомнить этот ПК" as soon as the offer is on the screen.
"""
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.normpath(os.path.join(HERE, "..", "..", "..", "audio_link"))
if REF not in sys.path:
    sys.path.insert(0, REF)

from cpa1_ref import FS                      # noqa: E402
from cpa1_proto import Endpoint, DeviceApp   # noqa: E402
from cpa1_rx import find_bursts, receive, r_receive  # noqa: E402
from sim import Chan                         # noqa: E402

TURN_S = 0.15


class SimAudioIO:
    def __init__(self, user="yes", chan="near", seed=3, user_turns=2, hs=2, pair=False, tick=False,
                 call=True):
        R = lambda s: np.random.default_rng(s)
        geo = {"near": (0.3, 15), "touch": (0.3, 25)}.get(chan, (0.3, 15))
        self.silent = chan == "silent"
        self.pd = Chan(R(seed), geo, 150, 0, -50)
        self.dp = Chan(R(seed + 9), geo, -150, 0, -50)
        self.dev = Endpoint("dev", link_id=0, rng=R(seed + 1))
        self.dev.hs = hs
        if pair:
            self.dev.pairs = {"dev_priv": None, "pcs": {}}
        self.tick = tick
        self.call = call and hs == 2
        self.calls = 0                         # CALLs the device answered
        self.offers = []
        self.codes = [self.dev.code]
        self.dev.on_new_code = self.codes.append
        self.app = DeviceApp()
        self.user, self.user_turns, self._wait = user, user_turns, 0
        self.t = 0.0
        self.cap = np.zeros(0, np.float32)    # everything the PC microphone heard
        self.base = 0
        self.played = 0
        self.closed = False

    def describe(self):
        return "sound (simulated)"

    @property
    def code(self):
        """What the device screen shows now (v2)."""
        return self.dev.code

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s
        self._grow(int(s * FS))

    def _grow(self, n):
        self.cap = np.concatenate([self.cap, np.zeros(n, np.float32)])

    def position(self):
        return self.base + len(self.cap)

    def capture(self, since):
        start = since - self.base
        if start > 0:
            self.cap = self.cap[start:]
            self.base = since
        return self.cap.copy()

    def play(self, x):
        self.played += 1
        self.t += len(x) / FS
        self._grow(len(x))                    # (own burst: not modelled at the mic)
        if self.silent:
            return
        y, _ = self.pd(np.asarray(x, float))
        st = find_bursts(y)
        r = receive(y, st[0], self.dev.rx_masks) if st else {"ok": False}
        if not r.get("ok") and st and self.call:
            # as the firmware: not an OFDM header -> maybe a CALL (§7.1)
            ans = self.dev.on_call(r_receive(y, st[0]), self.t)
            if ans is not None:
                self.calls += 1
                self._answer(ans)
            return
        if not self.dev.on_burst(r):
            return
        s = self.dev.session
        if s and s.state == "wait_user" and self.user != "never":
            self._wait += 1
            if self._wait >= self.user_turns:
                s.user_answer(self.user == "yes")
        if s and s.state == "confirmed" and s.offer and s.offer not in self.offers:
            self.offers.append(s.offer)
            if self.tick:
                import pair as pk
                pr = self.dev.pairs
                if pr["dev_priv"] is None:
                    pr["dev_priv"] = os.urandom(32)
                pr["pcs"][pk.pc_id(s.offer[0])] = s.offer
                s.accept_pair(pk.pub(pr["dev_priv"]))
        if s and s.state == "confirmed":
            for m in s.links_in:
                for resp in self.app.handle(m):
                    s.send_link(resp)
            s.links_in.clear()
            for lg in self.app.tick():
                s.send_link(lg)
        self.dev.busy = self.app.state == 3 or (s is not None and s.state == "wait_user")
        self.dev._flush_session()
        x2, _ = self.dev.build()
        self._answer(x2)

    def _answer(self, x2):
        y2, _ = self.dp(x2)
        gap = np.zeros(int(TURN_S * FS), np.float32)
        self.cap = np.concatenate([self.cap, gap, np.asarray(y2, np.float32),
                                   np.zeros(int(0.05 * FS), np.float32)])

    def close(self):
        self.closed = True
