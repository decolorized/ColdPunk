#!/usr/bin/env python3
# CPA1 adaptation tests: quiet start of every handshake with a volume ramp,
# speed next to the PC (64-QAM), the device moved away after "sign".
# Runs the full modem + channel model end to end; ~1 min.
import sys, os, struct, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from cpa1_ref import burst_header
from cpa1_proto import Endpoint, V_START, V_STEP, V_MAX_PRE
import sim

def ack(ack_seq, rec=2, vol=0, heard_bad=0):
    a = struct.pack("<HHQbBBBBBB", ack_seq, 0, 0, -20, 0, 60, 60, rec, 60, 0) + b"\xff" * 20
    return a + struct.pack("<bBbH", vol, heard_bad, -60, 0) + bytes(8)

class TestQuietStart(unittest.TestCase):
    def test_pc_ramp(self):
        pc = Endpoint("pc", rng=np.random.default_rng(1))
        self.assertEqual(pc.level, V_START)
        levels = []
        for _ in range(7):
            pc.build(); pc.on_timeout(); levels.append(pc.level)
        self.assertEqual(levels[:4], [V_START + V_STEP * i for i in range(1, 5)])
        self.assertEqual(max(levels), V_MAX_PRE)               # never louder than -12 dBFS before the session
        self.assertLess(pc.data_prof, 2)                       # profiles drop only once the volume is at its limit

    def test_handshake_starts_slowest(self):
        # v6.0 (owner 2026-12-15): every connection starts at A0/C0; timeouts
        # before the code only raise the volume (the old ladder A2/C1 -> A1/C1
        # -> A0/C0 starts at its bottom rung now).
        pc = Endpoint("pc", rng=np.random.default_rng(1))
        self.assertEqual((pc.data_prof, pc.ctrl_prof), (0, 0))
        seen = []
        for _ in range(7):
            pc.build(); pc.on_timeout(); seen.append((pc.level, pc.data_prof, pc.ctrl_prof))
        self.assertEqual(seen[3], (V_MAX_PRE, 0, 0))
        self.assertEqual(seen[6], (V_MAX_PRE, 0, 0))

    def test_heard_bad_handshake(self):
        # Before the code "heard, not decoded" = louder up to -12 (no getting
        # stuck at -15), profiles stay at the bottom.
        for role in ("pc", "dev"):
            e = Endpoint(role, link_id=5, rng=np.random.default_rng(1))
            h = burst_header(1 if role == "pc" else 0, 0, 0, 0, 0, 5, 0, 0)
            e.level = -15.0
            seen = []
            for _ in range(3):
                e.build(); e.on_ack(ack((e.seq - 1) & 0xFFFF, rec=2, heard_bad=1), h)
                seen.append((e.level, e.data_prof, e.ctrl_prof))
            self.assertEqual(seen, [(V_MAX_PRE, 0, 0)] * 3, role)
            e.build(); e.on_ack(ack((e.seq - 1) & 0xFFFF, rec=3), h)   # a clean ACK does not undo the ladder before the code
            self.assertEqual((e.data_prof, e.ctrl_prof), (0, 0))

    def test_smooth_steps(self):
        # §8.1 v6.0: the sender moves one profile per ACK, whatever the recommendation says.
        e = Endpoint("pc", link_id=5, rng=np.random.default_rng(1))
        h = burst_header(1, 0, 0, 0, 0, 5, 0, 0)
        seen = []
        for _ in range(5):
            e.build(); e.on_ack(ack((e.seq - 1) & 0xFFFF, rec=9), h); seen.append(e.data_prof)
        self.assertEqual(seen, [1, 2, 3, 3, 3])                 # up by one, capped at A3 before the code
        for _ in range(3):
            e.build(); e.on_ack(ack((e.seq - 1) & 0xFFFF, rec=0), h); seen.append(e.data_prof)
        self.assertEqual(seen[5:], [2, 1, 0])                  # down by one

    def test_max_volume_setting(self):
        from cpa1_proto import max_level_dbfs
        self.assertEqual(max_level_dbfs(70), -9.0)
        self.assertEqual(max_level_dbfs(100), -5.9)
        self.assertEqual(max_level_dbfs(10), -25.9)

    def test_profiles_kept_while_ramping(self):
        pc = Endpoint("pc", rng=np.random.default_rng(1))
        for _ in range(3): pc.build(); pc.on_timeout()
        self.assertEqual((pc.data_prof, pc.ctrl_prof), (0, 0))

    def test_device_louder_when_not_heard(self):
        dev = Endpoint("dev", link_id=5, rng=np.random.default_rng(2))
        h = burst_header(0, 2, 1, 0, 0, 5, 0, 0)
        dev.build()                                            # seq 0 sent
        dev.on_ack(ack(0xFFFF), h)                             # PC did not hear it
        self.assertEqual(dev.level, V_START + V_STEP)
        dev.build()                                            # seq 1 sent
        dev.on_ack(ack(1), h)                                  # heard now: stays
        self.assertEqual(dev.level, V_START + V_STEP)

    def test_new_link_starts_quiet(self):
        r = sim.run("q", *sim.scenarios(11)["near_quiet"], [("INFO",)])
        self.assertTrue(r["ok"])
        self.assertEqual(r["hist"][0]["pc_lvl"], V_START)
        self.assertEqual(r["first_heard"]["pc_level"], V_START)

class TestCall(unittest.TestCase):
    """§6.7 / §7.1 v6.0: the "R2-D2" call before the first OFDM burst."""
    def test_frame_roundtrip_room(self):
        from cpa1_ref import r_frame, make_r_burst, R_CALL
        from cpa1_rx import find_bursts, r_receive
        import channel as ch
        rng = np.random.default_rng(4)
        for k in range(3):
            f = r_frame(R_CALL, 0x1234 + k, k, -30, 1)
            x = np.concatenate([np.zeros(3000), make_r_burst(f, 0.1) / 32768, np.zeros(3000)])
            x = ch.clock(ch.convolve(ch.speaker_mic(x), ch.room_ir(rng, 0.3, 6)), 150)
            x = ch.add_noise(x, ch.level_rms(x[3000:-3000]), rng)        # 0 dB
            r = r_receive(x, find_bursts(x)[0])
            self.assertTrue(r["ok"]); self.assertEqual(r["frame"], f)

    def test_r_beats_a0_in_noise(self):
        from cpa1_ref import r_frame, make_r_burst, R_CALL
        from cpa1_rx import find_bursts, r_receive, receive
        import channel as ch, test_phy
        rng = np.random.default_rng(5)
        r_ok = a_ok = 0
        for k in range(4):
            f = r_frame(R_CALL, 77 + k, 0, -24, 1)
            x = np.concatenate([np.zeros(3500), make_r_burst(f, 0.25) / 32768, np.zeros(6000)])
            y = test_phy.noisy(x, -6, rng); st = find_bursts(y)
            r_ok += bool(st) and r_receive(y, st[0]).get("ok", False)
            x, _ = test_phy.burst(0, 0, 0, rng)
            y = test_phy.noisy(x, -6, rng); st = find_bursts(y)
            a_ok += bool(st) and bool(receive(y, st[0]).get("ok"))
        self.assertEqual(r_ok, 4); self.assertEqual(a_ok, 0)

    def test_answer_level_and_hint(self):
        from cpa1_rx import find_bursts, r_receive
        from cpa1_proto import r_level
        pc = Endpoint("pc", rng=np.random.default_rng(1)); dev = Endpoint("dev", link_id=0, rng=np.random.default_rng(2))
        x, lv = pc.call_burst(2)
        self.assertEqual(lv, V_START + 2 * V_STEP)
        y = np.concatenate([np.zeros(2000), x, np.zeros(3000)])
        r = r_receive(y, find_bursts(y)[0])
        ans = dev.on_call(r)
        self.assertIsNotNone(ans)
        y2 = np.concatenate([np.zeros(2000), ans, np.zeros(3000)])
        a = r_receive(y2, find_bursts(y2)[0])
        self.assertTrue(a["ok"]); self.assertEqual(a["link_id"], pc.link_id); self.assertEqual(a["level"], r_level(2))
        # the first OFDM answer of that link starts at the ANSWER's level, not at -36
        xb, _ = pc.build()
        from cpa1_rx import receive
        yb = np.concatenate([np.zeros(2000), xb, np.zeros(5000)])
        dev.on_burst(receive(yb, find_bursts(yb)[0]))
        self.assertEqual(dev.level, r_level(2))
        self.assertEqual((dev.data_prof, dev.ctrl_prof), (0, 0))

    def test_old_firmware_fallback(self):
        # a device that does not answer CALLs (0.3.38-0.3.41): after R_TRIES the PC sends HELLO as before
        a, b = sim.scenarios(11)["near_quiet"]
        orig = Endpoint.on_call
        Endpoint.on_call = lambda self, r, t=0.0: None
        try:
            r = sim.run("old", a, b, [("INFO",)])
        finally:
            Endpoint.on_call = orig
        self.assertTrue(r["ok"]); self.assertEqual(r["stats"]["calls"], 7)

class TestCloseAndMoved(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        a, b = sim.scenarios(11)["touch_quiet"]
        cls.touch = sim.run("touch", a, b, sim.OPS)
        a, b = sim.scenarios(11)["touch_quiet"]
        R = np.random.default_rng
        sw = (3, sim.Chan(R(21), (0.3, 6), 150, -3, -48), sim.Chan(R(29), (0.3, 6), -150, -3, -48))
        cls.moved = sim.run("moved", a, b, sim.OPS, switch=sw)

    def test_touch_reaches_64qam(self):
        r = self.touch
        self.assertTrue(r["ok"])
        self.assertGreaterEqual(max(h["pc_prof"] for h in r["hist"]), 8)
        d = dict(r["results"])
        self.assertLess(d["PUT"] - d["CLEAR"], 17.0)          # 20 KB, ramp included
        profs = [h["pc_prof"] for h in r["hist"]]
        self.assertEqual(profs[0], 0)                           # v6.0: starts at A0
        self.assertTrue(all(abs(b - a) <= 1 for a, b in zip(profs, profs[1:])))   # and moves one step at a time

    def test_moved_after_sign(self):
        r = self.moved
        self.assertTrue(r["ok"]); self.assertEqual(r["stats"]["timeouts"], 0)
        after = [h for h in r["hist"] if h["t"] > r["stats"]["moved_at"] + 12]
        self.assertTrue(after and max(h["dev_prof"] for h in after) <= 5)
        profs = [h["dev_prof"] for h in r["hist"]]
        self.assertTrue(all(abs(b - a) <= 1 for a, b in zip(profs, profs[1:])))   # smooth down too
        self.assertEqual(r["files"]["file3"], 10011)

class TestProgress(unittest.TestCase):
    """§9.1: "X КБ из Y КБ" - Y known from the first block, X only grows."""
    @classmethod
    def setUpClass(cls):
        a, b = sim.scenarios(11)["touch_quiet"]
        R = np.random.default_rng
        sw = (3, sim.Chan(R(21), (0.3, 6), 150, -3, -48), sim.Chan(R(29), (0.3, 6), -150, -3, -48))
        cls.r = sim.run("prog", a, b, sim.OPS, switch=sw)

    def _series(self, col):
        return [p[col] for p in self.r["progress"] if p[col] is not None]

    def check(self, col, size):
        s = self._series(col)
        self.assertTrue(s, "no progress shown")
        self.assertTrue(all(tot == size for _, tot in s))
        done = [d for d, _ in s]
        self.assertEqual(done, sorted(done))
        self.assertTrue(all(0 <= d < size for d in done))

    def test_put_pc_sent(self): self.check(1, len(sim.UNSIGNED))          # PC: confirmed bytes of the PUT
    def test_put_device_received(self): self.check(2, len(sim.UNSIGNED))  # device screen
    def test_get_pc_received(self): self.check(4, 10011)                  # signed tx back over the slower channel
    def test_small_messages_hidden(self):
        self.assertTrue(all(tot >= 1024 for p in self.r["progress"] for x in p[1:] if x for _, tot in [x]))

if __name__ == "__main__":
    unittest.main(verbosity=2)
