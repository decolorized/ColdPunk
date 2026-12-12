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

    def test_handshake_ladder(self):
        # §8.4 step 3: at V_MAX_PRE every further timeout = one rung: A1/C1, then A0/C0.
        pc = Endpoint("pc", rng=np.random.default_rng(1))
        seen = []
        for _ in range(7):
            pc.build(); pc.on_timeout(); seen.append((pc.level, pc.data_prof, pc.ctrl_prof))
        self.assertEqual(seen[3], (V_MAX_PRE, 2, 1))           # -12 reached, profiles untouched
        self.assertEqual(seen[4], (V_MAX_PRE, 1, 1))           # A1/C1
        self.assertEqual(seen[5], (V_MAX_PRE, 0, 0))           # A0/C0
        self.assertEqual(seen[6], (V_MAX_PRE, 0, 0))

    def test_heard_bad_handshake_ladder(self):
        # Review 2026-12-12 #2: before the code, "heard, not decoded" used to
        # drop A2/C1 to A0/C0 at once, and at -15 dBFS the volume got stuck
        # (-15 + 6 > -12). Now: louder up to -12 first, then one rung per ACK.
        for role in ("pc", "dev"):
            e = Endpoint(role, link_id=5, rng=np.random.default_rng(1))
            h = burst_header(1 if role == "pc" else 0, 2, 1, 0, 0, 5, 0, 0)
            e.level = -15.0
            seen = []
            for _ in range(4):
                e.build(); e.on_ack(ack((e.seq - 1) & 0xFFFF, rec=2, heard_bad=1), h)
                seen.append((e.level, e.data_prof, e.ctrl_prof))
            self.assertEqual(seen, [(V_MAX_PRE, 2, 1), (V_MAX_PRE, 1, 1), (V_MAX_PRE, 0, 0), (V_MAX_PRE, 0, 0)], role)
            e.build(); e.on_ack(ack((e.seq - 1) & 0xFFFF, rec=3), h)   # a clean ACK does not undo the ladder before the code
            self.assertEqual((e.data_prof, e.ctrl_prof), (0, 0))

    def test_max_volume_setting(self):
        from cpa1_proto import max_level_dbfs
        self.assertEqual(max_level_dbfs(70), -9.0)
        self.assertEqual(max_level_dbfs(100), -5.9)
        self.assertEqual(max_level_dbfs(10), -25.9)

    def test_profiles_kept_while_ramping(self):
        pc = Endpoint("pc", rng=np.random.default_rng(1))
        for _ in range(3): pc.build(); pc.on_timeout()
        self.assertEqual((pc.data_prof, pc.ctrl_prof), (2, 1))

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

    def test_moved_after_sign(self):
        r = self.moved
        self.assertTrue(r["ok"]); self.assertEqual(r["stats"]["timeouts"], 0)
        after = [h for h in r["hist"] if h["t"] > r["stats"]["moved_at"] + 12]
        self.assertTrue(after and max(h["dev_prof"] for h in after) <= 5)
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
