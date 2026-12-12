#!/usr/bin/env python3
# CPA1 modem regression tests: loopback of every profile, masks, clock drift,
# speaker + room, interferers, impulsive noise, clipping.  ~1-2 min.
import sys, os, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from cpa1_ref import (data_block, burst_header, ctrl_block, make_burst, crc32, crc16, rs_encode,
                      DATA_BINS, BIN_LO)
from cpa1_rx import find_bursts, receive
import channel as ch

def burst(dp, cp, n, rng, mask=None, mask_id=0):
    pls = [bytes(rng.integers(0, 256, 215, dtype=np.uint8)) for _ in range(n)]
    blocks = [data_block(100 + i, p, i) for i, p in enumerate(pls)]
    hdr = burst_header(0, dp, cp, mask_id, 1, 0x11223344, n, 0)
    x = make_burst(hdr, ctrl_block(bytes(range(52))), blocks, dp, cp, mask).astype(float) / 32768
    return np.concatenate([np.zeros(3500), x, np.zeros(6000)]), pls

def decode(y, masks=None):
    st = find_bursts(y)
    return receive(y, st[0], masks) if st else {"ok": False}

def room(x, rng, drr=15, ppm=150):
    return ch.clock(ch.convolve(ch.speaker_mic(x), ch.room_ir(rng, 0.3, drr)), ppm)

def noisy(y, snr, rng):
    s = ch.level_rms(y[3500:-6000]); return ch.add_noise(y, s / 10 ** (snr / 20), rng)

class TestVectors(unittest.TestCase):
    def test_checksums(self):
        self.assertEqual(crc32(b"123456789"), 0xCBF43926); self.assertEqual(crc16(b"123456789"), 0x29B1)
    def test_rs(self):
        self.assertEqual(rs_encode(bytes(range(223)), 32)[223:].hex(),
                         "41841183b11fdb537421939696cda70e1db5c86684af222564b89cc6069f172e")

class TestLoopback(unittest.TestCase):
    def test_all_profiles_clean(self):
        rng = np.random.default_rng(1)
        for dp in range(10):
            for cp in range(3):
                x, pls = burst(dp, cp, 2, rng)
                r = decode(x)
                self.assertTrue(r["ok"]); self.assertEqual(r["ctrl"], bytes(range(52)))
                self.assertEqual([b[2] for b in r["blocks"]], pls, (dp, cp))
                self.assertEqual([b[0] for b in r["blocks"]], [100, 101])

    def test_mask(self):
        rng = np.random.default_rng(2)
        m = bytearray(b"\xff" * 20)
        for k in range(60, 90): m[(k - BIN_LO) // 8] &= ~(1 << ((k - BIN_LO) % 8))
        x, pls = burst(5, 2, 3, rng, bytes(m), 7)
        r = decode(x, {7: bytes(m)})
        self.assertEqual([b[2] for b in r["blocks"]], pls)

    def test_corrupt_header_rejected(self):
        rng = np.random.default_rng(3)
        x, _ = burst(2, 1, 1, rng)
        st = find_bursts(x)[0]
        x[st + 4096 + 256 + 2 * 1280: st + 4096 + 256 + 10 * 1280] = rng.normal(0, 1, 8 * 1280)
        r = receive(x, st)
        self.assertFalse(r["ok"])

class TestImpairments(unittest.TestCase):
    def check(self, dp, f, snr, max_bad, n=6, seeds=3):
        bad = tot = 0
        for s in range(seeds):
            rng = np.random.default_rng(1000 + s)
            x, pls = burst(dp, 2, n, rng)
            y = noisy(f(x, rng), snr, rng)
            r = decode(y)
            tot += n; bad += (r["blocks_bad"] if r.get("ok") else n)
        self.assertLessEqual(bad / tot, max_bad, f"A{dp}: {bad}/{tot}")
        return bad / tot

    def test_clock_drift(self):
        for ppm in (-200, 200):
            self.check(6, lambda x, r: ch.clock(x, ppm), 25, 0.0)

    def test_awgn_thresholds(self):
        self.check(2, lambda x, r: x, 4, 0.05)
        self.check(4, lambda x, r: x, 9, 0.05)
        self.check(6, lambda x, r: x, 15, 0.05)

    def test_64qam_awgn(self):
        self.check(8, lambda x, r: x, 21, 0.05)
        self.check(9, lambda x, r: x, 23, 0.05)

    def test_64qam_next_to_pc(self):          # direct sound 25 dB above the room echo
        self.check(8, lambda x, r: room(x, r, drr=25), 32, 0.05)
        self.check(9, lambda x, r: room(x, r, drr=25), 34, 0.05)

    def test_near_room(self):
        self.check(6, lambda x, r: room(x, r), 30, 0.05)

    def test_mid_room_robust_profile(self):
        self.check(2, lambda x, r: room(x, r, drr=6, ppm=-200), 25, 0.1)

    def test_tone_interferer(self):
        def f(x, r):
            y = room(x, r); s = ch.level_rms(y[3500:-6000]); return ch.tone(y, 4000, s, r)
        self.check(3, f, 25, 0.1)

    def test_claps(self):
        def f(x, r):
            y = room(x, r); s = ch.level_rms(y[3500:-6000]); return ch.claps(y, 1.0, 0.08, 3 * s, r)
        self.check(2, f, 30, 0.1)

    def test_clipping(self):
        def f(x, r):
            y = room(x, r); s = ch.level_rms(y[3500:-6000]); return ch.clip(y / (2.0 * s))
        self.check(4, f, 30, 0.1)

    def test_echo_beyond_cp(self):
        self.check(4, lambda x, r: ch.echo(room(x, r), 0.012, -10), 30, 0.1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
