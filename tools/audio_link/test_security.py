#!/usr/bin/env python3
# CPA1 protocol / security tests (no audio): session, MITM, replay, tamper,
# ACK forgery, streams with loss and index wrap-around, record limits.
import sys, struct, unittest, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from cpa1_ref import record, p3_message, commit, burst_header, data_block, ctrl_block, make_burst
from cpa1_proto import (Session, Endpoint, TxStream, RxStream, parse_records, p3_parse,
                        REC_SEALED, REC_ABORT, REC_REVEAL, IN_LINK)
from cpa1_rx import find_bursts, receive

def det_rng(*chunks):
    it = iter(chunks)
    return lambda n: next(it)

def pump(a, b):
    """Move records a->b and b->a until quiet."""
    for _ in range(10):
        moved = False
        for s, d in ((a, b), (b, a)):
            while s.out:
                rec = s.out.pop(0); moved = True
                for t, body in parse_records(bytearray(rec)): d.feed(t, body)
        if not moved: return

def pair(link=0x11223344):
    pc = Session("pc", link); dev = Session("dev", link)
    pump(pc, dev)
    return pc, dev

class TestSession(unittest.TestCase):
    def test_vectors_match_spec(self):
        sk_pc = bytes(range(1, 33)); sk_dev = bytes(range(0x21, 0x41))
        n_pc = bytes(0xA0 + i for i in range(16)); n_dev = bytes(0xB0 + i for i in range(16))
        pc = Session("pc", 0x11223344, rng=det_rng(sk_pc, n_pc), name=b"mwpc1")
        dev = Session("dev", 0x11223344, rng=det_rng(sk_dev, n_dev))
        self.assertEqual(pc.out[0].hex(), "012c000000010044332211bef15d06c9bf387202aa8645ea9db196b1cb188e38e7b6f8978ba7868f1f8e7d056d77706331")
        pump(pc, dev)
        self.assertEqual(pc.sas, "891803"); self.assertEqual(dev.sas, "891803")
        dev.user_answer(True)
        self.assertEqual(dev.out[0].hex(), "101900000000000000000000008c8db2cafc1fafc3f7cae36777feb958d6")
        pump(pc, dev)
        self.assertEqual(pc.state, "confirmed")

    def test_link_after_confirm(self):
        pc, dev = pair(); self.assertEqual(dev.state, "wait_user"); self.assertEqual(pc.state, "wait_confirm")
        dev.user_answer(True); pump(pc, dev)
        pc.send_link(p3_message(1, 7, b"hi")); pump(pc, dev)
        self.assertEqual(p3_parse(dev.links_in[0]), (1, 7, b"hi"))

    def test_user_rejects(self):
        pc, dev = pair(); dev.user_answer(False); pump(pc, dev)
        self.assertEqual(dev.state, "aborted"); self.assertEqual(pc.state, "aborted"); self.assertEqual(pc.abort_reason, 2)

    def test_mitm_codes_differ(self):
        """Attacker runs one session with the PC and one with the device."""
        matches = 0
        for i in range(3000):
            pc = Session("pc", 7); m_dev = Session("dev", 7); m_pc = Session("pc", 7); dev = Session("dev", 7)
            pump(pc, m_dev); pump(m_pc, dev)
            self.assertEqual(pc.sas, m_dev.sas); self.assertEqual(dev.sas, m_pc.sas)
            matches += pc.sas == dev.sas
        self.assertLessEqual(matches, 1)          # expected 0.003

    def test_commit_binds_pc_key(self):
        """Attacker swaps the PC's REVEAL for its own key: commit check fails."""
        pc = Session("pc", 9); dev = Session("dev", 9)
        dev.feed(*parse_records(bytearray(pc.out.pop(0)))[0])        # HELLO
        hello_r = dev.out.pop(0); pc.feed(*parse_records(bytearray(hello_r))[0])
        pc.out.pop(0)                                                 # drop real REVEAL
        fake = Session("pc", 9)
        dev.feed(REC_REVEAL, fake.pk + fake.nonce)
        self.assertEqual(dev.state, "aborted"); self.assertEqual(dev.abort_reason, 1)

    def test_low_order_key_rejected(self):
        pc = Session("pc", 9); dev = Session("dev", 9)
        dev.feed(*parse_records(bytearray(pc.out.pop(0)))[0])
        zero = bytes(32); n = bytes(16)
        dev.cmt = commit(zero, n)                                     # attacker-made HELLO
        dev.feed(REC_REVEAL, zero + n)
        self.assertEqual(dev.state, "aborted"); self.assertEqual(dev.abort_reason, 6)

    def _confirmed(self):
        pc, dev = pair(); dev.user_answer(True); pump(pc, dev); return pc, dev

    def test_replay_from_old_session(self):
        pc1, dev1 = self._confirmed(); pc1.send_link(p3_message(5, 0)); old = pc1.out[0]
        pc2, dev2 = self._confirmed()
        for t, b in parse_records(bytearray(old)): dev2.feed(t, b)
        self.assertEqual(dev2.state, "closed"); self.assertEqual(dev2.links_in, [])

    def test_replay_inside_session(self):
        pc, dev = self._confirmed(); pc.send_link(p3_message(5, 0)); rec = pc.out[0]; pump(pc, dev)
        for t, b in parse_records(bytearray(rec)): dev.feed(t, b)
        self.assertEqual(dev.state, "closed"); self.assertEqual(len(dev.links_in), 1)

    def test_bit_flip(self):
        pc, dev = self._confirmed(); pc.send_link(p3_message(5, 0)); rec = bytearray(pc.out.pop())
        rec[20] ^= 1
        for t, b in parse_records(rec): dev.feed(t, b)
        self.assertEqual(dev.state, "closed")

    def test_skip_counter(self):
        pc, dev = self._confirmed(); pc.send_link(p3_message(5, 0)); pc.out.pop(); pc.send_link(p3_message(5, 0))
        pump(pc, dev); self.assertEqual(dev.state, "closed")

    def test_plaintext_after_confirm_ignored(self):
        pc, dev = self._confirmed()
        dev.feed(REC_ABORT, b"\x02"); pc.feed(REC_ABORT, b"\x02")
        self.assertEqual(dev.state, "confirmed"); self.assertEqual(pc.state, "confirmed")

    def test_sealed_before_confirm(self):
        pc, dev = pair()
        dev.feed(REC_SEALED, bytes(40))
        self.assertEqual(dev.state, "aborted"); self.assertEqual(dev.abort_reason, 7)

class TestStreams(unittest.TestCase):
    def _run(self, start_idx, loss, seed, size=60000):
        rng = np.random.default_rng(seed)
        tx, rx = TxStream(), RxStream(); tx.next_idx = start_idx; rx.ne = start_idx
        data = bytes(rng.integers(0, 256, size, dtype=np.uint8)); tx.write(data)
        rounds = 0
        while tx.has_data() and rounds < 2000:
            rounds += 1
            base = rx.ne
            blks = tx.blocks(30, base)
            order = rng.permutation(len(blks))
            for i in order:
                if rng.random() > loss: rx.put(*blks[i])
            if rng.random() > loss:                     # the ACK itself can be lost
                tx.on_ack(rx.ne, rx.bitmap())
        self.assertEqual(bytes(rx.out), data)
        return rounds

    def test_clean(self): self._run(0, 0.0, 1)
    def test_loss_30(self): self._run(0, 0.3, 2)
    def test_wraparound(self): self._run(65500, 0.2, 3)
    def test_heavy_loss(self): self._run(65530, 0.6, 4, size=20000)

class TestRecords(unittest.TestCase):
    def test_too_long(self):
        with self.assertRaises(ValueError): parse_records(bytearray(struct.pack("<BI", 0x10, 300001)))
    def test_p3_crc(self):
        m = bytearray(p3_message(1, 0, b"x")); m[21] ^= 1
        with self.assertRaises(ValueError): p3_parse(bytes(m))

class TestAck(unittest.TestCase):
    def setUp(self):
        self.pc = Endpoint("pc", link_id=5, rng=np.random.default_rng(1))
        self.dev = Endpoint("dev", link_id=5, rng=np.random.default_rng(2))
        self.pc.session, self.dev.session = pair(5)
        self.dev.session.user_answer(True); pump(self.pc.session, self.dev.session)

    def _ack(self, rec=7, vol=12, tag=None, ep=None):
        hdr = burst_header(1, 0, 2, 0, 1, 5, 0, 0)
        a = struct.pack("<HHQbBBBBBB", 0, 0, 0, -20, 0, 60, 60, rec, 60, 0) + b"\xff" * 20 + struct.pack("<bBbH", vol, 0, -60, 0)
        if tag is None: tag = os.urandom(8)
        return a + tag, hdr

    def test_forged_tag_ignored(self):
        before = (self.pc.data_prof, self.pc.level)
        a, h = self._ack()
        self.assertFalse(self.pc.on_ack(a, h))
        self.assertEqual((self.pc.data_prof, self.pc.level), before)
        self.assertEqual(self.pc.stats["acks_bad_tag"], 1)

    def test_good_tag_accepted(self):
        from cpa1_ref import ack_tag
        a, h = self._ack()
        a = a[:44] + ack_tag(self.dev.session.a_tx, h, a[:44])
        self.assertTrue(self.pc.on_ack(a, h)); self.assertEqual(self.pc.data_prof, 7)

    def test_untagged_limits_before_session(self):
        e = Endpoint("pc", link_id=5, rng=np.random.default_rng(3))
        a, h = self._ack(tag=bytes(8))
        e.on_ack(a, h)
        self.assertLessEqual(e.data_prof, 3); self.assertLessEqual(e.level, -12.0)

    def _hammer(self, e, tag_fn):
        """20 ACKs asking for A9 and +12 dB each; returns (profile, level)."""
        for _ in range(20):
            a, h = self._ack(rec=9, vol=12)
            e.on_ack(a[:44] + tag_fn(a, h), h)
        return e.data_prof, e.level

    def test_forged_tag_before_session_no_lift(self):
        # Review 2026-12-12: a non-zero (random) tag used to count as "tagged"
        # before the session and lifted the A3 / -12 dBFS limits.
        e = Endpoint("pc", link_id=5, rng=np.random.default_rng(3))
        before = (e.data_prof, e.level)
        self.assertEqual(self._hammer(e, lambda a, h: os.urandom(8)), before)
        self.assertEqual(e.stats["acks_bad_tag"], 20)

    def test_forged_tag_during_handshake_no_lift(self):
        # PC has the keys (HELLO_R + REVEAL done) but the code is not confirmed yet.
        pc_s, dev_s = pair(5)
        self.assertEqual(pc_s.state, "wait_confirm")
        e = Endpoint("pc", link_id=5, rng=np.random.default_rng(3)); e.session = pc_s
        before = (e.data_prof, e.level)
        self.assertEqual(self._hammer(e, lambda a, h: os.urandom(8)), before)
        e2 = Endpoint("dev", link_id=5, rng=np.random.default_rng(4)); e2.session = dev_s
        self.assertEqual(dev_s.state, "wait_user")
        before = (e2.data_prof, e2.level)
        self.assertEqual(self._hammer(e2, lambda a, h: os.urandom(8)), before)

    def test_plain_acks_never_exceed_limits(self):
        for role in ("pc", "dev"):
            e = Endpoint(role, link_id=5, rng=np.random.default_rng(3))
            p, l = self._hammer(e, lambda a, h: bytes(8))
            self.assertLessEqual(p, 3); self.assertLessEqual(l, -12.0)

    def test_confirmed_burst_tag_lifts_limits(self):
        # The device tags from the burst that carries CONFIRMED; the PC checks
        # it with the keys it has since REVEAL, before CONFIRMED is opened.
        from cpa1_ref import ack_tag
        pc_s, dev_s = pair(5); dev_s.user_answer(True)
        e = Endpoint("pc", link_id=5, rng=np.random.default_rng(3)); e.session = pc_s
        self.assertEqual(pc_s.state, "wait_confirm")
        a, h = self._ack(rec=7)
        self.assertTrue(e.on_ack(a[:44] + ack_tag(dev_s.a_tx, h, a[:44]), h))
        self.assertEqual(e.data_prof, 7)

    def test_device_rejects_valid_tag_before_user(self):
        # Review 2026-12-12 #2: before "Совпадает" the real PC never tags, so a
        # tag that verifies can only come from a MITM: the device drops it.
        from cpa1_ref import ack_tag
        pc_s, dev_s = pair(5)
        self.assertEqual(dev_s.state, "wait_user")
        d = Endpoint("dev", link_id=5, rng=np.random.default_rng(4)); d.session = dev_s
        before = (d.data_prof, d.level)
        a, h = self._ack(rec=9, vol=12)
        self.assertFalse(d.on_ack(a[:44] + ack_tag(pc_s.a_tx, h, a[:44]), h))
        self.assertEqual((d.data_prof, d.level), before)

    def test_pc_confirmed_rejects_plain(self):
        a, h = self._ack(rec=7, tag=bytes(8))
        self.assertFalse(self.pc.on_ack(a, h))

    def test_device_plain_until_first_tag(self):
        from cpa1_ref import ack_tag
        dev = Endpoint("dev", link_id=5, rng=np.random.default_rng(4)); dev.session = self.dev.session
        a, h = self._ack(rec=7, tag=bytes(8))
        self.assertTrue(dev.on_ack(a, h))                     # PC has not opened CONFIRMED yet
        self.assertLessEqual(dev.data_prof, 3)                # ...so the limits still hold
        self.assertTrue(dev.on_ack(a[:44] + ack_tag(self.pc.session.a_tx, h, a[:44]), h))
        self.assertEqual(dev.data_prof, 7)
        self.assertFalse(dev.on_ack(a, h))                    # after the first tagged ACK: plain = forged

class TestPhyLink(unittest.TestCase):
    def test_foreign_link_ignored_when_confirmed(self):
        dev = Endpoint("dev", link_id=5, rng=np.random.default_rng(2))
        pc_s, dev.session = pair(5); dev.session.user_answer(True)
        hdr = burst_header(0, 2, 1, 0, 0, 0xDEAD, 0, 0)
        x = make_burst(hdr, ctrl_block(bytes(52)), [], 2, 1).astype(float) / 32768
        x = np.concatenate([np.zeros(3000), x, np.zeros(3000)])
        r = receive(x, find_bursts(x)[0])
        self.assertTrue(r["ok"]); self.assertFalse(dev.on_burst(r))
        self.assertEqual(dev.stats.get("foreign"), 1)
        self.assertEqual(dev.session.state, "confirmed")

if __name__ == "__main__":
    unittest.main(verbosity=2)
