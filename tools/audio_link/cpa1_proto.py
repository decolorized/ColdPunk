#!/usr/bin/env python3
# ColdPunk audio link CPA1 - reference protocol engine (both ends): block
# streams with selective repeat, records, secure session, ACK block, rate /
# mask / volume adaptation.  Used by the tests; not optimised.
import hashlib, hmac, os, struct
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag
from cpa1_ref import (DATA_PAYLOAD, DATA_PROFILES, CTRL_PROFILES, DATA_BINS, BIN_LO, FS, NSYM,
                      data_block, ctrl_block, burst_header, make_burst, record, commit,
                      session_keys, x25519, x25519_pub, ack_tag, p3_message, crc32, P3_MAGIC,
                      hello2_body, hello2_parse, hello2_sid, hello2_r_body, hello2_r_parse,
                      transcript2, session_keys2, CI2, ABORT_CODE,
                      hello_p_body, hello_p_parse, hello_p_r_body, hello_p_r_parse, transcript2p,
                      pair_offer_inner, pair_offer_parse, paired_inner, confirmed_features,
                      E_PAIR, IN_PAIR_OFFER, IN_PAIRED, FEAT_PAIR, FEAT_PAIRED,
                      r_frame, make_r_burst, R_CALL, R_ANSWER)
import pake
import pair as pair_mod
pair_pub = pair_mod.pub
from cpa1_rx import coded_len

WINDOW = 64
MAX_DATA_S = 8.0
# Measured pilot SNR (dB) needed by each data profile (calibrated on the AWGN
# sweep, see test report) + the margin used when recommending.
TH = [0.0, 0.0, 2.0, 4.0, 6.5, 10.0, 12.5, 14.5, 18.0, 20.0]
MARGIN = 2.0
MAX_PROFILE = 9           # A7..A9 are reached only when the device lies next to the PC
V_START, V_STEP, V_MAX_PRE = -36.0, 6.0, -12.0   # every handshake starts quiet and ramps up
N_RETRY_DOWN = 2
CTRL_FOR_DATA = [0, 1, 1, 2, 2, 2, 2, 2, 2, 2]      # handshake ladder A2/C1 -> A1/C1 -> A0/C0 (§8.4)
MAX_VOL_DEFAULT_PCT = 70
# 2026-12-15 (doc v6.0): every connection starts with the "R2-D2" call (§6.7, §7.1)
# and then runs at the slowest profiles A0/C0; the rate moves one step at a time.
START_DATA, START_CTRL = 0, 0
R_TRIES = 7                    # CALLs before the PC falls back to a direct HELLO (old firmware)
T_HINT = 120.0                 # s: the device keeps the level of its last ANSWER for the next HELLO
R_FEAT_SMOOTH = 1              # CALL b8 bit0: this PC starts at A0/C0 and moves the rate by one step

def r_level(try_no, vmax=V_MAX_PRE):
    """Level of CALL / ANSWER number try_no: -36, -30, ... up to vmax (§8.4)."""
    return min(vmax, V_START + V_STEP * try_no)

def max_level_dbfs(pct):
    """Device setting "Макс. громкость" (10..100 %, step 10) -> the highest
    digital RMS level in dBFS (§8.3): amplitude in percent of -5.9 dBFS.
    70 % (the default) = -9.0 dBFS."""
    pct = max(10, min(100, int(pct)))
    return round(-5.9 + 20 * np.log10(pct / 100.0), 1)
REC_HELLO, REC_HELLO_R, REC_REVEAL, REC_ABORT, REC_SEALED = 1, 2, 3, 4, 0x10
REC_CONFIRM = 3                 # v2: the same record type as REVEAL in v1, body tag_pc[16]
IN_CONFIRMED, IN_LINK, IN_CLOSE = 1, 2, 3

def d16(a, b): return (a - b) & 0xFFFF            # distance a-b mod 65536

# ----------------------------------------------------------------- block streams
SEALED_LINK_OVERHEAD = 8 + 1 + 24 + 16    # ctr + inner type + protocol-3 header/CRC + AEAD tag
PROGRESS_MIN = 1024                       # show progress only for messages from 1 KiB (§9.1)

def shown_size(rtype, body_len):
    """Size the user sees for a record: the protocol-3 payload (file) for SEALED, else the body."""
    return body_len - SEALED_LINK_OVERHEAD if rtype == REC_SEALED and body_len > SEALED_LINK_OVERHEAD else body_len

class TxStream:
    def __init__(self):
        self.buf = bytearray(); self.next_idx = 0; self.pending = {}   # idx -> payload
        self.written = 0; self.cut = 0; self.recs = []; self.span = {}; self.acked = []
    def write(self, b):
        t, n = struct.unpack("<BI", bytes(b[:5]))
        self.recs.append((self.written, self.written + len(b), shown_size(t, n)))
        self.buf += b; self.written += len(b)
    def progress(self):
        """(done, total) in shown bytes for the oldest record not yet fully
        confirmed by the peer, or None (§9.1: confirmed bytes, not just sent)."""
        for a, b, shown in self.recs:
            got = sum(max(0, min(b, o + l) - max(a, o)) for o, l in self.acked)
            if got < b - a:
                if shown < PROGRESS_MIN: return None
                return (got * shown // (b - a), shown)
        return None
    def has_data(self): return bool(self.pending or self.buf)
    def blocks(self, maxn, base):
        out = []
        for idx in sorted(self.pending, key=lambda i: d16(i, base)):
            if len(out) >= maxn: break
            out.append((idx, self.pending[idx]))
        while len(out) < maxn and self.buf and d16(self.next_idx, base) < WINDOW:
            p = bytes(self.buf[:DATA_PAYLOAD]); del self.buf[:DATA_PAYLOAD]
            self.span[self.next_idx] = (self.cut, len(p)); self.cut += len(p)
            self.pending[self.next_idx] = p; out.append((self.next_idx, p))
            self.next_idx = (self.next_idx + 1) & 0xFFFF
        return out
    def on_ack(self, next_expected, bitmap):
        for idx in list(self.pending):
            d = d16(next_expected, idx)
            if 1 <= d <= 32767:
                del self.pending[idx]; self.acked.append(self.span.pop(idx)); continue   # idx < next_expected
            e = d16(idx, next_expected) - 1
            if 0 <= e < 64 and (bitmap >> e) & 1: del self.pending[idx]; self.acked.append(self.span.pop(idx))

class RxStream:
    def __init__(self): self.ne = 0; self.ooo = {}; self.out = bytearray(); self.dups = 0
    def put(self, idx, payload):
        d = d16(idx, self.ne)
        if d >= WINDOW or idx in self.ooo: self.dups += 1; return
        self.ooo[idx] = payload
        while self.ne in self.ooo:
            self.out += self.ooo.pop(self.ne); self.ne = (self.ne + 1) & 0xFFFF
    def progress(self):
        """(done, total) in shown bytes for the record being received, or None.
        total comes from the record header (first 5 bytes, known from the first
        block); done = record bytes in order + bytes of blocks held out of order."""
        if len(self.out) < 5: return None
        t, n = struct.unpack("<BI", bytes(self.out[:5]))
        shown = shown_size(t, n)
        if shown < PROGRESS_MIN: return None
        got = min(n, len(self.out) - 5 + sum(len(p) for p in self.ooo.values()))
        return (got * shown // n, shown)
    def bitmap(self):
        bm = 0
        for i in range(64):
            if ((self.ne + 1 + i) & 0xFFFF) in self.ooo: bm |= 1 << i
        return bm

def parse_records(buf):
    out = []
    while len(buf) >= 5:
        t, n = struct.unpack("<BI", buf[:5])
        if n > 300000: raise ValueError("record too long")
        if len(buf) < 5 + n: break
        out.append((t, bytes(buf[5:5 + n]))); del buf[:5 + n]
    return out

# ----------------------------------------------------------------- session
class SessionError(Exception): pass

class Session:
    """role 'pc' or 'dev'. Feeds records in, produces records out, delivers
    protocol-3 messages to `on_link`.

    hs=2 (0.3.40, default): the device shows `code` and checks it itself (PAKE):
      pc:  HELLO(Y_pc) -> HELLO_R(Y_dev, tag_dev) -> CONFIRM(tag_pc) -> sealed CONFIRMED
           a wrong tag_dev -> ABORT 9, state "aborted", wrong_code = True
      dev: states idle -> wait_pc_confirm -> confirmed; wrong CONFIRM -> ABORT 9.
    hs=1: firmware 0.3.38/0.3.39 (commit + SAS, "Совпадает" on the device).
    A dev Session with hs=2 refuses a v1 HELLO with ABORT 3 and vice versa.

    Pairing (0.3.41, §10.8):
      pc:  pair=dict(priv=, pub=, devs=[S_dev, ...]) -> paired HELLO, no code; the
           device's proof is checked against each kept key (paired_dev = the one);
           none fits -> ABORT 10, pair_fail = True. offer_pair() after a code
           session; paired_reply = S_dev once the device sent PAIRED.
      dev: pairs=dict(dev_priv=, pcs={pc_id: (S_pc, name)}) or None (pairing off):
           unknown PC -> ABORT 10 and stay idle; a wrong paired CONFIRM -> ABORT 10,
           pair_bad = True; offer = (S_pc, name) after PAIR_OFFER; accept_pair()."""
    def __init__(self, role, link_id, rng=os.urandom, name=b"mwpc-test", hs=2, code=None,
                 pair=None, pairs=None):
        self.role, self.link_id, self.rng, self.name = role, link_id, rng, name
        self.hs, self.code = hs, code
        self.state = "idle"; self.out = []; self.links_in = []
        self.sas = None; self.keys = None; self.ctr_tx = 0; self.ctr_rx = 0
        self.abort_reason = None; self.events = []; self.wrong_code = False; self.attempt = False
        self.pair, self.pairs = pair, pairs
        self.paired_try = False; self.paired = False; self.pair_fail = False; self.pair_bad = False
        self.paired_dev = None; self.paired_reply = None; self.features = 0; self.offer = None
        self.pair_name = None
        if role == "pc" and hs == 2 and pair:
            self.nonce = rng(16)
            self.e = rng(32); self.E = pair_pub(self.e)
            self.hello = hello_p_body(link_id, self.nonce, self.E, pair_mod.pc_id(pair["pub"]), name)
            self.out.append(record(REC_HELLO, self.hello))
            self.paired_try = True
            self.state = "wait_hello_r"
        elif role == "pc" and hs == 2:
            if code is None or len(code) != 6 or not str(code).isdigit(): raise ValueError("code: 6 digits")
            self.nonce = rng(16)
            sid = struct.pack("<I", link_id) + self.nonce
            self.y = rng(32); self.Y = pake.share(self.y, pake.generator(code, CI2, sid))
            self.hello = hello2_body(link_id, self.nonce, self.Y, name)
            self.out.append(record(REC_HELLO, self.hello))
            self.state = "wait_hello_r"
        elif role == "pc":
            self.sk = rng(32); self.pk = x25519_pub(self.sk); self.nonce = rng(16)
            self.cmt = commit(self.pk, self.nonce)
            self.out.append(record(REC_HELLO, bytes([1, 0]) + struct.pack("<I", link_id) + self.cmt
                                   + bytes([len(name)]) + name))
            self.state = "wait_hello_r"

    # --- crypto helpers
    def _derive(self, pk_dev, n_dev, pk_pc, n_pc, cmt):
        sh = x25519(self.sk, pk_dev if self.role == "pc" else pk_pc)
        if sh == bytes(32): raise SessionError(6)
        _, _, k, sas = session_keys(sh, self.link_id, cmt, pk_dev, n_dev, pk_pc, n_pc)
        self.keys, self.sas = k, sas
        me, peer = ("pc->dev", "dev->pc") if self.role == "pc" else ("dev->pc", "pc->dev")
        self.k_tx, self.k_rx = k["key " + me], k["key " + peer]
        self.a_tx, self.a_rx = k["ack " + me], k["ack " + peer]

    def seal(self, inner):
        ctr = self.ctr_tx; self.ctr_tx += 1
        nonce = b"\0\0\0\0" + struct.pack("<Q", ctr)
        aad = b"CPA1" + struct.pack("<I", self.link_id) + b"\x10" + struct.pack("<Q", ctr)
        self.out.append(record(REC_SEALED, struct.pack("<Q", ctr) + ChaCha20Poly1305(self.k_tx).encrypt(nonce, inner, aad)))

    def _open(self, body):
        ctr = struct.unpack("<Q", body[:8])[0]
        if ctr != self.ctr_rx: raise SessionError(6)
        nonce = b"\0\0\0\0" + body[:8]
        aad = b"CPA1" + struct.pack("<I", self.link_id) + b"\x10" + body[:8]
        try: inner = ChaCha20Poly1305(self.k_rx).decrypt(nonce, body[8:], aad)
        except InvalidTag: raise SessionError(6)
        self.ctr_rx += 1
        return inner

    def abort(self, reason):
        self.out.append(record(REC_ABORT, bytes([reason])))
        self.state = "aborted"; self.abort_reason = reason

    def send_link(self, msg):
        assert self.state == "confirmed"; self.seal(bytes([IN_LINK]) + msg)

    def _keys_from(self, k):
        self.keys = k
        me, peer = ("pc->dev", "dev->pc") if self.role == "pc" else ("dev->pc", "pc->dev")
        self.k_tx, self.k_rx = k["key " + me], k["key " + peer]
        self.a_tx, self.a_rx = k["ack " + me], k["ack " + peer]

    def user_answer(self, matches):          # device v1: the user pressed a button
        assert self.role == "dev" and self.state == "wait_user"
        if matches: self.state = "confirmed"; self.seal(bytes([IN_CONFIRMED]))
        else: self.abort(2)

    # --- input
    def feed(self, rtype, body):
        if self.state in ("aborted", "closed"): return
        if self.state == "confirmed" and rtype != REC_SEALED:
            self.events.append("plaintext ignored"); return          # §10.4
        try:
            self._feed(rtype, body)
        except SessionError as e:
            self.state = "closed"; self.abort_reason = e.args[0]; self.events.append("closed %d" % e.args[0])

    def _feed(self, t, b):
        if t == REC_ABORT:
            self.state = "aborted"; self.abort_reason = b[0]; return
        if self.hs == 2 and not (self.role == "dev" and t == REC_HELLO and self.state == "idle" and b[:1] == b"\x01"):
            if self._feed2(t, b): return
        if self.role == "dev":
            if t == REC_HELLO and self.state == "idle":
                if self.hs == 2:                 # v2 device: the PC's version probe, stay idle (§10.2)
                    self.out.append(record(REC_ABORT, bytes([3]))); return
                if b[0] != 1: return self.abort(3)
                self.cmt = b[6:38]; self.peer_name = b[39:39 + b[38]]
                self.sk = self.rng(32); self.pk = x25519_pub(self.sk); self.nonce = self.rng(16)
                self.out.append(record(REC_HELLO_R, bytes([1, 0]) + self.pk + self.nonce + bytes([MAX_PROFILE, 3])))
                self.state = "wait_reveal"
            elif t == REC_REVEAL and self.state == "wait_reveal":
                pk_pc, n_pc = b[:32], b[32:48]
                if not hmac.compare_digest(commit(pk_pc, n_pc), self.cmt): return self.abort(1)
                try: self._derive(self.pk, self.nonce, pk_pc, n_pc, self.cmt)
                except (SessionError, ValueError): return self.abort(6)
                self.state = "wait_user"
            elif t == REC_SEALED and self.state != "confirmed":
                return self.abort(7)
            elif t == REC_SEALED:
                inner = self._open(b); self._inner(inner)
            else:
                return self.abort(7)
        else:
            if t == REC_HELLO_R and self.state == "wait_hello_r":
                self.pk_dev, self.n_dev = b[2:34], b[34:50]; self.dev_max = b[50]
                self.out.append(record(REC_REVEAL, self.pk + self.nonce))
                try: self._derive(self.pk_dev, self.n_dev, self.pk, self.nonce, self.cmt)
                except (SessionError, ValueError): return self.abort(6)
                self.state = "wait_confirm"
            elif t == REC_SEALED and self.state == "wait_confirm":
                inner = self._open(b)
                if inner[:1] != bytes([IN_CONFIRMED]): raise SessionError(7)
                self.features = confirmed_features(inner)
                self.paired = self.paired_try
                self.state = "confirmed"
            elif t == REC_SEALED and self.state == "confirmed":
                self._inner(self._open(b))
            else:
                return self.abort(7)

    def _feed2(self, t, b):
        """Handshake v2 records; True when handled here."""
        if self.role == "dev":
            if t == REC_HELLO and self.state == "idle" and b[:2] == b"\x02\x01":
                return self._dev_hello_paired(b)
            if t == REC_HELLO and self.state == "idle":
                if b[:1] != b"\x02" or b[1:2] != b"\x00": self.abort(3); return True
                try: link, _n, Y_pc, nm = hello2_parse(b)
                except ValueError: self.abort(7); return True
                self.peer_name = nm; sid = hello2_sid(b)
                y = self.rng(32)
                try:
                    Y_dev = pake.share(y, pake.generator(self.code, CI2, sid))
                    isk = pake.isk(y, Y_pc, Y_pc, Y_dev, sid)
                except ValueError: self.abort(6); return True
                r0 = hello2_r_body(Y_dev, self.rng(16), MAX_PROFILE, bytes(16))
                k, tdev, self.tag_pc = session_keys2(isk, transcript2(self.link_id, b, r0))
                self._keys_from(k); self.attempt = True       # a guess was spent from here on
                self.out.append(record(REC_HELLO_R, r0[:52] + tdev))
                self.state = "wait_pc_confirm"; return True
            if t == REC_CONFIRM and self.state == "wait_pc_confirm":
                if len(b) != 16 or not hmac.compare_digest(bytes(b), self.tag_pc):
                    if self.paired: self.pair_bad = True; self.abort(E_PAIR); return True
                    self.wrong_code = True; self.abort(ABORT_CODE); return True
                feat = (FEAT_PAIR if self.pairs is not None else 0) | (FEAT_PAIRED if self.paired else 0)
                self.attempt = False                  # the guess was right: a later CLOSE is no failure
                self.state = "confirmed"; self.seal(bytes([IN_CONFIRMED, feat])); return True
            if t == REC_SEALED and self.state != "confirmed": self.abort(7); return True
            return False
        if t == REC_HELLO_R and self.state == "wait_hello_r" and self.paired_try:
            try: E_dev, self.n_dev, self.dev_max, _p, tag_dev = hello_p_r_parse(b)
            except ValueError: self.abort(7); return True
            sid = hello2_sid(self.hello); th = transcript2p(self.link_id, self.hello, b); found = None
            for S_dev in self.pair["devs"]:
                try: isk = pair_mod.isk_pc(self.e, self.pair["priv"], E_dev, S_dev, self.E, sid)
                except ValueError: continue
                k, tdev, tpc = session_keys2(isk, th)
                if hmac.compare_digest(tdev, tag_dev): found = (S_dev, k, tpc); break
            self.e = None
            if not found:
                self.pair_fail = True; self.abort(E_PAIR); return True
            self.paired_dev, k, tpc = found
            self._keys_from(k)
            self.out.append(record(REC_CONFIRM, tpc))
            self.state = "wait_confirm"; return True
        if t == REC_HELLO_R and self.state == "wait_hello_r":
            try: Y_dev, self.n_dev, self.dev_max, _p, tag_dev = hello2_r_parse(b)
            except ValueError: self.abort(7); return True
            sid = hello2_sid(self.hello)
            try: isk = pake.isk(self.y, Y_dev, self.Y, Y_dev, sid)
            except ValueError: self.abort(6); return True
            self.y = None
            k, tdev, tpc = session_keys2(isk, transcript2(self.link_id, self.hello, b))
            if not hmac.compare_digest(tdev, tag_dev):
                self.wrong_code = True; self.abort(ABORT_CODE); return True
            self._keys_from(k)
            self.out.append(record(REC_CONFIRM, tpc))
            self.state = "wait_confirm"; return True
        return False

    def _dev_hello_paired(self, b):
        """§10.8: a PC this device remembered; unknown -> ABORT 10, keep listening."""
        try: link, _n, E_pc, pid, nm = hello_p_parse(b)
        except ValueError: self.abort(7); return True
        ent = self.pairs["pcs"].get(pid) if self.pairs and self.pairs.get("dev_priv") else None
        if not ent:
            self.out.append(record(REC_ABORT, bytes([E_PAIR]))); return True
        self.peer_name = nm; sid = hello2_sid(b)
        e = self.rng(32); E_dev = pair_pub(e)
        try: isk = pair_mod.isk_dev(e, self.pairs["dev_priv"], E_pc, ent[0], E_dev, sid)
        except ValueError: self.abort(6); return True
        r0 = hello_p_r_body(E_dev, self.rng(16), MAX_PROFILE, bytes(16))
        k, tdev, self.tag_pc = session_keys2(isk, transcript2p(self.link_id, b, r0))
        self._keys_from(k); self.paired = True; self.pair_name = ent[1]
        self.out.append(record(REC_HELLO_R, r0[:52] + tdev))
        self.state = "wait_pc_confirm"; return True

    def offer_pair(self, s_pc_pub, pc_name):
        """PC, after a code session with FEAT_PAIR: "remember me" (the device shows the box)."""
        assert self.role == "pc" and self.state == "confirmed"
        self.seal(pair_offer_inner(s_pc_pub, pc_name))

    def accept_pair(self, s_dev_pub):
        """Device: the user ticked "Запомнить этот ПК"."""
        assert self.role == "dev" and self.state == "confirmed" and self.offer
        self.seal(paired_inner(s_dev_pub))

    def _inner(self, inner):
        if inner[0] == IN_LINK: self.links_in.append(inner[1:])
        elif inner[0] == IN_CLOSE: self.state = "closed"; self.abort_reason = inner[1]
        elif inner[0] == IN_PAIR_OFFER and self.role == "dev":
            if self.pairs is not None and not self.paired:
                try: self.offer = pair_offer_parse(inner)
                except ValueError: pass
        elif inner[0] == IN_PAIRED and self.role == "pc" and len(inner) == 33:
            if inner[1:] != bytes(32): self.paired_reply = bytes(inner[1:])

# ----------------------------------------------------------------- protocol 3
def p3_parse(m):
    if m[:8] != P3_MAGIC or m[8] != 3: raise ValueError("magic")
    n = struct.unpack("<I", m[12:16])[0]
    if struct.unpack("<I", m[16:20])[0] != crc32(m[:16]): raise ValueError("hdr crc")
    if len(m) != 24 + n or struct.unpack("<I", m[-4:])[0] != crc32(m[:-4]): raise ValueError("crc")
    return m[9], m[10], m[20:20 + n]

class DeviceApp:
    """Toy device: wallet open, answers protocol 3. The 'user' says yes after
    `think` turns. Results: key images = sha256 chain of the input."""
    def __init__(self, think=2, work=3):
        self.inbox = {}; self.outbox = {}; self.state = 2; self.req = 0; self.seq = 1
        self.think, self.work = think, work; self.jobs = []; self.logs = []
    def status(self):
        il = [len(self.inbox.get(k, b"")) for k in range(5)]; ol = [len(self.outbox.get(k, b"")) for k in range(5)]
        return struct.pack("<5I5IBBBBI", *il, *ol, self.state, self.req, 0x05 if self.state == 2 else 0, 0, self.seq)
    def handle(self, msg):
        cmd, arg, pl = p3_parse(msg)
        if cmd == 0x01: return [p3_message(0x81, arg, pl)]
        if cmd == 0x02:
            info = bytearray(128); info[0] = 3; info[1] = (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6)
            info[2] = self.state; info[4:8] = struct.pack("<I", 262144); info[11] = 5
            info[12:12 + 5] = b"0.4.0"; info[28:28 + 7] = b"ES3C28P"; info[60:60 + 5] = b"borya"
            return [p3_message(0x82, 0, bytes(info))]
        if cmd == 0x05: return [p3_message(0x85, 0, self.status())]
        if cmd == 0x03:
            if self.state == 3: return [p3_message(0xFF, 10, b"the device is busy")]
            kind = 0 if pl.startswith(b"Monero output export") else 2 if pl.startswith(b"Monero unsigned tx set") else -1
            if kind < 0: return [p3_message(0xFF, 9, b"unrecognised file")]
            self.state = 3; self.jobs.append(["file", kind, pl, self.think + self.work])
            self.logs.append(p3_message(0x90, 0, b"[link] file received, waiting for the user"))
            return [p3_message(0x83, kind)]
        if cmd == 0x04:
            if arg not in self.outbox: return [p3_message(0xFF, 4, b"empty")]
            return [p3_message(0x84, arg, self.outbox[arg])]
        if cmd == 0x06:
            if arg == 0xFF: self.outbox.clear()
            else: self.outbox.pop(arg, None)
            return [p3_message(0x83, arg)]
        if cmd == 0x07:
            if arg not in (1, 2, 3): return [p3_message(0xFF, 1, b"bad request")]
            self.req = arg; self.state = 3; self.jobs.append(["req", arg, None, self.think])
            return [p3_message(0x83, 0)]
        return [p3_message(0xFF, 1, b"bad command")]
    def tick(self):
        """One device turn passed (user / crypto progress). Returns LOG messages."""
        for j in list(self.jobs):
            j[3] -= 1
            if j[3] > 0: continue
            self.jobs.remove(j); self.state = 2; self.seq += 1
            if j[0] == "file":
                out_kind = 1 if j[1] == 0 else 3
                h = hashlib.sha256(j[2]).digest()
                body = (b"Monero key image export\x02" if out_kind == 1 else b"Monero signed tx set\x05") + h * (len(j[2]) // 64 + 1)
                self.outbox[out_kind] = body[:max(200, len(j[2]) // 2)]
                self.logs.append(p3_message(0x90, 0, b"[sign] done"))
            else:
                self.req = 0
                js = b'{"version":1,"wallet":"borya","network":"mainnet","address":"4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge","restore_height":3100000'
                if j[1] == 2: js += b',"view_key":"' + b"1" * 64 + b'"'
                if j[1] == 3: js += b',"public_spend_key":"' + b"a" * 64 + b'","public_view_key":"' + b"b" * 64 + b'"'
                self.outbox[4] = js + b"}"
        l, self.logs = self.logs, []
        return l

# ----------------------------------------------------------------- link endpoint
class Endpoint:
    def __init__(self, role, link_id=None, rng=None):
        self.role = role; self.dir = 0 if role == "pc" else 1
        self.rng = rng or np.random.default_rng()
        self.link_id = link_id if link_id is not None else int(self.rng.integers(1, 2 ** 32))
        self.tx = TxStream(); self.rx = RxStream(); self.recbuf = bytearray()
        self.seq = 0; self.data_prof = START_DATA; self.ctrl_prof = START_CTRL; self.tx_mask_id = 0
        self.tx_masks = {0: None}; self.rx_masks = {0: None}
        self.level = V_START; self.max_level = max_level_dbfs(MAX_VOL_DEFAULT_PCT); self.peer_tagged = False; self.hs_cap = MAX_PROFILE; self.heard_any = False; self.sent_any = False; self.miss = 0
        self.ack_seq = 0xFFFF; self.meas = None; self.peer_rec = START_DATA; self.max_data_s = MAX_DATA_S
        self.prop_mask = (0, None); self.next_mask_id = 1; self.vol_req = 0; self.heard_bad = 0
        self.clean = 0; self.session = None; self.stats = dict(bursts_rx=0, blocks_rx=0, blocks_bad=0, acks_bad_tag=0)
        self.busy = False
        if role == "dev" and not hasattr(self, "code"):
            self.hs = 2; self.fails = 0; self.on_new_code = None; self.code = pake.random_code()
            self.pairs = None        # 0.3.41: dict(dev_priv=, pcs={pc_id: (S_pc, name)}) = pairing on

    # ---- receiver side: measurements -> my recommendation for the peer
    def _recommend(self, r):
        snr = r.get("snr_da", 0.0)
        best = 0
        for p in range(MAX_PROFILE + 1):
            if snr >= TH[p] + MARGIN: best = p
        cur = r["data_prof"]; nb = r["nblk"]; bad = r["blocks_bad"]
        self.hold = max(0, getattr(self, "hold", 0) - 1)
        # v6.0 (owner 2026-12-15): smooth - one profile step per burst, up or down
        if nb and bad / nb >= 0.1:
            rec = max(0, cur - 1); self.clean = 0; self.hold = 10
        else:
            if nb: self.clean += 1
            rec = cur
            if best > cur and self.clean >= 1: rec = cur + 1; self.clean = 0             # up by the measure
            # probing one step above the SNR rule (ISI makes pilot SNR pessimistic)
            elif best <= cur and self.clean >= 3 and self.hold == 0 and cur < MAX_PROFILE and snr >= TH[cur + 1] - 2.0:
                rec = cur + 1; self.clean = 0
            if best < cur - 1: rec = cur - 1            # the measure collapsed: one step down
        self.peer_rec = min(rec, MAX_PROFILE)
        # mask: data carriers far below the median (training estimate and header EVM)
        s = np.minimum(r["snr_db"][np.array([k - BIN_LO for k in DATA_BINS])], r["snr_da_carrier"] + 3)
        med = np.median(s); bad_c = s < med - 10
        if bad_c.sum() >= 2 and (~bad_c).sum() >= 35:
            m = bytearray(20)
            for k, ok in zip(DATA_BINS, ~bad_c):
                if ok: m[(k - BIN_LO) // 8] |= 1 << ((k - BIN_LO) % 8)
            m = bytes(m)
            if self.rx_masks.get(self.prop_mask[0]) != m:
                mid = self.next_mask_id; self.next_mask_id = self.next_mask_id % 255 + 1
                self.rx_masks[mid] = m; self.prop_mask = (mid, m)
        # volume: from our own signal level (training RMS), not from peaks (claps!)
        sig, clipn = r.get("sig_dbfs", -100), r.get("clip", 0)
        clip_frac = clipn / max(1, r.get("end", 1) - int(r["start"]))
        if clip_frac > 5e-4 and sig > -16: self.vol_req = -6
        elif sig > -12: self.vol_req = -3
        elif snr > TH[min(cur, MAX_PROFILE)] + 10 and cur >= MAX_PROFILE: self.vol_req = -3
        elif best < MAX_PROFILE and sig < -24: self.vol_req = 3
        elif (best < MAX_PROFILE and sig < -15 and snr < TH[best + 1] + MARGIN
              and not getattr(self, "vol_useless", False)):
            self.vol_req = 3                                  # noise-limited: louder may unlock a faster profile
        else: self.vol_req = 0
        # a +3 that bought < 1.5 dB means echo, not noise, limits us: stop asking
        if getattr(self, "_last_req", 0) > 0 and snr - getattr(self, "_last_snr", snr) < 1.5:
            self.vol_useless = True
        if nb and bad / nb >= 0.25: self.vol_useless = False
        self._last_req, self._last_snr = self.vol_req, snr

    def ack_bytes(self, hdr16):
        mid, m = self.prop_mask
        meas = self.meas or {}
        ack = struct.pack("<HHQbBBBBBB", self.ack_seq, self.rx.ne, self.rx.bitmap(),
                          int(max(-128, min(0, meas.get("peak_dbfs", -128)))), min(255, meas.get("clip", 0)),
                          int(max(0, min(255, 2 * meas.get("snr_min", 0)))), int(max(0, min(255, 2 * meas.get("pilot_snr", 0)))),
                          self.peer_rec, int(self.max_data_s * 10), mid)
        ack += (m if m else b"\xff" * 20) + struct.pack("<bBbH", self.vol_req, self.heard_bad, -60, 0)
        assert len(ack) == 44
        tag = ack_tag(self.session.a_tx, hdr16, ack) if self.session and self.session.state == "confirmed" else bytes(8)
        return ack + tag

    def ack_auth(self, ack, hdr16):
        """§10.6. 'tagged' = tag verified with the peer's ACK key; 'plain' =
        all-zero tag, allowed only before the peer can tag; None = reject the
        whole ACK. Only 'tagged' lifts the pre-session limits."""
        s = self.session
        a_rx = getattr(s, "a_rx", None) if s else None
        if ack[44:52] == bytes(8):
            confirmed = s is not None and s.state == "confirmed"
            # The device tags from the burst that carries CONFIRMED, so a
            # confirmed PC never accepts a plain ACK. The PC tags from its
            # first burst built after CONFIRMED: the device accepts plain ACKs
            # only until the first tagged one.
            if confirmed and (self.role == "pc" or self.peer_tagged): return None
            return "plain"
        if a_rx is None: return None                           # nobody can tag yet: forged
        if self.role == "dev" and not (s.state == "confirmed"):
            return None        # the PC tags only after CONFIRMED: before "Совпадает" only a MITM could
        if not hmac.compare_digest(ack_tag(a_rx, hdr16, ack[:44]), ack[44:52]): return None
        return "tagged"

    def on_ack(self, ack, hdr16):
        auth = self.ack_auth(ack, hdr16)
        if auth is None:
            self.stats["acks_bad_tag"] += 1; return False      # not accepted: window, profile, volume, mask unchanged
        tagged = auth == "tagged"
        if tagged: self.peer_tagged = True
        ack_seq, ne, bm, pk, clipn, smin, smean, rec, mx, mid = struct.unpack("<HHQbBBBBBB", ack[:19])
        mask = ack[19:39]; vol = struct.unpack("<b", ack[39:40])[0]; heard_bad = ack[40]
        self.tx.on_ack(ne, bm)
        # my last burst not confirmed -> the peer did not hear me: louder (§8.3 "не услышали")
        if self.sent_any and ack_seq != (self.seq - 1) & 0xFFFF:
            self.miss += 1
        else:
            self.miss = 0
        lim = MAX_PROFILE if tagged else 3                                   # §10.6 limits before the session
        cur = self.data_prof                                                 # §8.1 v6.0: one step per ACK
        self.data_prof = max(cur - 1, min(cur + 1, rec, lim, MAX_PROFILE))
        self.data_prof = min(self.data_prof, lim)
        if heard_bad: self.data_prof = min(self.data_prof, cur)         # never faster when the peer can't decode
        vmax = self.max_level if tagged else min(self.max_level, V_MAX_PRE)
        if heard_bad and not tagged:
            # handshake (§8.4): louder up to the limit first, then one rung of
            # the ladder A2/C1 -> A1/C1 -> A0/C0 per such ACK
            if self.level < vmax: self.miss = max(self.miss, 1)
            else: self._rung_down()
        elif heard_bad: self.data_prof = max(0, cur - 1); self.ctrl_prof = max(0, self.ctrl_prof - 1)
        elif self.ctrl_prof < 2 and rec >= 3: self.ctrl_prof += 1   # §6.3: one step up per accepted ACK
        if not tagged and self.hs_cap < MAX_PROFILE:                 # the ladder holds until the code is confirmed
            self.data_prof = min(self.data_prof, self.hs_cap)
            self.ctrl_prof = min(self.ctrl_prof, CTRL_FOR_DATA[self.hs_cap])
        if mid and mid not in self.tx_masks: self.tx_masks[mid] = mask
        self.tx_mask_id = mid
        vmax = self.max_level if tagged else min(self.max_level, V_MAX_PRE)
        self.level = max(-40.0, min(vmax, self.level + (V_STEP if self.miss else vol)))
        self.max_data_s = max(1.0, min(8.0, mx / 10))
        return True

    def on_timeout(self):
        """PC: no answer within T_REPLY.  Every timeout: louder by V_STEP.
        Handshake (§8.4): profiles stay while the volume is below V_MAX_PRE;
        each timeout that finds it already there takes one rung down the
        ladder A2/C1 -> A1/C1 -> A0/C0.  Session (§8.1): data -2, ctrl -1
        after N_RETRY_DOWN timeouts in a row."""
        self.consec_to = getattr(self, "consec_to", 0) + 1
        confirmed = self.session is not None and self.session.state == "confirmed"
        vmax = self.max_level if confirmed else min(self.max_level, V_MAX_PRE)
        at_max = self.level >= vmax
        self.level = min(vmax, self.level + V_STEP)
        if not confirmed:
            if at_max: self._rung_down()
        elif self.consec_to >= N_RETRY_DOWN:
            self.data_prof = max(0, self.data_prof - 1); self.ctrl_prof = max(0, self.ctrl_prof - 1)
            self.consec_to = 0

    def on_answer(self): self.consec_to = 0

    def _rung_down(self):
        """One rung of the handshake ladder (§8.4): data -1, ctrl as CTRL_FOR_DATA."""
        self.hs_cap = max(0, min(self.hs_cap, self.data_prof) - 1)
        self.data_prof = min(self.data_prof, self.hs_cap)
        self.ctrl_prof = min(self.ctrl_prof, CTRL_FOR_DATA[self.hs_cap])

    # ---- the "R2-D2" call (§6.7, §7.1): CALL by the PC, ANSWER by the device
    def call_burst(self, try_no):
        """PC: the CALL number try_no at its level; also sets self.level."""
        self.level = r_level(try_no, min(self.max_level, V_MAX_PRE))
        f = r_frame(R_CALL, self.link_id, try_no, self.level, R_FEAT_SMOOTH)
        return make_r_burst(f, 10 ** (self.level / 20)).astype(float) / 32768, self.level

    def on_call(self, r, t=0.0):
        """Device: a decoded CALL -> the ANSWER burst (or None). The level
        follows the PC's try number; it is kept as the start level of the
        next new link (T_HINT)."""
        if not r.get("ok") or r["type"] != R_CALL: return None
        if self.role != "dev" or self.locked: return None
        if self.session and self.session.state == "confirmed": return None   # §7.1: busy with a PC
        lv = r_level(r["try_no"], min(self.max_level, V_MAX_PRE))
        self.hint = (lv, t)
        snr2 = int(max(-128, min(127, round(2 * r.get("snr", 0))))) & 0xFF
        f = r_frame(R_ANSWER, r["link_id"], r["try_no"], lv, snr2, MAX_PROFILE)
        return make_r_burst(f, 10 ** (lv / 20)).astype(float) / 32768

    # ---- build my next burst
    def build(self):
        prof = DATA_PROFILES[self.data_prof]
        bins = 140 if not self.tx_mask_id else bin(int.from_bytes(self.tx_masks[self.tx_mask_id], "little")).count("1") - 0
        if self.tx_mask_id:
            m = self.tx_masks[self.tx_mask_id]
            bins = sum((m[(k - BIN_LO) // 8] >> ((k - BIN_LO) % 8)) & 1 for k in DATA_BINS)
        per_blk = coded_len(255, prof[1]) * prof[2]
        cap = int(self.max_data_s * 37.5) * bins * prof[0]
        maxn = max(1, min(64, cap // per_blk))
        base = self.tx.next_idx if not self.tx.pending else min(self.tx.pending, key=lambda i: d16(i, self.tx.next_idx - 32768))
        blks = self.tx.blocks(maxn, base) if self.tx.has_data() else []
        flags = self.dir | (2 if self.tx.has_data() and len(self.tx.pending) + len(self.tx.buf) > len(blks) else 0)
        if self.busy: flags |= 8
        hdr = burst_header(flags, self.data_prof, self.ctrl_prof, self.tx_mask_id, self.seq, self.link_id,
                           len(blks), int(-self.level))
        self.seq = (self.seq + 1) & 0xFFFF
        ack = self.ack_bytes(hdr)
        enc = [data_block(i, p, pos) for pos, (i, p) in enumerate(blks)]
        mask = self.tx_masks.get(self.tx_mask_id) if self.tx_mask_id else None
        x = make_burst(hdr, ctrl_block(ack), enc, self.data_prof, self.ctrl_prof, mask, gain=10 ** (self.level / 20))
        self.heard_bad = 0; self.sent_any = True
        return x.astype(float) / 32768, dict(nblk=len(blks), prof=self.data_prof, ctrl=self.ctrl_prof, level=self.level)

    # ---- process a decoded burst (cpa1_rx.receive result)
    def on_burst(self, r):
        if not r.get("ok"):
            if r.get("hdr_fail"): self.heard_bad = 1
            return False
        if r["flags"] & 1 == self.dir: return False               # own echo
        if r["link_id"] != self.link_id:
            if self.role == "dev" and not (self.session and self.session.state == "confirmed"):
                if self.locked: return False                 # 3 wrong codes: no more guesses
                self._attempt_end()
                keep = (self.rng, self.code, self.fails, self.hs, self.on_new_code, self.pairs,
                        getattr(self, "hint", None))
                self.__init__("dev", link_id=r["link_id"], rng=keep[0])
                self.code, self.fails, self.hs, self.on_new_code, self.pairs, self.hint = keep[1:]
                if self.hint and r.get("t", self.hint[1]) - self.hint[1] <= T_HINT:
                    self.level = self.hint[0]             # §7.1: start where the ANSWER was heard
                self.hint = None
                self.session = Session("dev", r["link_id"], hs=self.hs, code=self.code, pairs=self.pairs)
            else:
                self.stats["foreign"] = self.stats.get("foreign", 0) + 1
                return False
        self.stats["bursts_rx"] += 1; self.heard_any = True
        self.stats["blocks_rx"] += len(r["blocks"]); self.stats["blocks_bad"] += r["blocks_bad"]
        self.ack_seq = r["seq"]
        self.meas = dict(peak_dbfs=r.get("peak_dbfs", -100), clip=r.get("clip", 0),
                         snr_min=float(np.min(r["snr_db"])), pilot_snr=r.get("snr_da", 0.0))
        self._recommend(r)
        if r["ctrl"] is not None: self.on_ack(r["ctrl"], r["header"])
        else:                                   # header ok, ACK lost: tell the peer; mid-session also slow down myself
            self.heard_bad = 1
            if self.session and self.session.state == "confirmed":
                self.ctrl_prof = max(0, self.ctrl_prof - 1); self.data_prof = max(0, self.data_prof - 1)
        for idx, _f, payload in r["blocks"]:
            self.rx.put(idx, payload)
        self.peer_busy = bool(r["flags"] & 8); self.peer_more = bool(r["flags"] & 2)
        for t, b in parse_records(self.rx.out):
            if self.session: self.session.feed(t, b)
        if self.role == "dev" and self.session and self.session.state in ("aborted", "closed"):
            self._attempt_end()
        self._flush_session()
        return True

    # ---- device v2: the code on the screen (audio_link.md §10.2)
    N_FAIL = 3
    def new_code(self):
        self.code = pake.random_code()
        if self.on_new_code: self.on_new_code(self.code)

    @property
    def locked(self): return self.role == "dev" and self.hs == 2 and self.fails >= self.N_FAIL

    def _attempt_end(self):
        """The session that spent a guess (HELLO_R sent) ended without CONFIRM:
        one failed attempt, and a new code for the next one."""
        s = self.session
        if self.role == "dev" and s is not None and s.pair_bad:
            s.pair_bad = False; self.fails += 1          # a failed pairing proof counts (no new code)
            return
        if self.role != "dev" or s is None or not s.attempt or s.state == "confirmed": return
        s.attempt = False; self.fails += 1; self.new_code()

    def _flush_session(self):
        if self.session:
            for rec in self.session.out: self.tx.write(rec)
            self.session.out.clear()
