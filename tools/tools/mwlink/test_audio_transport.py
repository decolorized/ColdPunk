#!/usr/bin/env python3
"""Tests of the sound transport (audio_transport.py, 0.3.42) without a sound
card: tests/simaudio.py puts the reference CPA1 device of tools/audio_link
(protocol 3, toy wallet) behind the channel model, in virtual time.

    python test_audio_transport.py          (about a minute of CPU)

Needs numpy scipy cryptography reedsolo (the reference of tools/audio_link).
Checks (v6.0: the "R2-D2" CALL answered first, then handshake v2 at A0/C0;
firmware 0.3.40/0.3.41 without the call: fallback to the v1 probe; the device checks the code): the code TYPED before
the call (a typo -> ABORT 9, a NEW code on the device, then right; never
sent over the sound), quiet start, INFO / PING / STATUS, a request of the
public keys saved by Exchange, a file sent with Exchange and its result
saved, progress lines, CLOSE at the end; 3 wrong codes (device locked),
cancel (no try spent), a device that never answers. Old firmware (v1):
fallback after ABORT 3, "Не совпадает", 3 wrong codes, cancel, wrong codes
after the device already confirmed (sealed CLOSE); the CLI options.
"""
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import mwlink                      # noqa: E402
import audio_transport             # noqa: E402
from simaudio import SimAudioIO    # noqa: E402
import pairing                     # noqa: E402

os.environ["COLDPUNK_PAIRING"] = "off"   # the tests never touch the real pairing file

FAILS = []


def check(cond, what):
    if not cond:
        FAILS.append(what)
        print("  FAIL", what)


def wait_saved(ex, w, limit=200):
    for _ in range(limit):
        for ev in ex.step():
            if ev.startswith("saved "):
                return ev
        w.pump(0.05)
    return None


def typer(io, typed, asked=None, after_confirm=False):
    """ask_code stand-in: types what the user reads on the (simulated) device."""
    def ask(i, tries, name):
        if asked is not None:
            asked.append((i, tries))
        if io.dev.hs == 2:               # v2: the code is on the screen from the start
            w = typed[min(i, len(typed) - 1)]
            if w == "cancel":
                return None
            if w == "short":
                typed.pop(0) if isinstance(typed, list) else None
                return "12 34"
            c = io.code
            return c[:3] + " " + c[3:] if w == "right" else "%06d" % ((int(c) + 1) % 1000000)
        end = time.time() + 30           # v1: the user reads the code once the device shows it
        while time.time() < end and not (io.dev.session and io.dev.session.sas):
            time.sleep(0.01)
        if after_confirm:
            while time.time() < end and io.dev.session.state != "confirmed":
                time.sleep(0.01)
        w = typed[min(i, len(typed) - 1)]
        sas = io.dev.session.sas
        if w == "cancel":
            return None
        if w == "right":
            return sas[:3] + " " + sas[3:]
        return "000000" if sas != "000000" else "111111"
    return ask


def test_session_and_exchange():
    print("session, requests and a file over simulated sound")
    io = SimAudioIO(chan="near")
    asked, codes, status = [], [], []
    tr = mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("wrong", "right"), asked),
                               on_code=lambda e, n: codes.append((e, n)), on_status=status.append)
    check(asked == [(0, 3), (1, 3)], "asked twice, 3 tries: %r" % asked)
    check(codes == [("wrong", 2), ("ok", 2)], "code events %r" % codes)
    check(tr.ep.session.state == "confirmed" and tr.hs == 2, "confirmed after open (v2)")
    check(len(io.codes) == 2 and io.dev.fails == 1, "a new code on the device after the wrong one %r"
          % io.codes)
    check(tr.timeout >= 120, "long timeout over sound")
    check(any("-36 dBFS" in s for s in status), "quiet start at -36 dBFS")
    check(io.calls >= 1 and any("answered the call" in s for s in status),
          "R2-D2 call answered first (%d)" % io.calls)
    check(not any("older firmware" in s for s in status), "no v1 probe after an answer")
    check(any("A0/C0" in s for s in status), "the handshake starts at A0/C0")
    check(not any(c in s for s in status for c in io.codes), "the PC never shows a code")
    w = mwlink.Wallet(tr)
    tmp = tempfile.mkdtemp(prefix="mwaudio-")
    try:
        info = w.info()
        check(info["wallet"] == "borya", "INFO over sound")
        check(info["caps"] & mwlink.CAP_AUDIO and info["caps"] & mwlink.CAP_REQ_PUBKEYS, "caps")
        check(w.ping(b"x" * 100) >= 0, "PING over sound")
        ex = mwlink.Exchange(w, tmp)
        ex.wallet_name = info["wallet"]
        w.request(mwlink.REQ_PUBKEYS)
        ev = wait_saved(ex, w)
        check(ev is not None and "pubkeys" in ev, "public keys saved: %s" % ev)
        f = os.path.join(tmp, "borya_1789637203_outputs")
        with open(f, "wb") as fh:
            fh.write(b"Monero output export\x04" + os.urandom(30000))
        print("   ", ex.send(f))
        ev = wait_saved(ex, w)
        check(ev is not None and "keyImages" in ev, "result of a 30 KB file saved: %s" % ev)
        check(any(" KB of " in s for s in status), "progress 'X KB of Y KB' reported")
        check(tr.ep.stats["acks_bad_tag"] == 0, "no ACK dropped by tag")
    finally:
        w.close()
        shutil.rmtree(tmp, ignore_errors=True)
    check(io.closed, "sound card closed")
    check(io.dev.session.state == "closed", "device got CLOSE")
    print("    virtual time %.0f s, %d PC bursts" % (io.t, io.played))


def test_firmware_041():
    print("firmware 0.3.40/0.3.41: no answer to the call -> v1 probe, ABORT 3, v2")
    io = SimAudioIO(chan="near", call=False)
    status = []
    tr = mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("right",)),
                               on_status=status.append)
    check(tr.hs == 2 and tr.ep.session.state == "confirmed", "v2 session after the fallback")
    check(sum("calling the device" in s for s in status) == audio_transport.R_TRIES,
          "%d calls before the fallback" % audio_transport.R_TRIES)
    check(any("older firmware" in s for s in status), "fallback reported")
    w = mwlink.Wallet(tr)
    check(w.info()["wallet"] == "borya", "INFO after the fallback")
    w.close()


def test_old_firmware():
    print("firmware 0.3.38/0.3.39: ABORT 3 -> handshake v1, code compared here")
    io = SimAudioIO(hs=1)
    codes = []
    tr = mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("right",)),
                               on_code=lambda e, n: codes.append((e, n)))
    check(tr.hs == 1 and tr.ep.session.state == "confirmed", "v1 session")
    check(codes == [("ok_press", 3)], "code events %r" % codes)
    w = mwlink.Wallet(tr)
    check(w.info()["wallet"] == "borya", "INFO over v1")
    w.close()


def test_user_says_no():
    print("old firmware: the user presses 'Не совпадает'")
    io = SimAudioIO(user="no", hs=1)
    try:
        mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("right",)))
        check(False, "open must fail")
    except mwlink.LinkError as e:
        check("does not match" in str(e), "reason: %s" % e)
    check(io.closed, "sound card closed after a refusal")


def test_no_device():
    print("nobody answers")
    io = SimAudioIO(chan="silent")
    t0 = time.time()
    try:
        audio_transport.AudioTransport(io=io, ask_code=lambda *a: "123456", handshake_s=60)
        check(False, "open must fail")
    except mwlink.LinkError as e:
        check("no answer" in str(e), "reason: %s" % e)
    check(time.time() - t0 < 30, "gives up in virtual time")
    check(io.played >= 4, "kept calling, louder each time")


def test_max_volume():
    print("speaker limit")
    io = SimAudioIO()
    tr = audio_transport.AudioTransport(io=io, ask_code=typer(io, ("right",)), max_volume_pct=40)
    check(abs(tr.ep.max_level - (-5.9 + 20 * __import__("math").log10(0.4))) < 0.05, "40 %% -> dBFS")
    tr.close()


def test_code_refusals_v2():
    print("v2: code typed wrong 3 times / cancelled / not 6 digits")
    io = SimAudioIO(chan="near")
    try:
        mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("wrong",)))
        check(False, "3 wrong: open must fail")
    except mwlink.LinkError as e:
        check("typed wrong 3 times" in str(e), "3 wrong: reason %s" % e)
    check(io.dev.fails == 3 and io.dev.locked and len(io.codes) == 4, "device locked after 3 (%d)"
          % io.dev.fails)
    check(io.closed, "3 wrong: sound card closed")
    io = SimAudioIO(chan="near")
    try:
        mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("cancel",)))
        check(False, "cancel: open must fail")
    except mwlink.LinkError as e:
        check("cancelled" in str(e), "cancel: reason %s" % e)
    check(io.dev.fails == 0 and io.closed and not (io.dev.session and io.dev.session.state == "confirmed"),
          "cancel: no try spent on the device, no session")
    io = SimAudioIO(chan="near")
    ev = []
    tr = mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ["short", "right"]),
                               on_code=lambda e, n: ev.append(e))
    check(ev == ["format", "ok"] and io.dev.fails == 0, "4 digits asked again, no try spent %r" % ev)
    tr.close()


def test_code_refusals():
    print("old firmware: code typed wrong / cancelled")
    for label, typed, after, want, dev_state in (
            ("3 wrong codes", ("wrong",), False, "typed wrong 3 times", "aborted"),
            ("cancel", ("cancel",), False, "cancelled", "aborted"),
            ("3 wrong after the device confirmed", ("wrong",), True, "typed wrong 3 times", "closed")):
        io = SimAudioIO(chan="near", hs=1)
        try:
            mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, typed, None, after))
            check(False, "%s: open must fail" % label)
        except mwlink.LinkError as e:
            check(want in str(e), "%s: reason %s" % (label, e))
        s = io.dev.session
        check(s is not None and s.state == dev_state and s.abort_reason == 2,
              "%s: device %s with reason 2 (%s, %r)" % (label, dev_state, s and s.state,
                                                         s and s.abort_reason))
        check(s is None or not s.links_in, "%s: nothing sealed reached the device" % label)
        check(io.closed, "%s: sound card closed" % label)


def test_cli():
    print("command line")
    try:
        mwlink.main(["--audio", "--serial", "COM3", "info"])
        check(False, "--audio and --serial together must fail")
    except SystemExit:
        pass
    check(mwlink.REQ_NAMES["pubkeys"] == 3, "request pubkeys")


def test_pairing():
    print("pairing (0.3.41): offer, tick, then no code; forgotten on the device; fake device")
    tmp = tempfile.mkdtemp(prefix="mwapair-")
    try:
        store = pairing.PairStore(os.path.join(tmp, "pairing.json"))
        io = SimAudioIO(chan="near", pair=True, tick=True)
        asked, status = [], []
        tr = mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("right",), asked),
                                   on_status=status.append, pairing=store)
        check(len(asked) == 1 and not tr.paired, "first call: the code")
        w = mwlink.Wallet(tr)
        check(w.info()["wallet"] == "borya", "INFO after the offer")
        for _ in range(40):                  # idle polls bring PAIRED
            if store.devices("audio"):
                break
            w.pump(0.2)
        w.close()
        check(len(io.offers) == 1 and io.offers[0][0] == store.key()[1], "offer with this PC's key")
        recs = store.devices("audio")
        check(len(recs) == 1 and bytes.fromhex(recs[0]["dev_pub"]) ==
              pairing.pair.pub(io.dev.pairs["dev_priv"]), "PAIRED kept %r" % recs)
        check(any("remembered" in x for x in status), "status says remembered")
        # 2: next call, no code
        asked2 = []
        tr = mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("right",), asked2),
                                   pairing=store)
        check(asked2 == [] and tr.paired and tr.ep.session.paired, "paired: no code asked")
        check("paired" in tr.describe(), tr.describe())
        w = mwlink.Wallet(tr)
        check(w.info()["wallet"] == "borya", "INFO in a paired session")
        w.close()
        check(len(io.offers) == 1, "no offer in a paired session")
        # 3: the device forgot this PC: ABORT 10, the code in the same call
        io.dev.pairs["pcs"].clear()
        io.tick = False
        asked3 = []
        tr = mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("right",), asked3),
                                   pairing=store)
        check(len(asked3) == 1 and not tr.paired and io.dev.fails == 0, "forgotten: code, no try spent")
        tr.close()
        # 4: a device with another key: refused, no code asked
        io.dev.pairs["pcs"][pairing.pair.pc_id(store.key()[1])] = (store.key()[1], "x")
        io.dev.pairs["dev_priv"] = os.urandom(32)
        asked4 = []
        try:
            mwlink.open_transport("audio", None, 10.0, io=io, ask_code=typer(io, ("right",), asked4),
                                  pairing=store)
            check(False, "fake device must be refused")
        except mwlink.LinkError as e:
            check("NOT prove" in str(e) and asked4 == [], "fake device: %s" % e)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    test_cli()
    test_max_volume()
    test_firmware_041()
    test_old_firmware()
    test_user_says_no()
    test_no_device()
    test_code_refusals_v2()
    test_code_refusals()
    test_session_and_exchange()
    test_pairing()
    print("%d failures" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
