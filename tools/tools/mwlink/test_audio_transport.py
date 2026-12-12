#!/usr/bin/env python3
"""Tests of the sound transport (audio_transport.py, 0.3.38) without a sound
card: tests/simaudio.py puts the reference CPA1 device of tools/audio_link
(protocol 3, toy wallet) behind the channel model, in virtual time.

    python test_audio_transport.py          (about a minute of CPU)

Needs numpy scipy cryptography reedsolo (the reference of tools/audio_link).
Checks: quiet start, code shown once, INFO / PING / STATUS, a request of the
public keys saved by Exchange, a file sent with Exchange and its result
saved, progress lines, CLOSE at the end; the user pressing "Не совпадает";
a device that never answers; the CLI options.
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


def test_session_and_exchange():
    print("session, requests and a file over simulated sound")
    io = SimAudioIO(chan="near")
    codes, status = [], []
    tr = mwlink.open_transport("audio", None, 10.0, io=io, on_sas=codes.append,
                               on_status=status.append)
    check(len(codes) == 1 and len(codes[0]) == 6 and codes[0].isdigit(), "one 6-digit code")
    check(tr.ep.session.state == "confirmed", "confirmed after open")
    check(tr.timeout >= 120, "long timeout over sound")
    check(any("-36 dBFS" in s for s in status), "quiet start at -36 dBFS")
    check(io.dev.session.sas == codes[0], "same code on both sides")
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


def test_user_says_no():
    print("the user presses 'Не совпадает'")
    io = SimAudioIO(user="no")
    try:
        mwlink.open_transport("audio", None, 10.0, io=io, on_sas=lambda c: None)
        check(False, "open must fail")
    except mwlink.LinkError as e:
        check("does not match" in str(e), "reason: %s" % e)
    check(io.closed, "sound card closed after a refusal")


def test_no_device():
    print("nobody answers")
    io = SimAudioIO(chan="silent")
    t0 = time.time()
    try:
        audio_transport.AudioTransport(io=io, on_sas=lambda c: None, handshake_s=60)
        check(False, "open must fail")
    except mwlink.LinkError as e:
        check("no answer" in str(e), "reason: %s" % e)
    check(time.time() - t0 < 30, "gives up in virtual time")
    check(io.played >= 4, "kept calling, louder each time")


def test_max_volume():
    print("speaker limit")
    io = SimAudioIO()
    tr = audio_transport.AudioTransport(io=io, on_sas=lambda c: None, max_volume_pct=40)
    check(abs(tr.ep.max_level - (-5.9 + 20 * __import__("math").log10(0.4))) < 0.05, "40 %% -> dBFS")
    tr.close()


def test_cli():
    print("command line")
    try:
        mwlink.main(["--audio", "--serial", "COM3", "info"])
        check(False, "--audio and --serial together must fail")
    except SystemExit:
        pass
    check(mwlink.REQ_NAMES["pubkeys"] == 3, "request pubkeys")


def main():
    test_cli()
    test_max_volume()
    test_user_says_no()
    test_no_device()
    test_session_and_exchange()
    print("%d failures" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
