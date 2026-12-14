#!/usr/bin/env python3
"""Tests of the Bluetooth transport (ble_transport.py, 0.3.40) without a
radio: tests/simble.py is a CPB1 device written from tools/docs/ble_link.md
with a toy protocol-3 wallet behind it; frames pass in memory.

    python test_ble_transport.py          (a few seconds)

Needs cryptography (the reference of tools/ble_link). Checks: the code is
typed and checked by the device (v2: a typo means a new connection and a
new code, then right), old firmware v1 still works, INFO / PING, a file sent with Exchange and its
result saved, LOG lines, progress, CLOSE at the end; "Не совпадает" on the
device; 3 wrong codes; cancel; several devices (choose, --ble NAME / ID);
no device; the radio link lost; the command line; mwlink_gui with the code
dialog (fake tkinter).
"""
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import mwlink                      # noqa: E402
import ble_transport               # noqa: E402
from simble import SimBleDevice    # noqa: E402
import pairing                     # noqa: E402

os.environ["COLDPUNK_PAIRING"] = "off"   # the tests never touch the real pairing file

FAILS = []


def check(cond, what):
    if not cond:
        FAILS.append(what)
        print("  FAIL", what)


def open_ble(dev, name=None, typed=("right",), **kw):
    asked = []

    def ask(i, tries, nm):
        asked.append((i, tries, nm))
        w = typed[min(i, len(typed) - 1)]
        if w == "cancel":
            return None
        if w == "right":
            return dev.shown[:3] + " " + dev.shown[3:]
        return "000000" if dev.shown != "000000" else "111111"
    t = mwlink.open_transport("ble", name, 10.0, ask_code=ask, scan_fn=dev.scan_fn(),
                              link_factory=dev.link, scan_s=0, **kw)
    return t, asked


def wait_saved(ex, w, limit=100):
    for _ in range(limit):
        for ev in ex.step():
            if ev.startswith("saved "):
                return ev
        w.pump(0.05)
    return None


def test_session_and_exchange():
    print("session, requests and a file over simulated Bluetooth")
    dev = SimBleDevice()
    codes, status, logs = [], [], []
    tr, asked = open_ble(dev, typed=("wrong", "right"), on_code=lambda e, n: codes.append((e, n)),
                         on_status=status.append)
    check([a[0] for a in asked] == [0, 1] and asked[0][1] == 3, "asked twice, 3 tries: %r" % asked)
    check(codes == [("wrong", 2), ("ok", 2)], "code events %r" % codes)
    check(dev.connections == 2 and dev.aborts == [9], "v2: reconnected after ABORT 9 %r" % dev.aborts)
    check(len(set(dev.codes)) == 2 or dev.codes[0] == dev.codes[1], "a new code per connection")
    check(tr.device_id == "1A2B-3C4D", "device ID from CONFIRMED")
    check("ColdPunk 1A2B-3C4D" in tr.describe() and "MTU 247" in tr.describe(), tr.describe())
    w = mwlink.Wallet(tr, on_log=lambda lv, t: logs.append(t))
    tmp = tempfile.mkdtemp(prefix="mwble-")
    try:
        info = w.info()
        check(info["wallet"] == "borya" and info["caps"] & mwlink.CAP_BLE, "INFO over Bluetooth")
        check(w.ping(b"x" * 100) >= 0, "PING")
        ex = mwlink.Exchange(w, tmp)
        ex.wallet_name = info["wallet"]
        f = os.path.join(tmp, "borya_1789637203_outputs")
        with open(f, "wb") as fh:
            fh.write(b"Monero output export\x04" + os.urandom(60000))
        print("   ", ex.send(f))
        ev = wait_saved(ex, w)
        check(ev is not None and "keyImages" in ev, "result of a 60 KB file saved: %s" % ev)
        check(any("file received: 60021 bytes" in t for t in logs), "device LOG line %r" % logs)
        check(any(" KB of " in s for s in status), "progress 'X KB of Y KB' reported")
    finally:
        w.close()
        shutil.rmtree(tmp, ignore_errors=True)
    check(dev.close_seen, "device got the sealed CLOSE")


def test_refusals():
    print("refusals")
    for label, kw, typed, want, aborts in (
            ("v1 device 'Не совпадает'", dict(answer=False, hs=1), ("right",), "does not match", None),
            ("v1 3 wrong codes", dict(hs=1), ("wrong",), "typed wrong 3 times", [2]),
            ("v1 cancel", dict(hs=1), ("cancel",), "cancelled", [2]),
            ("v2 3 wrong codes", {}, ("wrong",), "typed wrong 3 times", [9, 9, 9]),
            ("v2 cancel", {}, ("cancel",), "cancelled", [2])):
        dev = SimBleDevice(**kw)
        try:
            open_ble(dev, typed=typed)
            check(False, "%s: open must fail" % label)
        except mwlink.LinkError as e:
            check(want in str(e), "%s: reason %s" % (label, e))
        if aborts is not None:
            check(dev.aborts == aborts, "%s: device got ABORT %r" % (label, dev.aborts))


def test_old_firmware():
    print("firmware 0.3.39 (handshake v1): code compared on the PC, 'Совпадает' on the device")
    dev = SimBleDevice(hs=1)
    codes = []
    tr, asked = open_ble(dev, typed=("wrong", "right"), on_code=lambda e, n: codes.append((e, n)))
    check(dev.connections == 1 and codes == [("wrong", 2), ("ok_press", 2)], "v1: one connection %r" % codes)
    w = mwlink.Wallet(tr)
    check(w.info()["wallet"] == "borya", "INFO over v1")
    w.close()


def test_choose_device():
    print("several devices")
    others = ["ColdPunk 9999-0000", "ColdPunk 7F3A"]
    dev = SimBleDevice(others=others)
    try:
        open_ble(dev)
        check(False, "several devices without choose must fail")
    except mwlink.LinkError as e:
        check("several devices" in str(e) and "--ble NAME" in str(e), "reason %s" % e)
    seen = []

    def choose(names):
        seen.append(list(names))
        return "ColdPunk 1A2B-3C4D"
    tr, _ = open_ble(SimBleDevice(others=others), choose=choose)
    check(seen and seen[0][0] == "ColdPunk 1A2B-3C4D" and len(seen[0]) == 3, "choice list %r" % seen)
    tr.close()
    tr, _ = open_ble(SimBleDevice(others=others), name="1a2b-3c4d")
    check(tr.dev_name == "ColdPunk 1A2B-3C4D", "picked by ID")
    tr.close()
    try:
        open_ble(SimBleDevice(), name="ColdPunk 0000-0000")
        check(False, "unknown name must fail")
    except mwlink.LinkError as e:
        check("not found" in str(e), "reason %s" % e)

    async def empty(_s):
        return {}
    try:
        mwlink.open_transport("ble", None, 10.0, scan_fn=empty, scan_s=0)
        check(False, "no device must fail")
    except mwlink.LinkError as e:
        check("no ColdPunk device" in str(e), "reason %s" % e)


def test_winrt_hint():
    print("broken winrt packages give the pip command")

    async def broken(_s):
        raise AttributeError("module 'winrt._winrt' has no attribute '_C_API'")
    try:
        mwlink.open_transport("ble", None, 10.0, scan_fn=broken, scan_s=0)
        check(False, "must fail")
    except mwlink.LinkError as e:
        check("_C_API" in str(e) and "--force-reinstall" in str(e), "hint: %s" % e)


def test_link_lost():
    print("the radio link breaks")
    dev = SimBleDevice()
    tr, _ = open_ble(dev)
    w = mwlink.Wallet(tr)
    w.info()
    dev.drop()
    time.sleep(0.1)
    try:
        w.info()
        check(False, "INFO after the link broke must fail")
    except mwlink.LinkDisconnected as e:
        check("lost" in str(e), "reason %s" % e)
    w.close()


def test_cli():
    print("command line")
    try:
        mwlink.main(["--ble", "--audio", "info"])
        check(False, "--ble and --audio together must fail")
    except SystemExit:
        pass
    dev = SimBleDevice()
    old = (ble_transport._default_scan, ble_transport._default_link, ble_transport._ask_console)
    ble_transport._default_scan = lambda s: dev.scan_fn()(s)
    ble_transport._default_link = dev.link
    ble_transport._ask_console = lambda i, n, nm: dev.shown
    ble_transport.SCAN_S = 0
    try:
        rc = mwlink.main(["--ble", "1A2B-3C4D", "--quiet", "info"])
        check(rc == 0, "mwlink --ble 1A2B-3C4D info -> 0 (%r)" % rc)
        check(dev.close_seen, "CLI closed the session")
        dev.close_seen = False
        dev.__init__()
        rc = mwlink.main(["--ble", "--quiet", "info"])
        check(rc == 0 and dev.close_seen, "mwlink --ble info (scan, one device) -> 0 (%r)" % rc)
        rc = mwlink.main(["--ble-list"])
        check(rc == 0, "--ble-list")
    finally:
        ble_transport._default_scan, ble_transport._default_link, ble_transport._ask_console = old


def test_gui():
    print("mwlink_gui: transport 'ble' with the code dialog (fake tkinter)")
    sys.path.insert(0, os.path.join(HERE, "tests", "faketk"))
    for m in [m for m in sys.modules if m == "tkinter" or m.startswith("tkinter.")]:
        del sys.modules[m]
    import tkinter as tk           # the fake
    import ble_dialogs
    import importlib
    importlib.reload(ble_dialogs)
    import mwlink_gui
    dev = SimBleDevice()
    old = (ble_transport._default_scan, ble_transport._default_link)
    ble_transport._default_scan = lambda s: dev.scan_fn()(s)
    ble_transport._default_link = dev.link
    ble_transport.SCAN_S = 0
    root = tk.Tk()
    app = mwlink_gui.App(root)
    tmp = tempfile.mkdtemp(prefix="mwble-gui-")
    try:
        app.folder.set(tmp)
        app.kind.set("ble")
        app.btn_connect.invoke()
        dlg = None
        end = time.monotonic() + 10
        while time.monotonic() < end and dlg is None:
            root.run_for(0.05)
            dlg = app.worker.ble_ask.window
        check(dlg is not None, "code dialog shown")
        if dlg is not None:
            check(dev.shown is not None, "device shows its code")
            dlg._mw_var.set(dev.shown)
            dlg._mw_ok()
        end = time.monotonic() + 10
        while time.monotonic() < end and app.conn_state != "connected":
            root.run_for(0.05)
        check(app.conn_state == "connected", "GUI connected over Bluetooth")
        con = app.console.get("1.0", "end")
        check("Bluetooth ColdPunk 1A2B-3C4D" in con, "transport in the log")
        check(dev.shown not in con, "the code is never written to the log")
        app.btn_disconnect.invoke()
        end = time.monotonic() + 5
        while time.monotonic() < end and not dev.close_seen:
            root.run_for(0.05)
        check(dev.close_seen, "GUI disconnect closes the session")
    finally:
        app._on_close()
        root.run_for(0.4)
        ble_transport._default_scan, ble_transport._default_link = old
        shutil.rmtree(tmp, ignore_errors=True)


def test_pairing():
    print("pairing (0.3.41): offer, tick on the device, then no code; forgotten; fake device")
    tmp = tempfile.mkdtemp(prefix="mwpair-")
    try:
        store = pairing.PairStore(os.path.join(tmp, "p", "pairing.json"))
        dev = SimBleDevice(pair=True, tick=True)
        status = []
        tr, asked = open_ble(dev, pairing=store, on_status=status.append)
        check(len(asked) == 1 and not tr.paired, "first time: the code")
        check(len(dev.offers) == 1 and dev.offers[0][0] == store.key()[1], "offer with this PC's key")
        w = mwlink.Wallet(tr)
        check(w.info()["wallet"] == "borya", "INFO after the offer")
        w.close()
        recs = store.devices("ble")
        check(len(recs) == 1 and recs[0]["device_id"] == "1A2B-3C4D" and
              bytes.fromhex(recs[0]["dev_pub"]) == dev.dev_pub(), "PAIRED kept: %r" % recs)
        check(any("remembered" in x for x in status), "status says remembered")
        if os.name != "nt":
            check(os.stat(store.path).st_mode & 0o077 == 0, "pairing file is private (0600)")
        # 2: paired, no code
        tr, asked = open_ble(dev, pairing=store)
        check(asked == [] and tr.paired and dev.paired_sessions == 1, "paired: no code asked")
        check("paired" in tr.describe(), tr.describe())
        w = mwlink.Wallet(tr)
        check(w.info()["wallet"] == "borya", "INFO in a paired session")
        w.close()
        check(len(dev.offers) == 1, "no offer in a paired session")
        # 3: the device forgot this PC (Settings -> Paired PCs): ABORT 10 -> code
        dev.pcs.clear()
        dev.tick = False
        tr, asked = open_ble(dev, pairing=store)
        check(len(asked) == 1 and not tr.paired and 10 in dev.aborts, "forgotten: the code again")
        tr.close()
        check(store.devices("ble") == [], "the stale record is dropped")
        # 4: a device that does not prove the kept key: refused, no code asked
        store.remember("ble", pairing.pair.pub(os.urandom(32)), device_id="1A2B-3C4D",
                       name=dev.name)
        dev.tick = True
        dev.pcs[pairing.pair.pc_id(store.key()[1])] = (store.key()[1], "x")
        dev.dev_priv = os.urandom(32)
        asked = []
        try:
            open_ble(dev, pairing=store)
            check(False, "fake device must be refused")
        except mwlink.LinkError as e:
            check("NOT prove" in str(e), "fake device: %s" % e)
        # 5: no pairing (old firmware 0.3.40: INFO without the flag): code, no offer
        dev2 = SimBleDevice()
        store2 = pairing.PairStore(os.path.join(tmp, "q.json"))
        tr, asked = open_ble(dev2, pairing=store2)
        check(len(asked) == 1, "0.3.40 device: code")
        tr.close()
        check(not os.path.exists(store2.path), "no key file made for a device that cannot pair")
        # 6: forget all
        check(store.forget_all() and not os.path.exists(store.path), "forget_all removes the file")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    test_cli()
    test_session_and_exchange()
    test_refusals()
    test_old_firmware()
    test_choose_device()
    test_winrt_hint()
    test_link_lost()
    test_pairing()
    test_gui()
    print("%s: %d failure(s)" % ("FAIL" if FAILS else "OK", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
