"""Bluetooth (BLE) transport for mwlink (0.3.40): the link protocol 3 over the
CPB1 BLE link, tools/docs/ble_link.md and tools/docs/ble_client.md.

Open the wallet on the device and choose "Обмен по Bluetooth" there: the
device advertises as "ColdPunk <ID>" (or "ColdPunk XXXX" without the ID) for
120 s. This side scans, connects WITHOUT pairing and asks the user to TYPE
the 6-digit code shown on the device screen.

Handshake v2 (firmware 0.3.40+, INFO byte 4 = 2): the DEVICE checks the code
(PAKE): the code never goes over the radio, nothing is pressed on the device.
A wrong code ends the connection; this side reconnects and the device shows
a NEW code (3 tries; the device stops being visible after 3 failures).
Handshake v1 (firmware 0.3.39): the old way - the code is compared here
(3 tries) and the user presses "Совпадает" on the device.
Pairing (0.3.41, optional): after a session with the code this side offers
the device to remember this PC (pairing.py keeps the keys). When the user
ticks "Запомнить этот ПК" on the device, later connections need no code:
both sides prove their static keys, so neither can be swapped. A device that
forgot this PC answers ABORT 10 and the code is asked as usual; a device that
does not prove the key kept for it is refused (no fallback).
From then on every protocol-3 message (PING, INFO, PUT, GET, REQ, LOG ...)
travels sealed (ChaCha20-Poly1305) inside CPB1 records, so Wallet / Exchange
of mwlink.py work as over USB.

The protocol engine is the reference client of tools/ble_link
(cpb1_client.py, cpb1_ref.py); this file runs it on its own asyncio thread and
gives mwlink the blocking send(msg) / recv(timeout) interface.

Dependencies: cryptography, bleak (pip install bleak cryptography).
"""
import asyncio
import concurrent.futures
import os
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_REF = os.path.normpath(os.path.join(_HERE, "..", "..", "ble_link"))
if _REF not in sys.path:
    sys.path.insert(0, _REF)

from cpb1_client import (Cpb1Client, Cpb1Error, E_TRANSPORT, E_ABORT,  # noqa: E402
                         E_WRONG_DEVICE, E_REJECTED, E_CRYPTO, E_TIMEOUT, E_CLOSED,
                         E_CODE, E_CANCELLED, E_UNPAIRED, E_PAIR_FAIL)
from cpb1_ref import NAME_PREFIX, INFO_PAIR, name_id   # noqa: E402

PROGRAM = "mwlink"
SCAN_S = 6.0            # advertising every 100 ms: a few seconds find it
CONNECT_S = 30.0        # GATT connect + service discovery + INFO read
CODE_TRIES = Cpb1Client.CODE_TRIES

ERROR_TEXT = {
    E_TRANSPORT: "transport error",
    E_ABORT: "the device stopped the session",
    E_WRONG_DEVICE: "another device answered (name / ID do not match)",
    E_REJECTED: "the device says the code does not match ('Не совпадает' was pressed)",
    # v2: E_CODE after CODE_TRIES connections with a wrong code (see _open)
    E_CRYPTO: "check failed (data damaged or forged)",
    E_TIMEOUT: "timeout",
    E_CLOSED: "the device closed the link",
    E_CODE: "the code was typed wrong %d times - this may be a different device" % CODE_TRIES,
    E_CANCELLED: "cancelled",
    E_UNPAIRED: "the device does not know this PC any more (pairing removed on it)",
    E_PAIR_FAIL: ("the device did NOT prove the pairing key kept for it: this is not the paired "
                  "device (or it was reset). Nothing was sent. If you reset the device, forget "
                  "the pairing on this PC (mwlink --forget-pairing) and connect with the code"),
}


# 'winrt._winrt' has no attribute '_C_API' and the like: the winrt-* packages
# bleak installs on Windows are of mixed versions.
WINRT_HINT = ("\nThe Windows Bluetooth packages are of mixed versions; update them together:\n"
              "py -m pip install -U --force-reinstall bleak winrt-runtime "
              "winrt-Windows.Devices.Bluetooth winrt-Windows.Devices.Bluetooth.Advertisement "
              "winrt-Windows.Devices.Bluetooth.GenericAttributeProfile "
              "winrt-Windows.Devices.Enumeration winrt-Windows.Devices.Radios "
              "winrt-Windows.Foundation winrt-Windows.Foundation.Collections "
              "winrt-Windows.Storage.Streams")


def _link_errors():
    import mwlink
    return mwlink.LinkError, mwlink.LinkTimeout, mwlink.LinkDisconnected


def describe_error(e):
    """User text of a Cpb1Error."""
    base = ERROR_TEXT.get(getattr(e, "code", 0), "error")
    text = str(e)
    return base if not text or text == base else "%s: %s" % (base, text)


class _Loop:
    """An asyncio loop on its own daemon thread (bleak needs a running loop;
    mwlink and the GUIs are blocking / Tk code)."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._main, name="cpb1", daemon=True)
        self.thread.start()

    def _main(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def run(self, coro, timeout=None):
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return fut.result(timeout)
        except concurrent.futures.TimeoutError:
            fut.cancel()
            raise

    def stop(self):
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        if threading.current_thread() is not self.thread:
            self.thread.join(timeout=5)


def _default_scan(seconds):
    from cpb1_client import scan
    return scan(seconds)


def _default_link(device):
    from cpb1_client import BleakLink
    return BleakLink(device)


def list_devices(seconds=SCAN_S, scan_fn=None):
    """Nearby CPB1 devices: [(name, rssi)], strongest first. Needs bleak."""
    lp = _Loop()
    try:
        found = lp.run((scan_fn or _default_scan)(seconds), seconds + 15)
    finally:
        lp.stop()
    return sorted(((n, r) for n, (_d, r) in found.items()), key=lambda x: -(x[1] or -999))


def _matches(name, want):
    """--ble NAME: the whole advertised name, or only its ID part."""
    if name == want:
        return True
    w = want.strip().upper()
    if w.startswith(NAME_PREFIX.upper()):
        w = w[len(NAME_PREFIX):]
    return bool(w) and name[len(NAME_PREFIX):] == w


class BleTransport:
    """mwlink transport: send(msg) / recv(timeout) of protocol-3 messages.

    device      advertised name ("ColdPunk 1A2B-3C4D") or its ID; None = scan and
                take the only one found (several: choose(names) -> name | None)
    ask_code    ask_code(try_no, tries, name) -> str (typed from the DEVICE screen)
                or None = cancel. Called on a worker thread; it may block.
                v2: each try is a new connection, the device shows a NEW code.
    on_code     on_code("ok" | "wrong" | "format", tries_left)
    on_status   short state lines (scan, connect, progress), optional
    pairing     pairing.PairStore or None (0.3.41): paired devices connect without
                the code; after a code session the device is offered to remember this PC
    scan_fn / link_factory   tests: a scan coroutine and a GATT link stand-in
    """
    name = "ble"

    def __init__(self, device=None, timeout=30.0, ask_code=None, on_code=None, on_status=None,
                 choose=None, scan_s=SCAN_S, scan_fn=None, link_factory=None, pairing=None):
        LinkError, _, _ = _link_errors()
        self.timeout = max(float(timeout), 30.0)    # a PUT of 256 KB takes ~10..60 s
        self.port = "ble"
        self.on_status = on_status
        self._ask = ask_code or _ask_console
        self._on_code = on_code
        self._choose = choose
        self._last_prog = None
        self.client = None
        self.link = None
        self.dev_name = None
        self.device_id = None
        self.pairing = pairing
        self.paired = False          # this session: no code, the pairing keys
        self._lp = _Loop()
        try:
            self._open(device, scan_s, scan_fn or _default_scan, link_factory or _default_link)
        except LinkError:
            self._shutdown()
            raise
        except Exception as e:      # bleak / OS errors
            self._shutdown()
            if isinstance(e, ImportError):
                raise
            raise LinkError("Bluetooth: %s%s" % (e, WINRT_HINT if "winrt" in str(e) else ""))

    # ---- opening
    def _status(self, text):
        if self.on_status:
            try:
                self.on_status(text)
            except Exception:
                pass

    def _open(self, want, scan_s, scan_fn, link_factory):
        LinkError, _, _ = _link_errors()
        self._status("Bluetooth: looking for the device (%d s)..." % scan_s)
        found = self._lp.run(scan_fn(scan_s), scan_s + 15)
        names = sorted(found, key=lambda n: -(found[n][1] or -999))
        if want:
            hits = [n for n in names if _matches(n, want)]
            if not hits:
                raise LinkError("Bluetooth: '%s' not found%s. Is 'Обмен по Bluetooth' open on the "
                                "device?" % (want, (" (found: %s)" % ", ".join(names)) if names else ""))
            name = hits[0]
        elif not names:
            raise LinkError("Bluetooth: no ColdPunk device found. Open the wallet, choose "
                            "'Обмен по Bluetooth' on the device and keep it near the PC")
        elif len(names) == 1:
            name = names[0]
        else:
            name = self._choose(names) if self._choose else None
            if not name:
                raise LinkError("Bluetooth: several devices found (%s); pick one%s"
                                % (", ".join(names), "" if self._choose else " with --ble NAME"))
        self.dev_name = name
        self._wrong = 0
        if self._paired_first(name, found[name][0], link_factory):
            return
        for try_no in range(CODE_TRIES):
            try:
                self._connect_once(name, found[name][0], link_factory, try_no)
                return
            except Cpb1Error as e:
                v2 = getattr(self.link, "hs", 2) != 1
                self._drop_link()
                if not (v2 and e.code == E_CODE) or try_no == CODE_TRIES - 1:
                    if v2 and e.code == E_CODE:
                        raise LinkError("Bluetooth: %s" % ERROR_TEXT[E_CODE])
                    raise LinkError("Bluetooth: %s" % describe_error(e))
                self._status("Bluetooth: wrong code; the device shows a NEW code, reconnecting...")

    def _paired_first(self, name, devobj, link_factory):
        """0.3.41: a device this PC is paired with connects without the code.
        True = connected; False = go on with the code."""
        LinkError, _, _ = _link_errors()
        if not self.pairing:
            return False
        try:
            nid = name_id(name)
        except ValueError:
            nid = None
        try:
            cands = self.pairing.candidates("ble", nid)
        except Exception as e:      # a locked file (another PC / user): the code as usual
            self._status("Bluetooth: pairing not used: %s" % e)
            cands = []
        if not cands:
            return False
        try:
            self._connect_once(name, devobj, link_factory, 0, pair_devs=cands)
        except Cpb1Error as e:
            self._drop_link()
            if e.code == E_UNPAIRED:
                if nid:
                    try:
                        self.pairing.forget("ble", device_id=nid)
                    except Exception:
                        pass
                self._status("Bluetooth: the device does not know this PC any more; "
                             "type the code from its screen")
                return False
            raise LinkError("Bluetooth: %s" % describe_error(e))
        if self.client is not None and self.client.paired:
            self.paired = True
            self._status("Bluetooth: connected to the paired device %s (no code)" % name)
            return True
        return False        # the device cannot pair (INFO): the code as usual

    def _on_paired(self, dev_pub):
        """The user ticked "Запомнить этот ПК" on the device."""
        try:
            self.pairing.remember("ble", dev_pub, device_id=self.device_id, name=self.dev_name)
            self._status("Bluetooth: the device remembered this PC - next time no code")
        except Exception as e:
            self._status("Bluetooth: could not save the pairing: %s" % e)

    def _drop_link(self):
        try:
            if self.link is not None:
                self._lp.run(self.link.disconnect(), 5)
        except Exception:
            pass
        self.client = None
        self.link = None

    def _connect_once(self, name, devobj, link_factory, try_no, pair_devs=None):
        LinkError, _, _ = _link_errors()
        self._status("Bluetooth: connecting to %s..." % name)
        link = link_factory(devobj)
        self.link = link
        try:
            self._lp.run(link.open(), CONNECT_S)
        except Cpb1Error as e:
            raise LinkError("Bluetooth: %s" % describe_error(e))
        except concurrent.futures.TimeoutError:
            raise LinkError("Bluetooth: %s does not answer the connection" % name)
        except Exception as e:
            raise LinkError("Bluetooth: could not connect to %s: %s" % (name, e))

        loop = self._lp.loop

        async def ask(i):
            return await loop.run_in_executor(None, self._ask, i, CODE_TRIES, name)

        def on_code(ev):
            if ev == "wrong":
                self._wrong += 1
            if self._on_code:
                try:
                    self._on_code(ev, CODE_TRIES - self._wrong)
                except Exception:
                    pass

        hs = getattr(link, "hs", 2)
        can_pair = hs == 2 and bool(getattr(link, "info_flags", 0) & INFO_PAIR) and self.pairing
        if pair_devs and not can_pair:
            pair_devs = None
        key = None
        if can_pair:
            try:
                key = self.pairing.key()
                from pairing import pc_name
                pcn = pc_name()
            except Exception as e:      # an unwritable store: no pairing, the code as usual
                self._status("Bluetooth: pairing store not usable (%s)" % e)
                key, pair_devs = None, None

        def on_paired(dev_pub):
            self._on_paired(dev_pub)

        async def make():
            return Cpb1Client(link, name, program=PROGRAM, ask_code=ask, on_code=on_code,
                              on_progress=self._progress, hs=hs, try_no=try_no,
                              pair_key=key, pair_devs=pair_devs, pc_name=pcn if key else None,
                              on_paired=on_paired if key else None)
        self.client = self._lp.run(make(), 5)
        if pair_devs:
            self._status("Bluetooth: connected to %s, checking the pairing..." % name)
        else:
            self._status("Bluetooth: connected to %s, type the code from its screen" % name)
        wait = (Cpb1Client.T_CODE + Cpb1Client.T_HELLO_R + Cpb1Client.T_CONFIRMED if hs == 2
                else Cpb1Client.T_HELLO_R + Cpb1Client.T_SAS) + 15
        try:
            self.device_id = self._lp.run(self.client.connect(), wait)
        except concurrent.futures.TimeoutError:
            raise LinkError("Bluetooth: no answer from the device")

    def _progress(self, way, done, total):
        if not self.on_status:
            return
        text = "%s %d KB of %d KB" % ("sent" if way == "out" else "received",
                                      (done + 1023) // 1024, (total + 1023) // 1024)
        if text != self._last_prog:
            self._last_prog = text
            self._status(text)

    # ---- mwlink transport interface
    def describe(self):
        mtu = getattr(self.link, "mtu", 0)
        return "Bluetooth %s (ID %s, MTU %d%s)" % (self.dev_name, self.device_id or "?", mtu,
                                                  ", paired, no code" if self.paired else "")

    def send(self, msg):
        _, _, LinkDisconnected = _link_errors()
        try:
            self._lp.run(self.client.send_link(bytes(msg)), max(self.timeout, 120.0))
        except Cpb1Error as e:
            raise LinkDisconnected("Bluetooth: %s" % describe_error(e))
        except concurrent.futures.TimeoutError:
            raise LinkDisconnected("Bluetooth: the device stopped taking data")

    def recv(self, timeout=None):
        _, LinkTimeout, LinkDisconnected = _link_errors()
        t = self.timeout if timeout is None else max(0.01, float(timeout))
        try:
            return self._lp.run(self.client.recv_link(t), t + 5)
        except Cpb1Error as e:
            if e.code == E_TIMEOUT and not self.client.failed:
                raise LinkTimeout("timeout waiting for the device over Bluetooth")
            raise LinkDisconnected("Bluetooth: %s" % describe_error(e))
        except concurrent.futures.TimeoutError:
            raise LinkTimeout("timeout waiting for the device over Bluetooth")

    def close(self):
        self._shutdown()

    def _shutdown(self):
        try:
            if self.client is not None:
                self._lp.run(self.client.close(), 5)
            elif self.link is not None:
                self._lp.run(self.link.disconnect(), 5)
        except Exception:
            pass
        self.client = None
        self.link = None
        self._lp.stop()


def _ask_console(try_no, tries, name):
    """CLI: the code is typed from the device screen (it is never printed here)."""
    try:
        return input("Type the 6-digit code shown on %s (try %d of %d, empty = cancel): "
                     % (name, try_no + 1, tries)).strip() or None
    except (EOFError, KeyboardInterrupt):
        return None
