"""Paired devices of this PC (0.3.41): the optional pairing of the wireless
links, tools/docs/ble_link.md §8.8 and audio_link.md §10.8.

After a session opened with the code, the program offers the device to
remember this PC (PAIR_OFFER with this PC's static X25519 key). When the user
ticks "Запомнить этот ПК" on the device, it answers PAIRED with its own static
key; both keys are kept here and on the device. Later connections need no
code: each side proves its static key (Noise-KK style), so neither the PC nor
the device can be swapped. Signing and exports are still confirmed on the
device as always.

The file holds this PC's PRIVATE pairing key: whoever copies it can connect to
the paired devices without the code (not sign: that still needs the device).
It is written with mode 0600; "forget" removes records, forget_all() the file.

Default place: %APPDATA%\\ColdPunk\\pairing.json on Windows,
~/.coldpunk/pairing.json elsewhere; COLDPUNK_PAIRING=<path> overrides it,
COLDPUNK_PAIRING=off turns pairing off.
"""
import json
import os
import secrets
import socket
import sys
import tempfile
import threading
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_REF = os.path.normpath(os.path.join(_HERE, "..", "..", "ble_link"))
if _REF not in sys.path:
    sys.path.insert(0, _REF)

import pair  # noqa: E402  (tools/ble_link/pair.py)

VERSION = 1
MAX_DEVICES = 32


def default_path():
    env = os.environ.get("COLDPUNK_PAIRING")
    if env:
        return None if env.lower() in ("off", "0", "no", "none") else env
    if os.name == "nt" and os.environ.get("APPDATA"):
        return os.path.join(os.environ["APPDATA"], "ColdPunk", "pairing.json")
    return os.path.join(os.path.expanduser("~"), ".coldpunk", "pairing.json")


def default_store():
    """The store at the default place, or None when pairing is turned off."""
    p = default_path()
    return PairStore(p) if p else None


def pc_name():
    """What the device shows for this PC (printable ASCII, <= 32)."""
    try:
        n = socket.gethostname()
    except Exception:
        n = ""
    n = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in (n or "PC"))
    return n[:32] or "PC"


class PairStore:
    """Records: {"kind": "ble"|"audio", "dev_pub": hex, "device_id": str|None,
    "name": advertised name|None, "added": unix time}."""

    def __init__(self, path):
        self.path = path
        self._mu = threading.RLock()
        self._data = None

    # ---- file
    def _load(self):
        if self._data is not None:
            return self._data
        d = None
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if not isinstance(d, dict) or d.get("version") != VERSION:
                d = None
            else:
                bytes.fromhex(d["pc_priv"])
                if len(d["pc_priv"]) != 64 or not isinstance(d.get("devices"), list):
                    d = None
        except (OSError, ValueError, KeyError, TypeError):
            d = None
        self._data = d
        return d

    def _save(self):
        d = self._data
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, exist_ok=True)
        try:
            os.chmod(folder, 0o700)
        except OSError:
            pass
        fd, tmp = tempfile.mkstemp(prefix=".pairing-", dir=folder)
        try:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(d, f, indent=1)
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # ---- this PC's key
    def key(self, create=True):
        """(priv, pub) of this PC, created on first use (create=True); None if none."""
        with self._mu:
            d = self._load()
            if d is None:
                if not create:
                    return None
                d = self._data = {"version": VERSION, "pc_priv": secrets.token_bytes(32).hex(),
                                  "devices": []}
                self._save()
            priv = bytes.fromhex(d["pc_priv"])
            return priv, pair.pub(priv)

    def pc_id(self):
        k = self.key(create=False)
        return pair.pc_id(k[1]) if k else None

    # ---- devices
    def devices(self, kind=None):
        with self._mu:
            d = self._load()
            if d is None:
                return []
            return [dict(r) for r in d["devices"] if kind is None or r.get("kind") == kind]

    def candidates(self, kind, device_id=None):
        """Static keys to try for a paired HELLO: the records of that device
        (by its ID) when known, else all records of this transport."""
        recs = self.devices(kind)
        if device_id:
            hit = [r for r in recs if r.get("device_id") == device_id]
            if hit:
                recs = hit
            else:
                recs = [r for r in recs if not r.get("device_id")]
        out = []
        for r in recs:
            try:
                k = bytes.fromhex(r["dev_pub"])
            except (KeyError, ValueError):
                continue
            if len(k) == 32 and k not in out:
                out.append(k)
        return out

    def remember(self, kind, dev_pub, device_id=None, name=None):
        """The device answered PAIRED: keep its key (replaces the record of the
        same device ID or the same key)."""
        dev_pub = bytes(dev_pub)
        if len(dev_pub) != 32 or dev_pub == bytes(32):
            raise ValueError("bad device key")
        with self._mu:
            self.key()
            d = self._data
            keep = []
            for r in d["devices"]:
                same = r.get("kind") == kind and (r.get("dev_pub") == dev_pub.hex() or
                                                  (device_id and r.get("device_id") == device_id))
                if not same:
                    keep.append(r)
            keep.append({"kind": kind, "dev_pub": dev_pub.hex(), "device_id": device_id or None,
                         "name": name or None, "added": int(time.time())})
            d["devices"] = keep[-MAX_DEVICES:]
            self._save()

    def forget(self, kind=None, dev_pub=None, device_id=None):
        """Removes the matching records; returns how many."""
        with self._mu:
            d = self._load()
            if d is None:
                return 0
            keep, n = [], 0
            for r in d["devices"]:
                hit = (kind is None or r.get("kind") == kind) and \
                      (dev_pub is None or r.get("dev_pub") == bytes(dev_pub).hex()) and \
                      (device_id is None or r.get("device_id") == device_id)
                if hit:
                    n += 1
                else:
                    keep.append(r)
            if n:
                d["devices"] = keep
                self._save()
            return n

    def forget_all(self):
        """Every record and this PC's key: the file goes."""
        with self._mu:
            self._data = None
            try:
                os.unlink(self.path)
                return True
            except FileNotFoundError:
                return False
