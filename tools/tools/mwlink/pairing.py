"""Paired devices of this PC (0.3.41): the optional pairing of the wireless
links, tools/docs/ble_link.md §8.8, audio_link.md §10.8, ble_client.md §7.5.

After a session opened with the code, the program offers the device to
remember this PC (PAIR_OFFER with this PC's static X25519 key). When the user
ticks "Запомнить этот ПК" on the device, it answers PAIRED with its own static
key; both keys are kept here and on the device. Later connections need no
code: each side proves its static key (Noise-KK style), so neither the PC nor
the device can be swapped. Signing and exports are still confirmed on the
device as always.

The file holds this PC's PRIVATE pairing key and the device keys it trusts.
Since 2026-12-15 (file version 2, ble_client.md §7.6) it is encrypted, so a
copy of it does not work on another computer or under another user:

  tpm      Windows with a TPM 2.0: a random file key is wrapped by an RSA key
           that lives in the TPM ("Microsoft Platform Crypto Provider") and
           can never leave it, then sealed again with DPAPI (this user).
  dpapi    Windows without a usable TPM: the file key sealed with DPAPI
           (CryptProtectData, this Windows user on this PC).
  keyring  Linux / macOS with the "keyring" package and a real keyring
           (macOS Keychain, Secret Service / KWallet): the file key is kept in
           the keyring, not in the file.
  none     nothing above: version 1 plaintext JSON, mode 0600 (as in 0.3.41).

The content (key + device records) is encrypted and authenticated with
ChaCha20-Poly1305 under the file key, so the device records cannot be swapped
either. An old version 1 file is converted on first use. A file that cannot be
opened here (copied from another PC or user, TPM cleared, keyring entry gone)
is never overwritten: pairing is off until the user runs --forget-pairing and
pairs again with the code.

Default place: %APPDATA%\\ColdPunk\\pairing.json on Windows,
~/.coldpunk/pairing.json elsewhere; COLDPUNK_PAIRING=<path> overrides it,
COLDPUNK_PAIRING=off turns pairing off. COLDPUNK_PAIRING_PROTECT=auto (default)
|tpm|dpapi|keyring|none chooses the protection.
"""
import base64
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

VERSION = 1            # the plain content (and the whole file when not protected)
FILE_VERSION = 2       # the encrypted envelope
MAX_DEVICES = 32
PROTECTIONS = ("tpm", "dpapi", "keyring", "none")
_RANK = {"none": 0, "keyring": 1, "dpapi": 1, "tpm": 2}
_AAD = b"ColdPunk pairing v2|"
_ENTROPY = b"ColdPunk pairing v2"
TPM_PROVIDER = "Microsoft Platform Crypto Provider"
KEYRING_SERVICE = "ColdPunk pairing"
_FIX = "pairing is off. Run mwlink --forget-pairing and pair again with the code"


class PairingLocked(Exception):
    """The pairing file exists but cannot be opened on this PC / for this user."""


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


def _b64(b):
    return base64.b64encode(bytes(b)).decode("ascii")


def _unb64(s):
    return base64.b64decode(s.encode("ascii"), validate=True)


# --------------------------------------------------------------- protections
class _Protect:
    """wrap(file_key, meta) puts what is needed to get file_key back into meta
    (saved in the file); unwrap(meta) returns file_key or raises PairingLocked."""
    name = "none"

    def available(self):
        return True

    def wrap(self, file_key, meta):
        raise NotImplementedError

    def unwrap(self, meta):
        raise NotImplementedError

    def destroy(self, meta):
        """forget_all(): remove what lives outside the file (best effort)."""


class _Dpapi(_Protect):
    """CryptProtectData / CryptUnprotectData, user scope, no UI."""
    name = "dpapi"
    UI_FORBIDDEN = 0x1

    def __init__(self):
        self._ok = None

    def _api(self):
        import ctypes
        from ctypes import wintypes

        class BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        for fn in (crypt32.CryptProtectData, crypt32.CryptUnprotectData):
            fn.argtypes = [ctypes.POINTER(BLOB), ctypes.c_wchar_p, ctypes.POINTER(BLOB),
                           ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(BLOB)]
            fn.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        return ctypes, BLOB, crypt32, kernel32

    def _call(self, protect, data):
        ctypes, BLOB, crypt32, kernel32 = self._api()
        data = bytes(data)
        inb = ctypes.create_string_buffer(data, len(data))
        ent = ctypes.create_string_buffer(_ENTROPY, len(_ENTROPY))
        bin_ = BLOB(len(data), ctypes.cast(inb, ctypes.POINTER(ctypes.c_ubyte)))
        bent = BLOB(len(_ENTROPY), ctypes.cast(ent, ctypes.POINTER(ctypes.c_ubyte)))
        out = BLOB()
        if protect:
            ok = crypt32.CryptProtectData(ctypes.byref(bin_), "ColdPunk pairing", ctypes.byref(bent), None,
                                          None, self.UI_FORBIDDEN, ctypes.byref(out))
        else:
            ok = crypt32.CryptUnprotectData(ctypes.byref(bin_), None, ctypes.byref(bent), None,
                                            None, self.UI_FORBIDDEN, ctypes.byref(out))
        if not ok:
            raise OSError("DPAPI error %d" % ctypes.get_last_error())
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))

    def protect(self, data):
        return self._call(True, data)

    def unprotect(self, data):
        return self._call(False, data)

    def available(self):
        if self._ok is None:
            try:
                self._ok = os.name == "nt" and self.unprotect(self.protect(b"probe")) == b"probe"
            except Exception:
                self._ok = False
        return self._ok

    def wrap(self, file_key, meta):
        meta["dpapi"] = _b64(self.protect(file_key))

    def unwrap(self, meta):
        try:
            return self.unprotect(_unb64(meta["dpapi"]))
        except Exception as e:
            raise PairingLocked("the pairing file is sealed for another Windows user or PC "
                                "(DPAPI: %s)" % e)


class _Tpm(_Protect):
    """An RSA-2048 key in the TPM (CNG Platform Crypto Provider, this user):
    file_key -> RSA-OAEP in the TPM -> DPAPI. The TPM key never leaves the chip,
    so the file opens only on this PC; DPAPI also binds it to this user."""
    name = "tpm"
    NTE_BAD_KEYSET = 0x80090016
    SILENT = 0x40
    PAD_OAEP = 0x4

    def __init__(self, dpapi):
        self.dpapi = dpapi
        self._ok = None

    def _api(self):
        import ctypes
        from ctypes import wintypes

        class OAEP(ctypes.Structure):
            _fields_ = [("pszAlgId", ctypes.c_wchar_p), ("pbLabel", ctypes.c_void_p),
                        ("cbLabel", wintypes.ULONG)]
        nc = ctypes.WinDLL("ncrypt", use_last_error=True)
        H = ctypes.c_size_t                       # NCRYPT_*_HANDLE = ULONG_PTR
        nc.NCryptOpenStorageProvider.argtypes = [ctypes.POINTER(H), ctypes.c_wchar_p, wintypes.DWORD]
        nc.NCryptOpenKey.argtypes = [H, ctypes.POINTER(H), ctypes.c_wchar_p, wintypes.DWORD,
                                     wintypes.DWORD]
        nc.NCryptCreatePersistedKey.argtypes = [H, ctypes.POINTER(H), ctypes.c_wchar_p,
                                                ctypes.c_wchar_p, wintypes.DWORD, wintypes.DWORD]
        nc.NCryptSetProperty.argtypes = [H, ctypes.c_wchar_p, ctypes.c_void_p, wintypes.DWORD,
                                         wintypes.DWORD]
        nc.NCryptFinalizeKey.argtypes = [H, wintypes.DWORD]
        for fn in (nc.NCryptEncrypt, nc.NCryptDecrypt):
            fn.argtypes = [H, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                           wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
        nc.NCryptDeleteKey.argtypes = [H, wintypes.DWORD]
        nc.NCryptFreeObject.argtypes = [H]
        for fn in (nc.NCryptOpenStorageProvider, nc.NCryptOpenKey, nc.NCryptCreatePersistedKey,
                   nc.NCryptSetProperty, nc.NCryptFinalizeKey, nc.NCryptEncrypt, nc.NCryptDecrypt,
                   nc.NCryptDeleteKey, nc.NCryptFreeObject):
            fn.restype = ctypes.c_long            # SECURITY_STATUS
        return ctypes, wintypes, OAEP, nc, H

    @staticmethod
    def _chk(st, what):
        if st != 0:
            raise OSError("%s: 0x%08X" % (what, st & 0xFFFFFFFF))

    def _with_key(self, key_name, create, fn):
        ctypes, wintypes, OAEP, nc, H = self._api()
        prov, key = H(0), H(0)
        self._chk(nc.NCryptOpenStorageProvider(ctypes.byref(prov), TPM_PROVIDER, 0), "TPM provider")
        try:
            st = nc.NCryptOpenKey(prov, ctypes.byref(key), key_name, 0, self.SILENT)
            if st != 0:
                if not create or (st & 0xFFFFFFFF) != self.NTE_BAD_KEYSET:
                    self._chk(st, "TPM key")
                key = H(0)
                self._chk(nc.NCryptCreatePersistedKey(prov, ctypes.byref(key), "RSA", key_name, 0, 0),
                          "TPM create key")
                ln = wintypes.DWORD(2048)
                self._chk(nc.NCryptSetProperty(key, "Length", ctypes.byref(ln), 4, 0), "TPM key length")
                self._chk(nc.NCryptFinalizeKey(key, self.SILENT), "TPM finalize key")
            return fn(ctypes, wintypes, OAEP, nc, key)
        finally:
            if key.value:
                nc.NCryptFreeObject(key)
            nc.NCryptFreeObject(prov)

    def _crypt(self, key_name, data, encrypt, oaep_alg, create=False):
        def run(ctypes, wintypes, OAEP, nc, key):
            pad = OAEP(oaep_alg, None, 0)
            fn = nc.NCryptEncrypt if encrypt else nc.NCryptDecrypt
            src = bytes(data)
            inb = ctypes.create_string_buffer(src, len(src))
            outb = ctypes.create_string_buffer(512)
            n = wintypes.DWORD(0)
            self._chk(fn(key, inb, len(src), ctypes.byref(pad), outb, 512, ctypes.byref(n),
                         self.PAD_OAEP | self.SILENT), "TPM " + ("encrypt" if encrypt else "decrypt"))
            return outb.raw[:n.value]
        return self._with_key(key_name, create, run)

    def available(self):
        if self._ok is None:
            self._ok = False
            if os.name == "nt" and self.dpapi.available():
                try:
                    ctypes, _, _, nc, H = self._api()
                    prov = H(0)
                    if nc.NCryptOpenStorageProvider(ctypes.byref(prov), TPM_PROVIDER, 0) == 0:
                        nc.NCryptFreeObject(prov)
                        self._ok = True
                except Exception:
                    self._ok = False
        return self._ok

    def wrap(self, file_key, meta):
        name = meta.get("tpm_key") or "ColdPunk pairing " + secrets.token_hex(8)
        last = OSError("TPM")
        for alg in ("SHA256", "SHA1"):          # some TPMs only do OAEP with SHA-1
            try:
                ct = self._crypt(name, file_key, True, alg, create=True)
                if self._crypt(name, ct, False, alg) != bytes(file_key):
                    raise OSError("TPM round trip mismatch")
                meta.update(tpm_key=name, oaep=alg, tpm=_b64(self.dpapi.protect(ct)))
                return
            except OSError as e:
                last = e
        self.destroy({"tpm_key": name})
        raise last

    def unwrap(self, meta):
        try:
            ct = self.dpapi.unprotect(_unb64(meta["tpm"]))
        except Exception as e:
            raise PairingLocked("the pairing file is sealed for another Windows user or PC "
                                "(DPAPI: %s)" % e)
        try:
            return self._crypt(meta["tpm_key"], ct, False, meta.get("oaep", "SHA256"))
        except Exception as e:
            raise PairingLocked("the pairing file is bound to the TPM of another PC, or this "
                                "PC's TPM was cleared (%s)" % e)

    def destroy(self, meta):
        name = meta.get("tpm_key")
        if not name or os.name != "nt":
            return
        try:
            ctypes, _, _, nc, H = self._api()
            prov, key = H(0), H(0)
            if nc.NCryptOpenStorageProvider(ctypes.byref(prov), TPM_PROVIDER, 0) != 0:
                return
            try:
                if nc.NCryptOpenKey(prov, ctypes.byref(key), name, 0, self.SILENT) == 0:
                    nc.NCryptDeleteKey(key, self.SILENT)      # frees the handle too
            finally:
                nc.NCryptFreeObject(prov)
        except Exception:
            pass


class _Keyring(_Protect):
    """The file key in the OS keyring ("keyring" package): macOS Keychain,
    Secret Service, KWallet. Plaintext, null and fail keyrings (priority < 1)
    do not count."""
    name = "keyring"

    def __init__(self):
        self._ok = None

    def _kr(self):
        import keyring
        return keyring

    def available(self):
        if self._ok is None:
            try:
                kr = self._kr().get_keyring()
                prio = float(getattr(kr, "priority", 0) or 0)
                bad = any(w in type(kr).__name__.lower() for w in ("fail", "null", "plaintext"))
                self._ok = prio >= 1 and not bad
            except Exception:
                self._ok = False
        return self._ok

    def wrap(self, file_key, meta):
        user = meta.get("keyring_user") or "pairing-" + secrets.token_hex(8)
        self._kr().set_password(KEYRING_SERVICE, user, _b64(file_key))
        if self._kr().get_password(KEYRING_SERVICE, user) != _b64(file_key):
            raise OSError("the keyring did not keep the key")
        meta["keyring_user"] = user

    def unwrap(self, meta):
        try:
            v = self._kr().get_password(KEYRING_SERVICE, meta["keyring_user"])
        except Exception as e:
            raise PairingLocked("the OS keyring is not available (%s)" % e)
        if not v:
            raise PairingLocked("the pairing key is not in this user's keyring (file copied "
                                "from another PC or user, or the keyring entry was removed)")
        return _unb64(v)

    def destroy(self, meta):
        try:
            self._kr().delete_password(KEYRING_SERVICE, meta["keyring_user"])
        except Exception:
            pass


_DPAPI = _Dpapi()
_BACKENDS = {"dpapi": _DPAPI, "tpm": _Tpm(_DPAPI), "keyring": _Keyring()}


def protection_backend(name):
    return _BACKENDS.get(name)


def _wanted(want=None):
    return (want or os.environ.get("COLDPUNK_PAIRING_PROTECT") or "auto").lower()


def choose_protection(want=None):
    """The protection a new or converted file gets: COLDPUNK_PAIRING_PROTECT or
    auto (tpm > dpapi on Windows, keyring elsewhere, else none). An explicitly
    asked one that is not available raises OSError."""
    want = _wanted(want)
    if want == "none":
        return "none"
    if want != "auto":
        b = _BACKENDS.get(want)
        if b is None:
            raise OSError("COLDPUNK_PAIRING_PROTECT=%s: use auto, tpm, dpapi, keyring or none" % want)
        if not b.available():
            raise OSError("pairing protection %s is not available on this PC" % want)
        return want
    order = ("tpm", "dpapi") if os.name == "nt" else ("keyring",)
    for n in order:
        if _BACKENDS[n].available():
            return n
    return "none"


def _aead(key):
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key)


# --------------------------------------------------------------- the store
class PairStore:
    """Records: {"kind": "ble"|"audio", "dev_pub": hex, "device_id": str|None,
    "name": advertised name|None, "added": unix time}.

    protect: None = COLDPUNK_PAIRING_PROTECT / auto, or a name from PROTECTIONS.
    Every method but forget_all raises PairingLocked when the file exists and
    cannot be opened here; the file is then left untouched."""

    def __init__(self, path, protect=None):
        self.path = path
        self._want = protect
        self._mu = threading.RLock()
        self._data = None
        self._meta = None           # envelope fields of a protected file (+ "_fk")
        self._prot = None           # protection of the file on disk
        self._locked = None

    @property
    def protection(self):
        """Protection of the file on disk: tpm|dpapi|keyring|none, "locked", or
        None when there is no file yet."""
        with self._mu:
            try:
                self._load()
            except PairingLocked:
                return "locked"
            return self._prot

    @property
    def locked(self):
        """The reason the file cannot be used here, or None."""
        with self._mu:
            try:
                self._load()
            except PairingLocked as e:
                return str(e)
            return None

    # ---- file
    @staticmethod
    def _check_plain(d):
        if not isinstance(d, dict) or d.get("version") != VERSION:
            raise ValueError("version")
        if len(d["pc_priv"]) != 64 or not isinstance(d.get("devices"), list):
            raise ValueError("fields")
        bytes.fromhex(d["pc_priv"])
        return d

    def _lock(self, msg):
        self._locked = msg
        raise PairingLocked(msg)

    def _load(self):
        if self._data is not None:
            return self._data
        if self._locked:
            raise PairingLocked(self._locked)
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            self._lock("the pairing file %s cannot be read (%s); %s" % (self.path, e, _FIX))
        if isinstance(raw, dict) and raw.get("version") == FILE_VERSION:
            prot = raw.get("protect")
            b = _BACKENDS.get(prot)
            if b is None:
                self._lock("the pairing file uses an unknown protection %r; %s" % (prot, _FIX))
            try:
                fk = b.unwrap(raw)
            except PairingLocked as e:
                self._lock("%s; %s" % (e, _FIX))
            try:
                pt = _aead(fk).decrypt(_unb64(raw["nonce"]), _unb64(raw["box"]),
                                       _AAD + prot.encode())
                d = self._check_plain(json.loads(pt.decode("utf-8")))
            except Exception:
                self._lock("the pairing file %s is damaged or was altered; %s" % (self.path, _FIX))
            meta = {k: v for k, v in raw.items() if k not in ("box", "nonce")}
            meta["_fk"] = fk
            self._meta, self._prot = meta, prot
        else:
            try:
                d = self._check_plain(raw)
            except (ValueError, KeyError, TypeError):
                self._lock("the pairing file %s is damaged; %s" % (self.path, _FIX))
            self._meta, self._prot = None, "none"
        self._data = d
        self._upgrade()
        return d

    def _upgrade(self):
        """A version 1 (or weaker) file -> the chosen protection. Auto only goes
        up; an explicit COLDPUNK_PAIRING_PROTECT also converts down. A failure
        keeps the old file as it is."""
        try:
            want = choose_protection(self._want)
        except OSError:
            return
        cur = self._prot or "none"
        if want == cur or (_wanted(self._want) == "auto" and _RANK[want] <= _RANK[cur]):
            return
        try:
            self._save(protect=want)
        except Exception:
            pass

    def _save(self, protect=None):
        if protect is None:
            protect = self._prot or choose_protection(self._want)
        old_meta, old_prot = self._meta, self._prot
        meta = None
        if protect == "none":
            out = self._data
        else:
            meta = old_meta if (old_meta and old_prot == protect) else None
            if meta is None:
                fk = secrets.token_bytes(32)
                meta = {"version": FILE_VERSION, "protect": protect, "_fk": fk}
                try:
                    _BACKENDS[protect].wrap(fk, meta)
                except Exception:
                    # auto: a TPM that is there but refuses keys -> the next best
                    if _wanted(self._want) != "auto" or protect != "tpm":
                        raise
                    _BACKENDS["tpm"]._ok = False
                    return self._save(protect=choose_protection(self._want))
            nonce = secrets.token_bytes(12)
            box = _aead(meta["_fk"]).encrypt(nonce, json.dumps(self._data).encode("utf-8"),
                                             _AAD + protect.encode())
            out = {k: v for k, v in meta.items() if not k.startswith("_")}
            out.update(version=FILE_VERSION, protect=protect, nonce=_b64(nonce), box=_b64(box))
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
                json.dump(out, f, indent=1)
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            if meta is not None and meta is not old_meta:
                _BACKENDS[protect].destroy(meta)
            raise
        self._meta, self._prot = meta, protect
        if old_meta and old_prot and old_prot != protect:       # protection changed
            _BACKENDS[old_prot].destroy(old_meta)

    # ---- this PC's key
    def key(self, create=True):
        """(priv, pub) of this PC, created on first use (create=True); None if none."""
        with self._mu:
            d = self._load()
            if d is None:
                if not create:
                    return None
                self._data = {"version": VERSION, "pc_priv": secrets.token_bytes(32).hex(),
                              "devices": []}
                self._meta = self._prot = None
                try:
                    self._save()
                except Exception:
                    self._data = None
                    raise
                d = self._data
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
        """Every record and this PC's key: the file goes (a locked one too),
        with its TPM key or keyring entry."""
        with self._mu:
            meta = None
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict) and raw.get("version") == FILE_VERSION:
                    meta = raw
            except Exception:
                pass
            self._data = self._meta = self._prot = self._locked = None
            try:
                os.unlink(self.path)
                gone = True
            except FileNotFoundError:
                gone = False
            b = _BACKENDS.get(meta.get("protect")) if meta else None
            if b is not None:
                b.destroy(meta)
            return gone
