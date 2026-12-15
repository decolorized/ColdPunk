"""Tests of pairing.py file protection (ble_client.md §7.6): encrypted file
version 2, conversion of a version 1 file, a copy that cannot be opened is
never overwritten, tampering, forget_all. The Windows TPM/DPAPI code cannot run
here: it is replaced by a fake that binds the key to a fake "PC" and checked
only for "not available" on other systems. Run: python3 test_pairing_store.py"""
import base64
import json
import os
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ.pop("COLDPUNK_PAIRING_PROTECT", None)
import pairing  # noqa: E402
from pairing import PairStore, PairingLocked  # noqa: E402

DEV1, DEV2 = bytes(range(1, 33)), bytes(range(40, 72))


class FakeKeyringModule:
    """Stands in for the "keyring" package; .store is one user's keyring."""
    def __init__(self):
        self.store = {}

    class _KR:
        priority = 5

    def get_keyring(self):
        return self._KR()

    def set_password(self, s, u, p):
        self.store[(s, u)] = p

    def get_password(self, s, u):
        return self.store.get((s, u))

    def delete_password(self, s, u):
        self.store.pop((s, u), None)


class FakeMachine(pairing._Protect):
    """Like DPAPI/TPM: the key is sealed for one "PC"; another PC cannot open it."""
    name = "tpm"

    def __init__(self):
        self.pc = "A"
        self.deleted = []

    def available(self):
        return True

    def wrap(self, fk, meta):
        meta["tpm_key"] = "k"
        meta["tpm"] = base64.b64encode(self.pc.encode() + bytes(fk)).decode()

    def unwrap(self, meta):
        raw = base64.b64decode(meta["tpm"])
        if raw[:1] != self.pc.encode():
            raise PairingLocked("bound to the TPM of another PC")
        return raw[1:]

    def destroy(self, meta):
        self.deleted.append(meta.get("tpm_key"))


def setup(kind):
    kr = FakeKeyringModule()
    pairing._BACKENDS["keyring"]._kr = lambda: kr
    pairing._BACKENDS["keyring"]._ok = None
    fm = FakeMachine()
    pairing._BACKENDS["tpm"] = fm
    os.environ["COLDPUNK_PAIRING_PROTECT"] = kind
    return kr, fm


def tmpfile():
    d = tempfile.mkdtemp()
    return os.path.join(d, "pairing.json")


def raw(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def test_windows_backends_off_here():
    if os.name == "nt":
        return
    assert not pairing._Dpapi().available()
    assert not pairing._Tpm(pairing._Dpapi()).available()


def test_auto_without_anything_is_plain():
    os.environ["COLDPUNK_PAIRING_PROTECT"] = "auto"
    pairing._BACKENDS["keyring"]._kr = lambda: (_ for _ in ()).throw(ImportError("no keyring"))
    pairing._BACKENDS["keyring"]._ok = None
    if os.name != "nt":
        assert pairing.choose_protection() == "none"
    p = tmpfile()
    st = PairStore(p)
    st.remember("ble", DEV1, device_id="AB12")
    assert raw(p)["version"] == 1 and st.protection == "none"


def test_keyring_roundtrip_and_no_secret_in_file():
    kr, _ = setup("keyring")
    p = tmpfile()
    st = PairStore(p)
    priv, pub = st.key()
    st.remember("ble", DEV1, device_id="AB12", name="ColdPunk AB12")
    r = raw(p)
    assert r["version"] == 2 and r["protect"] == "keyring"
    text = open(p, encoding="utf-8").read()
    assert priv.hex() not in text and DEV1.hex() not in text and "AB12" not in text
    st2 = PairStore(p)
    assert st2.key(create=False) == (priv, pub)
    assert st2.candidates("ble", "AB12") == [DEV1]
    assert st2.protection == "keyring"


def test_v1_file_converted():
    setup("auto")
    if os.name == "nt":
        return
    p = tmpfile()
    os.environ["COLDPUNK_PAIRING_PROTECT"] = "none"
    st = PairStore(p)
    priv, _ = st.key()
    st.remember("audio", DEV2)
    assert raw(p)["version"] == 1
    os.environ["COLDPUNK_PAIRING_PROTECT"] = "auto"       # keyring now available
    st2 = PairStore(p)
    assert st2.candidates("audio") == [DEV2]
    r = raw(p)
    assert r["version"] == 2 and r["protect"] == "keyring" and priv.hex() not in json.dumps(r)
    assert PairStore(p).key(create=False)[0] == priv


def test_auto_prefers_tpm_like_and_never_downgrades():
    _, fm = setup("tpm")
    p = tmpfile()
    st = PairStore(p)
    st.remember("ble", DEV1, device_id="AB12")
    assert raw(p)["protect"] == "tpm"
    os.environ["COLDPUNK_PAIRING_PROTECT"] = "auto"
    if os.name != "nt":                      # auto here = keyring, lower rank: keep tpm
        st2 = PairStore(p)
        assert st2.candidates("ble", "AB12") == [DEV1]
        assert raw(p)["protect"] == "tpm"


def test_copied_file_is_locked_and_kept():
    _, fm = setup("tpm")
    p = tmpfile()
    st = PairStore(p)
    st.remember("ble", DEV1, device_id="AB12")
    before = open(p, "rb").read()
    fm.pc = "B"                              # the same file "on another PC"
    st2 = PairStore(p)
    for call in (lambda: st2.key(), lambda: st2.candidates("ble", "AB12"),
                 lambda: st2.remember("ble", DEV2, device_id="CD34"), lambda: st2.devices()):
        try:
            call()
            raise AssertionError("not locked")
        except PairingLocked as e:
            assert "forget-pairing" in str(e)
    assert st2.protection == "locked" and st2.locked
    assert open(p, "rb").read() == before    # never overwritten
    fm.pc = "A"
    assert PairStore(p).candidates("ble", "AB12") == [DEV1]


def test_keyring_entry_missing_is_locked():
    kr, _ = setup("keyring")
    p = tmpfile()
    PairStore(p).remember("audio", DEV2)
    kr.store.clear()                         # another user / PC: no such entry
    try:
        PairStore(p).candidates("audio")
        raise AssertionError("not locked")
    except PairingLocked as e:
        assert "keyring" in str(e)


def test_tamper_detected():
    setup("keyring")
    p = tmpfile()
    PairStore(p).remember("ble", DEV1, device_id="AB12")
    r = raw(p)
    box = bytearray(base64.b64decode(r["box"]))
    box[5] ^= 1
    r["box"] = base64.b64encode(bytes(box)).decode()
    with open(p, "w", encoding="utf-8") as f:
        json.dump(r, f)
    try:
        PairStore(p).candidates("ble", "AB12")
        raise AssertionError("tamper not seen")
    except PairingLocked as e:
        assert "altered" in str(e)
    r["protect"] = "none"                    # downgrade attempt
    with open(p, "w", encoding="utf-8") as f:
        json.dump(r, f)
    try:
        PairStore(p).devices()
        raise AssertionError("unknown protection accepted")
    except PairingLocked:
        pass


def test_damaged_plain_file_not_overwritten():
    setup("none")
    p = tmpfile()
    with open(p, "w") as f:
        f.write("{not json")
    st = PairStore(p)
    try:
        st.key()
        raise AssertionError("overwrote")
    except PairingLocked:
        pass
    assert open(p).read() == "{not json"


def test_forget_all_removes_outside_secret():
    kr, fm = setup("tpm")
    p = tmpfile()
    PairStore(p).remember("ble", DEV1, device_id="AB12")
    fm.pc = "B"
    st = PairStore(p)
    assert st.protection == "locked"
    assert st.forget_all() and not os.path.exists(p)
    assert fm.deleted == ["k"]
    fm.pc = "B"
    st.key()                                 # a fresh start works on "B"
    assert raw(p)["protect"] == "tpm"
    kr2, _ = setup("keyring")
    p2 = tmpfile()
    PairStore(p2).key()
    assert kr2.store
    PairStore(p2).forget_all()
    assert not kr2.store


def test_explicit_unavailable_protection_fails_closed():
    setup("dpapi")
    if os.name == "nt":
        return
    st = PairStore(tmpfile())
    try:
        st.key()
        raise AssertionError("dpapi off-Windows accepted")
    except OSError as e:
        assert "not available" in str(e)
    assert not os.path.exists(st.path)


def test_switch_protection_explicitly():
    kr, fm = setup("tpm")
    p = tmpfile()
    st = PairStore(p)
    priv, _ = st.key()
    os.environ["COLDPUNK_PAIRING_PROTECT"] = "keyring"
    st2 = PairStore(p)
    assert st2.key(create=False)[0] == priv
    assert raw(p)["protect"] == "keyring" and fm.deleted == ["k"]


def test_auto_tpm_refusing_falls_back():
    kr, fm = setup("auto")
    def bad(fk, meta):
        raise OSError("TPM create key: 0x80280400")
    fm.wrap = bad
    order = pairing.choose_protection
    pairing.choose_protection = lambda want=None: ("tpm" if fm.available() and getattr(fm, "_ok", True) is not False else "keyring")
    try:
        p = tmpfile()
        PairStore(p).key()
        assert raw(p)["protect"] == "keyring"
    finally:
        pairing.choose_protection = order


def main():
    fails = 0
    saved = dict(pairing._BACKENDS)
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("%-50s ok" % name)
            except Exception:
                fails += 1
                print("%-50s FAIL" % name)
                traceback.print_exc()
            finally:
                pairing._BACKENDS.clear()
                pairing._BACKENDS.update(saved)
                os.environ.pop("COLDPUNK_PAIRING_PROTECT", None)
    print("%d failures" % fails)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
