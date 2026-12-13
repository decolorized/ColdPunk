"""Tk dialogs for the Bluetooth link (0.3.39, device-checked code 0.3.40) and the sound link, shared by mwlink_gui.py and
monero-gui.py: type the code from the device screen, pick one of several
devices. Both are non-blocking: they call done(value) once (None = cancel),
so a worker thread can wait on a threading.Event meanwhile.

UiAsk bridges a worker thread to these dialogs: the worker calls ask_code()
or choose(), which posts the dialog to the Tk thread (through `post`, e.g.
root.after or an event queue) and waits for the answer.
"""
import threading
import tkinter as tk
from tkinter import ttk


def code_dialog(root, name, try_no, tries, done, lang="ru"):
    ru = lang == "ru"
    win = tk.Toplevel(root)
    win.title("Код Bluetooth" if ru else "Bluetooth code")
    try:
        win.transient(root)
        win.resizable(False, False)
    except Exception:
        pass
    who = (" " + name) if name else ""
    text = (("Введите 6 цифр кода с экрана устройства%s.\n"
             "Устройство проверит код само (старая прошивка:\n"
             "потом нажмите на устройстве «Совпадает»).\n"
             "Попытка %d из %d.") if ru else
            ("Type the 6-digit code shown on the device%s.\n"
             "The device checks it itself (old firmware:\n"
             "then press 'Совпадает' on the device).\n"
             "Try %d of %d.")) % (who, try_no + 1, tries)
    ttk.Label(win, text=text, justify="left").pack(fill="x", padx=12, pady=(12, 6))
    var = tk.StringVar(value="")
    entry = ttk.Entry(win, textvariable=var, width=12, font=("Consolas", 16), justify="center")
    entry.pack(padx=12, pady=6)
    state = {"done": False}

    def finish(v):
        if state["done"]:
            return
        state["done"] = True
        try:
            win.destroy()
        except Exception:
            pass
        done(v)

    def ok(*_):
        v = "".join(ch for ch in var.get() if ch.isdigit())
        if len(v) == 6:
            finish(v)

    bar = ttk.Frame(win)
    bar.pack(fill="x", padx=12, pady=(6, 12))
    ttk.Button(bar, text="Отмена" if ru else "Cancel", command=lambda: finish(None)).pack(side="right")
    ttk.Button(bar, text="OK", command=ok).pack(side="right", padx=6)
    try:
        entry.bind("<Return>", ok)
        win.bind("<Escape>", lambda *_: finish(None))
        win.protocol("WM_DELETE_WINDOW", lambda: finish(None))
        entry.focus_set()
        win.grab_set()
    except Exception:
        pass
    win._mw_ok = ok             # tests
    win._mw_var = var
    win._mw_finish = finish
    return win


def choose_dialog(root, names, done, lang="ru"):
    ru = lang == "ru"
    win = tk.Toplevel(root)
    win.title("Выбор устройства" if ru else "Choose the device")
    try:
        win.transient(root)
    except Exception:
        pass
    ttk.Label(win, text=("Рядом несколько устройств. Выберите то, чьё имя на его экране:"
                         if ru else "Several devices are near. Pick the one whose screen shows "
                         "this name:")).pack(fill="x", padx=12, pady=(12, 6))
    var = tk.StringVar(value=names[0])
    for n in names:
        ttk.Radiobutton(win, text=n, value=n, variable=var).pack(anchor="w", padx=18)
    state = {"done": False}

    def finish(v):
        if state["done"]:
            return
        state["done"] = True
        try:
            win.destroy()
        except Exception:
            pass
        done(v)

    bar = ttk.Frame(win)
    bar.pack(fill="x", padx=12, pady=12)
    ttk.Button(bar, text="Отмена" if ru else "Cancel", command=lambda: finish(None)).pack(side="right")
    ttk.Button(bar, text="OK", command=lambda: finish(var.get())).pack(side="right", padx=6)
    try:
        win.protocol("WM_DELETE_WINDOW", lambda: finish(None))
        win.grab_set()
    except Exception:
        pass
    win._mw_var = var
    win._mw_finish = finish
    return win


class UiAsk:
    """post(fn) must run fn() on the Tk thread. ask_code / choose are called
    on worker threads and block until the user answers (or `limit` s)."""

    def __init__(self, root, post, lang="ru", limit=300.0):
        self.root, self.post, self.lang, self.limit = root, post, lang, limit
        self.window = None

    def _wait(self, show):
        ev = threading.Event()
        box = {"v": None}

        def done(v):
            box["v"] = v
            self.window = None
            ev.set()

        def run():
            self.window = show(done)
        self.post(run)
        if not ev.wait(self.limit):
            return None
        return box["v"]

    def ask_code(self, try_no, tries, name):
        return self._wait(lambda done: code_dialog(self.root, name, try_no, tries, done, self.lang))

    def choose(self, names):
        return self._wait(lambda done: choose_dialog(self.root, names, done, self.lang))

    def cancel(self):
        """Close a dialog still open (the device ended the handshake)."""
        def run():
            w = self.window
            if w is not None:
                w._mw_finish(None)
        self.post(run)
