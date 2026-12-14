"""Microphone check for the sound link (2026-12-14).

Run it from any folder:   py mic_test.py      (or: python mic_test.py)
It writes into the CURRENT folder:
  mic_test.txt            - the report (Python, sound devices, levels)
  mic_default.wav         - 3 s from the default microphone (what monero-gui uses)
  mic_dev_N.wav           - 2 s from every other input device N
Speak or play something near the microphone while it records.
A peak of -180 dB = the file is all zeros (Windows gives silence: microphone
access for desktop apps is off, or the wrong / muted device).
"""
import os
import sys
import time
import traceback
import wave

FS = 48000
OUT = os.getcwd()
REPORT = os.path.join(OUT, "mic_test.txt")
lines = []


def log(s):
    lines.append(s)
    try:
        print(s, flush=True)
    except Exception:
        pass
    with open(REPORT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def save_wav(path, x):
    import numpy as np
    pcm = (np.clip(x, -1.0, 1.0) * 32767.0).astype("<i2").tobytes()
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(FS)
        w.writeframes(pcm)


def level(x):
    import numpy as np
    pk = float(np.max(np.abs(x))) if len(x) else 0.0
    rms = float(np.sqrt(np.mean(x.astype("float64") ** 2))) if len(x) else 0.0
    db = lambda v: 20.0 * np.log10(v + 1e-9)
    zeros = int(np.count_nonzero(x == 0))
    return "peak %.1f dBFS, rms %.1f dBFS, zero samples %d of %d" % (db(pk), db(rms), zeros, len(x))


def record(dev, seconds, name):
    import numpy as np
    import sounddevice as sd
    x = sd.rec(int(seconds * FS), samplerate=FS, channels=1, dtype="float32", device=dev)
    sd.wait()
    x = np.asarray(x[:, 0], np.float32)
    save_wav(os.path.join(OUT, name), x)
    return x


def main():
    log("mic_test %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
    log("python %s (%s)" % (sys.version.split()[0], sys.executable))
    log("folder %s" % OUT)
    try:
        import numpy as np  # noqa: F401
        import sounddevice as sd
    except Exception as e:
        log("IMPORT FAILED: %r  ->  pip install numpy sounddevice" % (e,))
        return
    log("sounddevice %s, PortAudio %s" % (sd.__version__, sd.get_portaudio_version()[1]))
    try:
        din, dout = sd.default.device
        log("default input %s, default output %s" % (din, dout))
    except Exception:
        din = None
    log("")
    log(str(sd.query_devices()))
    log("")
    log("recording 3 s from the DEFAULT microphone - speak now ...")
    try:
        x = record(None, 3.0, "mic_default.wav")
        log("default: " + level(x) + "  -> mic_default.wav")
    except Exception as e:
        log("default: FAILED %r" % (e,))
    seen = set()
    for i, d in enumerate(sd.query_devices()):
        if d.get("max_input_channels", 0) < 1:
            continue
        host = sd.query_hostapis(d["hostapi"])["name"]
        key = (d["name"], host)
        if key in seen:
            continue
        seen.add(key)
        log("device %d '%s' (%s): recording 2 s ..." % (i, d["name"], host))
        try:
            x = record(i, 2.0, "mic_dev_%d.wav" % i)
            log("  " + level(x) + "  -> mic_dev_%d.wav" % i)
        except Exception as e:
            log("  FAILED %r" % (e,))
    log("")
    log("done. A device with a peak above about -60 dBFS while you speak hears sound.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log(traceback.format_exc())
