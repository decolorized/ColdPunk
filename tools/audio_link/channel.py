# Channel impairments for CPA1 tests.  All signals float, full scale = 1.0.
import numpy as np
from scipy import signal as sps
FS = 48000
INBAND = (8953.125 - 1500.0) / (FS / 2)

def level_rms(x):
    return float(np.sqrt(np.mean(x[np.abs(x) > 0] ** 2)))

def add_noise(x, rms_inband, rng):
    """White noise whose in-band (1.5-9 kHz) RMS is `rms_inband`."""
    sigma = rms_inband / np.sqrt(INBAND)
    return x + rng.normal(0, sigma, len(x))

def speaker_mic(x):
    """Small speaker + MEMS mic: HP 2nd order 900 Hz, LP 4th order 9.5 kHz,
    +5 dB resonance near 3.2 kHz and a -6 dB dip near 6.5 kHz."""
    b, a = sps.butter(2, 900 / (FS / 2), "high"); y = sps.lfilter(b, a, x)
    b, a = sps.butter(4, 9500 / (FS / 2), "low"); y = sps.lfilter(b, a, y)
    for f0, gdb, q in ((3200, 5, 2.0), (6500, -6, 3.0)):
        A = 10 ** (gdb / 40); w0 = 2 * np.pi * f0 / FS; al = np.sin(w0) / (2 * q)
        bb = [1 + al * A, -2 * np.cos(w0), 1 - al * A]; aa = [1 + al / A, -2 * np.cos(w0), 1 - al / A]
        y = sps.lfilter(bb, aa, y)
    return y

def room_ir(rng, rt60=0.25, drr_db=6.0, early=6):
    """Direct path + early reflections (0.4-4 ms) + exponential diffuse tail
    from 4 ms on. drr_db = direct-to-reverberant energy ratio."""
    n = int(rt60 * FS * 1.2) + 1
    h = np.zeros(n); h[0] = 1.0
    for _ in range(early):
        d = int(rng.uniform(0.0004, 0.004) * FS); h[d] += rng.uniform(0.15, 0.45) * rng.choice([-1, 1])
    t0 = int(0.004 * FS)
    tail = rng.normal(0, 1, n - t0) * np.exp(-6.9 * np.arange(n - t0) / (rt60 * FS))
    tail *= np.sqrt(10 ** (-drr_db / 10) / np.sum(tail ** 2))
    h[t0:] += tail
    return h

def convolve(x, h):
    return sps.fftconvolve(x, h)[:len(x)]

def echo(x, delay_s, gain_db):
    d = int(delay_s * FS); y = x.copy(); y[d:] += x[:-d] * 10 ** (gain_db / 20); return y

def clock(x, ppm):
    """Receiver clock off by `ppm` (resample by 1+ppm*1e-6)."""
    if ppm == 0: return x
    n = int(round(len(x) * (1 + ppm * 1e-6)))
    return sps.resample(x, n)

def tone(x, f, rms, rng):
    t = np.arange(len(x)) / FS
    return x + rms * np.sqrt(2) * np.sin(2 * np.pi * f * t + rng.uniform(0, 6.28))

def claps(x, per_s, dur_s, rms, rng):
    y = x.copy(); n = len(x)
    k = rng.poisson(per_s * n / FS)
    for _ in range(k):
        a = rng.integers(0, n); b = min(n, a + int(dur_s * FS))
        y[a:b] += rng.normal(0, rms, b - a) * np.exp(-np.arange(b - a) / (0.3 * dur_s * FS))
    return y

def dropout(x, at_s, dur_s):
    y = x.copy(); a = int(at_s * FS); y[a:a + int(dur_s * FS)] = 0; return y

def clip(x, level=1.0):
    return np.clip(x, -level, level)

def gain_wobble(x, depth_db, rate_hz, rng):
    t = np.arange(len(x)) / FS
    return x * 10 ** (depth_db / 20 * np.sin(2 * np.pi * rate_hz * t + rng.uniform(0, 6.28)))

def quantize16(x):
    return np.round(np.clip(x, -1, 32767 / 32768) * 32768) / 32768
