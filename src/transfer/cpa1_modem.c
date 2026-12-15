// CPA1 OFDM modem (tools/docs/audio_link.md §4-§6, appendix C).
//
// Transmitter: bit exact with tools/audio_link/cpa1_ref.py make_burst()
// (samples may differ by 1 LSB from float rounding).
// Receiver: a port of tools/audio_link/cpa1_rx.py receive(); not normative.
//
// SPDX-License-Identifier: MIT
#include "cpa1.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#if defined(ESP_PLATFORM)
#include "esp_heap_caps.h"
static void* big_alloc(size_t n) {
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(n);
}
// 16-byte aligned (the ESP32-S3 esp-dsp FFT loads 128 bits at a time)
static void* big_alloc_a16(size_t n) {
    void* p = heap_caps_aligned_alloc(16, n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : heap_caps_aligned_alloc(16, n, MALLOC_CAP_8BIT);
}
#include "dsps_fft2r.h"
#define MW_DSP_FFT 1
#else
static void* big_alloc(size_t n) { return malloc(n); }
static void* big_alloc_a16(size_t n) { return malloc(n); }
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

// Chirp detection runs at half rate (24 kHz): the up-chirp (1.5-9 kHz) fits
// below 12 kHz, so a 31-tap lowpass + decimation by 2 halves the FFT and
// the 4096-point FFT is the largest esp-dsp supports (CONFIG_DSP_MAX_FFT_SIZE).
// The coarse peak is refined at the full rate (+-16 samples) by direct
// correlation, so the burst start is exact as before.
#define FFT_MAX      4096
#define DET_N        4096                        // detection FFT (decimated)
#define DET_TPL      (CPA1_CHIRP_UP / 2)         // decimated template, 2048
#define DET_HOP      (DET_N - DET_TPL)           // decimated lags per FFT, 2048
#define DEC_TAPS     31
#define DEC_HALF     (DEC_TAPS / 2)

typedef struct { float re, im; } cpx;

static float* s_twc;                 // cos(2 pi k / FFT_MAX), k < FFT_MAX/2
static float* s_tws;
static float* s_up;                  // up-chirp, 4096
static float* s_down;                // down-chirp, 2048
static float  s_up_norm, s_down_norm;
static cpx*   s_up_f;                // conj(FFT_4096(decimated up-chirp))
static cpx*   s_det;                 // detection work, 4096
static float* s_det_e;               // window energies of the decimated signal, DET_HOP
static float  s_dec_h[DEC_TAPS];     // decimation lowpass
static float  s_up2_norm;            // norm of the decimated up-chirp
#if MW_DSP_FFT
static float* s_dsp_w;               // esp-dsp twiddles (FFT_MAX floats)
static bool   s_dsp_ok;
#endif
static float* s_train_sym;           // training OFDM symbol, 1280 samples
static bool   s_init;

// Big work arrays. They were static (~32 KB of .bss in internal DRAM, which
// left no room for Bluetooth and starved the heap at boot). Now one block,
// allocated (PSRAM if present) on the first cpa1_modem_init(), i.e. only
// when the "Обмен звуком" screen is opened.
#define LOC_C_MAX (2 * 400 + 2)
typedef struct {
    cpx   train[CPA1_NUSED];                    // training spectrum
    cpx   w160[CPA1_NUSED];                     // exp(-2 pi i k / 160)
    cpx   X[CPA1_NFFT];                         // ofdm_symbol()
    cpx   buf[CPA1_NFFT];                       // fft_at()
    float bslope[CPA1_RX_MAX_DATA_SYMS];        // section()
    cpx   cwin[CPA1_RX_MAX_DATA_SYMS];          // section()
    float c[LOC_C_MAX];                         // locate_down()
    uint8_t hb[1120];                           // header bits
    float refv[CPA1_HDR_SYMS * CPA1_NDATA];     // header reference
} modem_ws_t;
static modem_ws_t* s_ws;
#define s_train (s_ws->train)
#define s_w160  (s_ws->w160)

// ---------------------------------------------------------------- FFT
static void fft(cpx* a, unsigned n) {          // forward, in place, unnormalized
#if MW_DSP_FFT
    // same convention as below (e^{-i...}, interleaved re/im); aes3 = the
    // ESP32-S3 SIMD version, which wants 16-byte aligned data
    if (s_dsp_ok && n <= (unsigned)dsps_fft_w_table_size) {
        if (((uintptr_t)a & 15u) == 0) dsps_fft2r_fc32((float*)a, (int)n);
        else dsps_fft2r_fc32_ansi((float*)a, (int)n);
        dsps_bit_rev_fc32((float*)a, (int)n);
        return;
    }
#endif
    unsigned j = 0;
    for (unsigned i = 1; i < n; ++i) {
        unsigned bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) { cpx t = a[i]; a[i] = a[j]; a[j] = t; }
    }
    for (unsigned len = 2; len <= n; len <<= 1) {
        unsigned half = len >> 1, step = FFT_MAX / len;
        for (unsigned i = 0; i < n; i += len) {
            for (unsigned k = 0; k < half; ++k) {
                float wr = s_twc[k * step], wi = -s_tws[k * step];
                cpx* u = &a[i + k];
                cpx* v = &a[i + k + half];
                float tr = v->re * wr - v->im * wi;
                float ti = v->re * wi + v->im * wr;
                v->re = u->re - tr; v->im = u->im - ti;
                u->re += tr; u->im += ti;
            }
        }
    }
}

static void ifft_unnorm(cpx* a, unsigned n) {
    for (unsigned i = 0; i < n; ++i) a[i].im = -a[i].im;
    fft(a, n);
    for (unsigned i = 0; i < n; ++i) a[i].im = -a[i].im;
}

static void chirp(float* out, double f0, double f1, unsigned n) {
    double T = (double)n / CPA1_FS;
    for (unsigned i = 0; i < n; ++i) {
        double t = (double)i / CPA1_FS;
        double ph = 2.0 * M_PI * (f0 * t + (f1 - f0) * t * t / (2.0 * T));
        double w = 1.0;
        if (i < CPA1_CHIRP_FADE) w = 0.5 - 0.5 * cos(M_PI * i / CPA1_CHIRP_FADE);
        else if (i >= n - CPA1_CHIRP_FADE) {
            unsigned r = n - 1 - i;
            w = 0.5 - 0.5 * cos(M_PI * r / CPA1_CHIRP_FADE);
        }
        out[i] = (float)(sin(ph) * w * sqrt(2.0));
    }
}

static void ofdm_symbol(const cpx* spec160, float* out);

bool cpa1_modem_init(void) {
    if (s_init) return true;
    if (!s_twc) s_twc = (float*)big_alloc(sizeof(float) * FFT_MAX / 2);
    if (!s_tws) s_tws = (float*)big_alloc(sizeof(float) * FFT_MAX / 2);
    if (!s_up) s_up = (float*)big_alloc(sizeof(float) * CPA1_CHIRP_UP);
    if (!s_down) s_down = (float*)big_alloc(sizeof(float) * CPA1_CHIRP_DOWN);
    if (!s_up_f) s_up_f = (cpx*)big_alloc_a16(sizeof(cpx) * DET_N);
    if (!s_det) s_det = (cpx*)big_alloc_a16(sizeof(cpx) * DET_N);
    if (!s_det_e) s_det_e = (float*)big_alloc(sizeof(float) * DET_HOP);
    if (!s_train_sym) s_train_sym = (float*)big_alloc(sizeof(float) * CPA1_NSYM);
    if (!s_ws) s_ws = (modem_ws_t*)big_alloc_a16(sizeof(modem_ws_t));
    if (!s_ws || !s_twc || !s_tws || !s_up || !s_down || !s_up_f || !s_det || !s_det_e || !s_train_sym)
        return false;
    for (unsigned k = 0; k < FFT_MAX / 2; ++k) {
        s_twc[k] = (float)cos(2.0 * M_PI * k / FFT_MAX);
        s_tws[k] = (float)sin(2.0 * M_PI * k / FFT_MAX);
    }
#if MW_DSP_FFT
    // own twiddle table, internal RAM when there is plenty (random access),
    // else PSRAM. If something else already set esp-dsp up with a smaller
    // table, fft() falls back to the C code for the bigger sizes.
    if (!s_dsp_w) {
        if (heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) > 64 * 1024)
            s_dsp_w = (float*)heap_caps_aligned_alloc(16, sizeof(float) * FFT_MAX, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        if (!s_dsp_w) s_dsp_w = (float*)big_alloc_a16(sizeof(float) * FFT_MAX);
    }
    s_dsp_ok = s_dsp_w && dsps_fft2r_init_fc32(s_dsp_w, FFT_MAX) == ESP_OK;
#endif
    chirp(s_up, 1500.0, 9000.0, CPA1_CHIRP_UP);
    chirp(s_down, 9000.0, 1500.0, CPA1_CHIRP_DOWN);
    double e = 0;
    for (unsigned i = 0; i < CPA1_CHIRP_UP; ++i) e += (double)s_up[i] * s_up[i];
    s_up_norm = (float)sqrt(e);
    e = 0;
    for (unsigned i = 0; i < CPA1_CHIRP_DOWN; ++i) e += (double)s_down[i] * s_down[i];
    s_down_norm = (float)sqrt(e);
    // decimation lowpass: windowed sinc, cutoff 12 kHz (passes the 1.5-9 kHz
    // chirp, what folds into it comes from above 15 kHz, ~50 dB down), DC gain 1
    {
        double sum = 0;
        for (int k = 0; k < DEC_TAPS; ++k) {
            int m = k - DEC_HALF;
            double v = !m ? 0.5 : (m & 1) ? sin(M_PI * 0.5 * m) / (M_PI * m) : 0.0;
            v *= 0.54 - 0.46 * cos(2.0 * M_PI * k / (DEC_TAPS - 1));
            s_dec_h[k] = (float)v; sum += v;
        }
        for (int k = 0; k < DEC_TAPS; ++k) s_dec_h[k] = (float)(s_dec_h[k] / sum);
    }
    memset(s_up_f, 0, sizeof(cpx) * DET_N);
    e = 0;
    for (unsigned m = 0; m < DET_TPL; ++m) {
        float acc = 0;
        for (int k = 0; k < DEC_TAPS; ++k) {
            long i = (long)(2 * m) + k - DEC_HALF;
            if (i >= 0 && i < CPA1_CHIRP_UP) acc += s_dec_h[k] * s_up[i];
        }
        s_up_f[m].re = acc;
        e += (double)acc * acc;
    }
    s_up2_norm = (float)sqrt(e);
    fft(s_up_f, DET_N);
    for (unsigned i = 0; i < DET_N; ++i) s_up_f[i].im = -s_up_f[i].im;
    for (unsigned k = 0; k < CPA1_NUSED; ++k) {
        double ph = -M_PI * CPA1_ZC_ROOT * (double)k * k / 160.0;
        s_train[k].re = (float)cos(ph); s_train[k].im = (float)sin(ph);
        s_w160[k].re = (float)cos(2.0 * M_PI * k / 160.0);
        s_w160[k].im = (float)-sin(2.0 * M_PI * k / 160.0);
    }
    s_init = true;
    ofdm_symbol(s_train, s_train_sym);
    return true;
}

// ---------------------------------------------------------------- transmitter
static const float SQ2 = 1.41421356f, SQ10 = 3.16227766f, SQ42 = 6.48074070f;

static cpx modulate(const uint8_t* b, unsigned m) {
    static const int8_t q16[4] = {-3, -1, 3, 1};          // index b0*2+b1: 00 01 10 11
    static const int8_t q64[8] = {-7, -5, -1, -3, 7, 5, 1, 3};   // b0b1b2 (Gray, 802.11a)
    cpx v;
    switch (m) {
    case 1: v.re = 2.0f * b[0] - 1.0f; v.im = 0; break;
    case 2: v.re = (2.0f * b[0] - 1.0f) / SQ2; v.im = (2.0f * b[1] - 1.0f) / SQ2; break;
    case 4: v.re = q16[b[0] * 2 + b[1]] / SQ10; v.im = q16[b[2] * 2 + b[3]] / SQ10; break;
    default:
        v.re = q64[b[0] * 4 + b[1] * 2 + b[2]] / SQ42;
        v.im = q64[b[3] * 4 + b[4] * 2 + b[5]] / SQ42;
        break;
    }
    return v;
}

static void ofdm_symbol(const cpx* spec160, float* out) {
    cpx* X = s_ws->X;
    memset(X, 0, sizeof(cpx) * CPA1_NFFT);
    for (unsigned k = 0; k < CPA1_NUSED; ++k) {
        unsigned b = CPA1_BIN_LO + k;
        X[b] = spec160[k];
        X[CPA1_NFFT - b].re = spec160[k].re;
        X[CPA1_NFFT - b].im = -spec160[k].im;
    }
    ifft_unnorm(X, CPA1_NFFT);
    const float sc = 1.0f / sqrtf(2.0f * CPA1_NUSED);
    for (unsigned i = 0; i < CPA1_NFFT; ++i) out[CPA1_NCP + i] = X[i].re * sc;
    memcpy(out, out + CPA1_NFFT, sizeof(float) * CPA1_NCP);
}

static size_t sec_syms(size_t L, size_t nc, unsigned m) { return cpa1_il_syms(L, nc, m); }

size_t cpa1_burst_len(unsigned dp, unsigned cp, unsigned nblk, size_t nbins) {
    cpa1_prof_t c = cpa1_ctrl_prof[cp], d = cpa1_data_prof[dp];
    size_t cs = sec_syms(cpa1_coded_len(CPA1_CTRL_CW, c.rate) * c.rep, CPA1_NDATA, c.m);
    size_t ds = nblk ? sec_syms(cpa1_coded_len(CPA1_DATA_CW, d.rate) * d.rep * nblk, nbins, d.m) : 0;
    return CPA1_CHIRP_UP + CPA1_SYNC_GAP + (2 + CPA1_HDR_SYMS + cs + ds) * CPA1_NSYM + CPA1_CHIRP_DOWN;
}

size_t cpa1_tx_work(unsigned dp, unsigned cp, unsigned nblk) {
    cpa1_prof_t d = cpa1_data_prof[dp];
    size_t Ld = cpa1_coded_len(CPA1_DATA_CW, d.rate) * d.rep * nblk;
    size_t Lc = cpa1_coded_len(CPA1_CTRL_CW, CPA1_R12) * 4;
    return (Ld > Lc ? Ld : Lc) + CPA1_NDATA * 6 + 64;
}

static inline int16_t to_i16(float v) {
    float s = v * 32767.0f;
    s = s >= 0 ? floorf(s + 0.5f) : -floorf(-s + 0.5f);
    if (s > 32767.0f) s = 32767.0f;
    if (s < -32768.0f) s = -32768.0f;
    return (int16_t)s;
}

// Writes the symbols of one section; returns the number of symbols.
static size_t tx_section(uint8_t* bits, size_t L, unsigned m, const uint16_t* bins, size_t nc,
                         unsigned sym0, float gain, int16_t* out) {
    size_t S = sec_syms(L, nc, m), T = S * nc * m;
    cpa1_scrambler_bits(CPA1_SEED_PAD, bits + L, T - L);
    cpx spec[CPA1_NUSED];
    float sym[CPA1_NSYM];
    uint8_t cb[6];
    for (size_t s = 0; s < S; ++s) {
        memset(spec, 0, sizeof(spec));
        for (unsigned i = 0; i < CPA1_NPILOT; ++i)
            spec[i * 8].re = cpa1_pilot_value((unsigned)(sym0 + s), i);
        for (size_t q = 0; q < nc; ++q) {
            for (unsigned t = 0; t < m; ++t) cb[t] = bits[cpa1_il_index(s, q, t, S, nc)];
            spec[bins[q] - CPA1_BIN_LO] = modulate(cb, m);
        }
        ofdm_symbol(spec, sym);
        for (unsigned i = 0; i < CPA1_NSYM; ++i) out[s * CPA1_NSYM + i] = to_i16(sym[i] * gain);
    }
    return S;
}

size_t cpa1_tx_burst(const cpa1_tx_t* t, int16_t* out, size_t cap, void* work) {
    if (!cpa1_modem_init()) return 0;
    uint16_t all[CPA1_NDATA], mb[CPA1_NDATA];
    cpa1_mask_bins(NULL, all);
    size_t nb = t->nblk ? cpa1_mask_bins(t->mask, mb) : CPA1_NDATA;
    if (!t->mask) memcpy(mb, all, sizeof(all));
    size_t total = cpa1_burst_len(t->data_prof, t->ctrl_prof, t->nblk, nb);
    if (total > cap) return 0;
    uint8_t* bits = (uint8_t*)work;
    size_t o = 0;
    for (unsigned i = 0; i < CPA1_CHIRP_UP; ++i) out[o++] = to_i16(s_up[i] * t->gain);
    for (unsigned i = 0; i < CPA1_SYNC_GAP; ++i) out[o++] = 0;
    for (int r = 0; r < 2; ++r)
        for (unsigned i = 0; i < CPA1_NSYM; ++i) out[o++] = to_i16(s_train_sym[i] * t->gain);
    unsigned sym = 0;
    size_t L = cpa1_encode_section(t->header, CPA1_HDR_LEN, cpa1_hdr_prof, bits);
    size_t S = tx_section(bits, L, 1, all, CPA1_NDATA, sym, t->gain, out + o);
    o += S * CPA1_NSYM; sym += (unsigned)S;
    cpa1_prof_t c = cpa1_ctrl_prof[t->ctrl_prof];
    L = cpa1_encode_section(t->ctrl, CPA1_CTRL_CW, c, bits);
    S = tx_section(bits, L, c.m, all, CPA1_NDATA, sym, t->gain, out + o);
    o += S * CPA1_NSYM; sym += (unsigned)S;
    if (t->nblk) {
        cpa1_prof_t d = cpa1_data_prof[t->data_prof];
        L = 0;
        for (unsigned b = 0; b < t->nblk; ++b)
            L += cpa1_encode_section(t->blocks + b * CPA1_DATA_CW, CPA1_DATA_CW, d, bits + L);
        S = tx_section(bits, L, d.m, mb, nb, sym, t->gain, out + o);
        o += S * CPA1_NSYM;
    }
    for (unsigned i = 0; i < CPA1_CHIRP_DOWN; ++i) out[o++] = to_i16(s_down[i] * t->gain);
    return o;
}

// ---------------------------------------------------------------- detection
#define XS(i) ((float)x[(i)] * (1.0f / 32768.0f))

// One decimated sample (24 kHz) centred on raw sample i; 0 outside [0, n).
// The lowpass is half-band: every even tap but the centre is 0 and it is
// symmetric, so the inner part costs 8 multiplies.
static inline float dec_at(const int16_t* x, size_t n, long i) {
    float acc;
    if (i >= DEC_HALF && (size_t)(i + DEC_HALF) < n) {
        const int16_t* p = x + i;
        acc = s_dec_h[DEC_HALF] * (float)p[0];
        for (int m = 1; m <= DEC_HALF; m += 2)
            acc += s_dec_h[DEC_HALF + m] * (float)((int32_t)p[-m] + p[m]);
    } else {
        acc = 0;
        for (int k = 0; k < DEC_TAPS; ++k) {
            long j = i + k - DEC_HALF;
            if (j >= 0 && (size_t)j < n) acc += s_dec_h[k] * (float)x[j];
        }
    }
    return acc * (1.0f / 32768.0f);
}

// Full-rate normalized correlation with the up-chirp at raw position p.
static float corr_full(const int16_t* x, size_t p) {
    float c = 0, e = 0;
    for (size_t i = 0; i < CPA1_CHIRP_UP; ++i) {
        float v = XS(p + i);
        c += v * s_up[i];
        e += v * v;
    }
    return c / (sqrtf(e > 1e-12f ? e : 1e-12f) * s_up_norm);
}

// The best start within +-REFINE samples of the half-rate peak (the half
// rate can prefer a strong early echo a few samples off the full-rate peak).
#define REFINE 16
static size_t refine(const int16_t* x, size_t n, size_t p, size_t from) {
    size_t lo = p >= from + REFINE ? p - REFINE : from, best = p;
    float bc = -2.0f;
    for (size_t q = lo; q <= p + REFINE && q + CPA1_CHIRP_UP <= n; ++q) {
        float c = corr_full(x, q);
        if (c > bc) { bc = c; best = q; }
    }
    return best;
}

bool cpa1_find_burst(const int16_t* x, size_t n, size_t from, float thr,
                     size_t* pos, size_t* next) {
    if (!cpa1_modem_init()) { *next = from; return false; }
    long cand = -1, best = -1;
    float bestc = 0;
    const float t2 = thr * thr * s_up2_norm * s_up2_norm;
    size_t lag = from;
    // a lag is usable when the chirp and the lowpass tail are in x
    while (lag + CPA1_CHIRP_UP + DEC_HALF + 1 <= n) {
        size_t nl = (n - CPA1_CHIRP_UP - DEC_HALF - 1 - lag) / 2 + 1;   // decimated lags available
        if (nl > DET_HOP) nl = DET_HOP;
        const size_t ny = nl + DET_TPL - 1;                             // decimated samples used
        for (size_t m = 0; m < DET_N; ++m) {
            s_det[m].re = m < ny ? dec_at(x, n, (long)(lag + 2 * m)) : 0.0f;
            s_det[m].im = 0.0f;
        }
        {   // energy of each template-long window
            float e = 0;
            for (size_t m = 0; m < DET_TPL; ++m) e += s_det[m].re * s_det[m].re;
            for (size_t l = 0; l < nl; ++l) {
                if (l) {
                    float a = s_det[l - 1].re, b2 = s_det[l - 1 + DET_TPL].re;
                    e += b2 * b2 - a * a;
                    if (e < 0) e = 0;
                }
                s_det_e[l] = e;
            }
        }
        fft(s_det, DET_N);
        for (size_t i = 0; i < DET_N; ++i) {
            float ar = s_det[i].re, ai = s_det[i].im, br = s_up_f[i].re, bi = s_up_f[i].im;
            s_det[i].re = ar * br - ai * bi;
            s_det[i].im = ar * bi + ai * br;
        }
        ifft_unnorm(s_det, DET_N);
        for (size_t l = 0; l < nl; ++l) {
            const size_t p = lag + 2 * l;
            if (cand >= 0 && p >= (size_t)cand + CPA1_CHIRP_UP) {
                *pos = refine(x, n, (size_t)best, from);
                *next = *pos + 2 * CPA1_CHIRP_UP;
                return true;
            }
            const float r = s_det[l].re * (1.0f / (float)DET_N);
            // c = r / (sqrt(e) * norm) > thr, without the division per lag
            if (r <= 0 || r * r <= t2 * s_det_e[l]) continue;
            const float e = s_det_e[l] > 1e-12f ? s_det_e[l] : 1e-12f;
            const float c = r / (sqrtf(e) * s_up2_norm);
            if (cand < 0) { cand = (long)p; best = (long)p; bestc = c; }
            else if (c > bestc) { bestc = c; best = (long)p; }
        }
        lag += 2 * nl;
    }
    if (cand >= 0) { *next = (size_t)cand; return false; }
    *next = lag;
    return false;
}

// ---------------------------------------------------------------- receiver
typedef struct {
    const int16_t* x;
    size_t n;
    long   start, sym0;
    double eps;
    cpx    H[CPA1_NUSED];
    float  nv[CPA1_NUSED];
    float  snr_db[CPA1_NUSED];
    double perr;
    long   pn;
    // work (in the caller's work area)
    int8_t* grid;      // LLR grid of the current section [S][nc][m], int8 x gscale[S]
    float*  gscale;    // per-symbol LLR scale of the grid
    cpx*   P;          // pilots per symbol [S][20]
    float* esym;       // [S]
    float* ehist;      // all symbols so far
    float* esort;
    size_t ehn;
    float* blk;        // one block's LLRs
    void*  vit;        // Viterbi work
    cpx*   hz;         // header z [8][140]
    float* hh;         // header |Heff|^2 [8][140]
    bool   keep_hdr;
} brx_t;

#define EH_MAX   (2 * CPA1_HDR_SYMS + 34 + CPA1_RX_MAX_DATA_SYMS + 16)
#define GRID_MAX ((size_t)CPA1_RX_MAX_DATA_SYMS * CPA1_NDATA * 6)
#define BLK_MAX  (4092u * 4u)

// 2026-12-13: the LLR grid is int8 with one float scale per OFDM symbol
// (was float: 1.07 MB of PSRAM, now 269 KB). Scale = 4 x mean |LLR| of the
// symbol / 127, so a few very strong LLRs saturate at +-127 (they are sure
// anyway) instead of crushing the weak ones to 0. Host sweep (AWGN and a
// two-echo channel, A0/A3/A6/A9): the same block success as float within
// the trial-to-trial spread.
#define GRID_CLIP 4.0f

size_t cpa1_rx_work_size(void) {
    return sizeof(int8_t) * GRID_MAX + sizeof(float) * CPA1_RX_MAX_DATA_SYMS + 8 + sizeof(cpx) * CPA1_RX_MAX_DATA_SYMS * CPA1_NPILOT
         + sizeof(float) * CPA1_RX_MAX_DATA_SYMS + 2 * sizeof(float) * EH_MAX
         + sizeof(float) * BLK_MAX + cpa1_viterbi_work(CPA1_DATA_CW)
         + sizeof(cpx) * CPA1_HDR_SYMS * CPA1_NDATA + sizeof(float) * CPA1_HDR_SYMS * CPA1_NDATA + 64;
}

static void brx_setup(brx_t* r, void* work) {
    uint8_t* p = (uint8_t*)work;
    r->grid = (int8_t*)p; p += sizeof(int8_t) * GRID_MAX;
    p = (uint8_t*)(((uintptr_t)p + 7) & ~(uintptr_t)7);
    r->gscale = (float*)p; p += sizeof(float) * CPA1_RX_MAX_DATA_SYMS;
    r->P = (cpx*)p;       p += sizeof(cpx) * CPA1_RX_MAX_DATA_SYMS * CPA1_NPILOT;
    r->esym = (float*)p;  p += sizeof(float) * CPA1_RX_MAX_DATA_SYMS;
    r->ehist = (float*)p; p += sizeof(float) * EH_MAX;
    r->esort = (float*)p; p += sizeof(float) * EH_MAX;
    r->blk = (float*)p;   p += sizeof(float) * BLK_MAX;
    r->vit = p;           p += cpa1_viterbi_work(CPA1_DATA_CW);
    p = (uint8_t*)(((uintptr_t)p + 7) & ~(uintptr_t)7);
    r->hz = (cpx*)p;      p += sizeof(cpx) * CPA1_HDR_SYMS * CPA1_NDATA;
    r->hh = (float*)p;
    r->ehn = 0;
    r->perr = 0; r->pn = 0;
    r->keep_hdr = false;
}

// FFT of OFDM symbol i (0 = first training symbol): the 160 used bins.
static bool fft_at(brx_t* r, unsigned i, cpx* Y) {
    cpx* buf = s_ws->buf;
    double p = (double)(r->sym0 + (long)i * CPA1_NSYM)
             + ((double)i * CPA1_NSYM + CPA1_CHIRP_UP + CPA1_SYNC_GAP) * r->eps
             + CPA1_NCP - CPA1_BACKOFF;
    double nr = floor(p + 0.5);
    double fr = p - nr;
    long n0 = (long)nr;
    if (n0 < 0 || (size_t)n0 + CPA1_NFFT > r->n) return false;
    const int16_t* x = r->x;
    for (unsigned k = 0; k < CPA1_NFFT; ++k) { buf[k].re = XS(n0 + k); buf[k].im = 0; }
    fft(buf, CPA1_NFFT);
    for (unsigned k = 0; k < CPA1_NUSED; ++k) {
        unsigned b = CPA1_BIN_LO + k;
        float ph = (float)(2.0 * M_PI * b * fr / CPA1_NFFT);
        float c = cosf(ph), s = sinf(ph);
        Y[k].re = buf[b].re * c - buf[b].im * s;
        Y[k].im = buf[b].re * s + buf[b].im * c;
    }
    return true;
}

static inline cpx cmul(cpx a, cpx b) { cpx r = {a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re}; return r; }
static inline cpx cmulc(cpx a, cpx b) { cpx r = {a.re * b.re + a.im * b.im, a.im * b.re - a.re * b.im}; return r; }  // a*conj(b)
static inline float cabs2(cpx a) { return a.re * a.re + a.im * a.im; }
static inline cpx cexpi(float ph) { cpx r = {cosf(ph), sinf(ph)}; return r; }

static bool train(brx_t* r) {
    cpx Y1[CPA1_NUSED], Y2[CPA1_NUSED], Hr[CPA1_NUSED], h[CPA1_NUSED];
    if (!fft_at(r, 0, Y1) || !fft_at(r, 1, Y2)) return false;
    float raw[CPA1_NUSED];
    for (unsigned k = 0; k < CPA1_NUSED; ++k) {
        cpx a = cmulc(Y1[k], s_train[k]), b = cmulc(Y2[k], s_train[k]);
        Hr[k].re = 0.5f * (a.re + b.re); Hr[k].im = 0.5f * (a.im + b.im);
        cpx d = {a.re - b.re, a.im - b.im};
        raw[k] = cabs2(d) * 0.5f;
    }
    // DFT denoising: keep delays 0..43 and -8..-1 samples (of 160)
    for (unsigned t = 0; t < CPA1_NUSED; ++t) {
        h[t].re = h[t].im = 0;
        if (!(t < 44 || t >= CPA1_NUSED - 8)) continue;
        for (unsigned k = 0; k < CPA1_NUSED; ++k) {
            cpx w = s_w160[(k * t) % CPA1_NUSED];          // exp(-2pi i kt/160)
            w.im = -w.im;                                  // inverse
            cpx v = cmul(Hr[k], w);
            h[t].re += v.re; h[t].im += v.im;
        }
        h[t].re /= CPA1_NUSED; h[t].im /= CPA1_NUSED;
    }
    for (unsigned k = 0; k < CPA1_NUSED; ++k) {
        cpx s = {0, 0};
        for (unsigned t = 0; t < CPA1_NUSED; ++t) {
            if (!(t < 44 || t >= CPA1_NUSED - 8)) continue;
            cpx v = cmul(h[t], s_w160[(k * t) % CPA1_NUSED]);
            s.re += v.re; s.im += v.im;
        }
        r->H[k] = s;
    }
    for (unsigned k = 0; k < 3; ++k) { r->H[k] = Hr[k]; r->H[CPA1_NUSED - 1 - k] = Hr[CPA1_NUSED - 1 - k]; }
    for (int k = 0; k < CPA1_NUSED; ++k) {
        float s = 0;
        for (int j = k - 4; j <= k + 4; ++j)
            if (j >= 0 && j < CPA1_NUSED) s += raw[j];
        s /= 9.0f;
        r->nv[k] = s > 1e-12f ? s : 1e-12f;
        float q = cabs2(r->H[k]) / r->nv[k];
        r->snr_db[k] = 10.0f * log10f(q > 1e-6f ? q : 1e-6f);
    }
    return true;
}

static int fcmp(const void* a, const void* b) {
    float x = *(const float*)a, y = *(const float*)b;
    return x < y ? -1 : x > y;
}

static float median(float* v, float* tmp, size_t n) {
    memcpy(tmp, v, n * sizeof(float));
    qsort(tmp, n, sizeof(float), fcmp);
    return (n & 1) ? tmp[n / 2] : 0.5f * (tmp[n / 2 - 1] + tmp[n / 2]);
}

static void demap(cpx z, float w, unsigned m, float* out) {
    if (m == 1) { out[0] = z.re * w; return; }
    if (m == 2) { out[0] = z.re * w; out[1] = z.im * w; return; }
    if (m == 4) {
        float zr = z.re * SQ10, zi = z.im * SQ10, w2 = w / SQ10;
        out[0] = zr * w2; out[1] = (2.0f - fabsf(zr)) * w2;
        out[2] = zi * w2; out[3] = (2.0f - fabsf(zi)) * w2;
        return;
    }
    float zr = z.re * SQ42, zi = z.im * SQ42, w2 = w / SQ42;
    out[0] = zr * w2; out[1] = (4.0f - fabsf(zr)) * w2; out[2] = (2.0f - fabsf(fabsf(zr) - 4.0f)) * w2;
    out[3] = zi * w2; out[4] = (4.0f - fabsf(zi)) * w2; out[5] = (2.0f - fabsf(fabsf(zi) - 4.0f)) * w2;
}

// Section LLRs into r->grid ([s][q][t]). bins: data bins (nc of them).
static bool section(brx_t* r, unsigned m, const uint16_t* bins, size_t nc,
                    unsigned sym_start, size_t nsyms) {
    const int track = 4;
    if (nsyms > CPA1_RX_MAX_DATA_SYMS) return false;
    cpx Y[CPA1_NUSED];
    for (size_t s = 0; s < nsyms; ++s) {
        if (!fft_at(r, 2 + sym_start + (unsigned)s, Y)) return false;
        for (unsigned i = 0; i < CPA1_NPILOT; ++i) {
            float pv = cpa1_pilot_value(sym_start + (unsigned)s, i);
            cpx Hp = r->H[i * 8];
            float d = cabs2(Hp) * pv;
            cpx v = cmulc(Y[i * 8], Hp);              // Y / (H * pv) = Y conj(H) / (|H|^2 pv)
            if (d == 0) d = 1e-30f;
            r->P[s * CPA1_NPILOT + i].re = v.re / d;
            r->P[s * CPA1_NPILOT + i].im = v.im / d;
        }
    }
    cpx D[CPA1_RX_MAX_DATA_SYMS];
    for (size_t s = 0; s < nsyms; ++s) {
        cpx acc = {0, 0};
        const cpx* p = &r->P[s * CPA1_NPILOT];
        for (unsigned j = 1; j < CPA1_NPILOT; ++j) {
            cpx v = cmulc(p[j], p[j - 1]);
            acc.re += v.re; acc.im += v.im;
        }
        D[s] = acc;
    }
    float* bslope = s_ws->bslope;
    cpx* cwin = s_ws->cwin;
    for (size_t i = 0; i < nsyms; ++i) {
        size_t a0 = i >= (size_t)track ? i - track : 0, a1 = i + track + 1 < nsyms ? i + track + 1 : nsyms;
        cpx sd = {0, 0};
        for (size_t s = a0; s < a1; ++s) { sd.re += D[s].re; sd.im += D[s].im; }
        float bb = atan2f(sd.im, sd.re) / 8.0f;
        cpx cc = {0, 0};
        for (size_t s = a0; s < a1; ++s)
            for (unsigned j = 0; j < CPA1_NPILOT; ++j) {
                cpx v = cmul(r->P[s * CPA1_NPILOT + j], cexpi(-bb * 8.0f * j));
                cc.re += v.re; cc.im += v.im;
            }
        float nn = (float)(CPA1_NPILOT * (a1 - a0));
        cc.re /= nn; cc.im /= nn;
        float e = 0;
        for (unsigned j = 0; j < CPA1_NPILOT; ++j) {
            cpx v = cmul(r->P[i * CPA1_NPILOT + j], cexpi(-bb * 8.0f * j));
            v.re -= cc.re; v.im -= cc.im;
            e += cabs2(v);
        }
        e /= CPA1_NPILOT;
        float c2 = cabs2(cc);
        r->esym[i] = e / (c2 > 1e-9f ? c2 : 1e-9f);
        bslope[i] = bb; cwin[i] = cc;
        if (r->ehn < EH_MAX) r->ehist[r->ehn++] = r->esym[i];
    }
    float base = median(r->ehist, r->esort, r->ehn);
    if (base < 1e-4f) base = 1e-4f;
    for (size_t i = 0; i < nsyms; ++i) {
        float factor = r->esym[i] / (2.0f * base);
        if (factor < 1.0f) factor = 1.0f;
        float b = bslope[i];
        cpx ch = {0, 0};
        for (unsigned j = 0; j < CPA1_NPILOT; ++j) {
            cpx v = cmul(r->P[i * CPA1_NPILOT + j], cexpi(-b * 8.0f * j));
            ch.re += v.re; ch.im += v.im;
        }
        ch.re /= CPA1_NPILOT; ch.im /= CPA1_NPILOT;
        cpx mix = {0.5f * cwin[i].re + 0.5f * ch.re, 0.5f * cwin[i].im + 0.5f * ch.im};
        float a = atan2f(mix.im, mix.re);
        float g = 0.5f * sqrtf(cabs2(ch)) + 0.5f * sqrtf(cabs2(cwin[i]));
        if (g < 1e-3f) g = 1e-3f;
        float pe = 0;
        for (unsigned j = 0; j < CPA1_NPILOT; ++j) {
            cpx v = cmul(r->P[i * CPA1_NPILOT + j], cexpi(-(a + b * 8.0f * j)));
            v.re = v.re / g - 1.0f; v.im /= g;
            pe += cabs2(v);
        }
        r->perr += pe / CPA1_NPILOT; r->pn++;
        if (!fft_at(r, 2 + sym_start + (unsigned)i, Y)) return false;
        float lw[6];
        float* row = r->blk;                          // this symbol's float LLRs (nc * m <= 840)
        for (size_t q = 0; q < nc; ++q) {
            unsigned k = bins[q] - CPA1_BIN_LO;
            cpx he = cmul(r->H[k], cexpi(a + b * (float)k));
            he.re *= g; he.im *= g;
            float h2 = cabs2(he);
            if (h2 < 1e-30f) h2 = 1e-30f;
            cpx z = cmulc(Y[k], he);
            z.re /= h2; z.im /= h2;
            float w = h2 / r->nv[k] / (factor * factor);
            demap(z, w, m, lw);
            memcpy(&row[q * m], lw, m * sizeof(float));
            if (r->keep_hdr && i < CPA1_HDR_SYMS && nc == CPA1_NDATA) {
                r->hz[i * CPA1_NDATA + q] = z;
                r->hh[i * CPA1_NDATA + q] = h2;
            }
        }
        const size_t nl = nc * m;
        float sa = 0;
        for (size_t j = 0; j < nl; ++j) sa += fabsf(row[j]);
        float clip = nl ? GRID_CLIP * sa / (float)nl : 0.f;
        float sc = clip > 1e-30f ? clip / 127.0f : 1.0f;
        r->gscale[i] = sc;
        int8_t* gq = &r->grid[i * nl];
        for (size_t j = 0; j < nl; ++j) {
            float v = row[j] / sc;
            v = v >= 0 ? v + 0.5f : v - 0.5f;
            if (v > 127.f) v = 127.f;
            if (v < -127.f) v = -127.f;
            gq[j] = (int8_t)v;
        }
    }
    return true;
}

// LLRs of section bits [i0, i0 + n) gathered from the grid.
static void gather(const brx_t* r, size_t i0, size_t n, size_t S, size_t nc, unsigned m, float* out) {
    for (size_t i = 0; i < n; ++i) {
        size_t s, q, t;
        cpa1_il_where(i0 + i, S, nc, &s, &q, &t);
        out[i] = (float)r->grid[(s * nc + q) * m + t] * r->gscale[s];
    }
}

static bool decode_header(brx_t* r, uint8_t h[CPA1_HDR_LEN], const uint16_t* all) {
    size_t L = cpa1_coded_len(CPA1_HDR_LEN, CPA1_R12) * cpa1_hdr_prof.rep;
    if (!section(r, 1, all, CPA1_NDATA, 0, CPA1_HDR_SYMS)) return false;
    gather(r, 0, L, CPA1_HDR_SYMS, CPA1_NDATA, 1, r->blk);
    cpa1_decode_section(r->blk, CPA1_HDR_LEN, cpa1_hdr_prof, h, r->vit);
    return cpa1_header_ok(h);
}

static void sizes(const uint8_t* h, const uint8_t* const masks[256], uint16_t* bins,
                  size_t* nb, size_t* cs, size_t* ds) {
    cpa1_prof_t c = cpa1_ctrl_prof[h[2] >> 4], d = cpa1_data_prof[h[2] & 15];
    const uint8_t* mk = (h[3] && masks) ? masks[h[3]] : NULL;
    *nb = cpa1_mask_bins(mk, bins);
    *cs = cpa1_il_syms(cpa1_coded_len(CPA1_CTRL_CW, c.rate) * c.rep, CPA1_NDATA, c.m);
    *ds = h[10] ? cpa1_il_syms(cpa1_coded_len(CPA1_DATA_CW, d.rate) * d.rep * h[10], *nb, d.m) : 0;
}

size_t cpa1_rx_header_need(void) {
    return CPA1_CHIRP_UP + CPA1_SYNC_GAP + (2 + CPA1_HDR_SYMS) * CPA1_NSYM + CPA1_NFFT;
}

size_t cpa1_rx_peek_len(const int16_t* x, size_t n, size_t start,
                        const uint8_t* const masks[256], void* work) {
    if (!cpa1_modem_init()) return 0;
    brx_t r;
    memset(&r, 0, sizeof(r));
    brx_setup(&r, work);
    r.x = x; r.n = n; r.start = (long)start; r.sym0 = (long)start + CPA1_CHIRP_UP + CPA1_SYNC_GAP;
    uint16_t all[CPA1_NDATA], bins[CPA1_NDATA];
    cpa1_mask_bins(NULL, all);
    uint8_t h[CPA1_HDR_LEN];
    if (!train(&r) || !decode_header(&r, h, all)) return 0;
    size_t nb, cs, ds;
    sizes(h, masks, bins, &nb, &cs, &ds);
    if (ds > CPA1_RX_MAX_DATA_SYMS) return 0;
    return CPA1_CHIRP_UP + CPA1_SYNC_GAP + (2 + CPA1_HDR_SYMS + cs + ds) * CPA1_NSYM + CPA1_CHIRP_DOWN;
}

static bool locate_down(const int16_t* x, size_t n, long center, long span, double* pos, float* cc) {
    long a = center - span; if (a < 0) a = 0;
    long b = center + span + CPA1_CHIRP_DOWN; if (b > (long)n) b = (long)n;
    if (b - a < CPA1_CHIRP_DOWN) return false;
    long nl = b - a - CPA1_CHIRP_DOWN + 1;
    float* c = s_ws->c;
    if (nl > (long)LOC_C_MAX) nl = LOC_C_MAX;
    float e = 0;
    for (long j = 0; j < CPA1_CHIRP_DOWN; ++j) { float v = XS(a + j); e += v * v; }
    long bi = 0;
    for (long l = 0; l < nl; ++l) {
        if (l) { float u = XS(a + l - 1), v = XS(a + l - 1 + CPA1_CHIRP_DOWN); e += v * v - u * u; if (e < 0) e = 0; }
        float s = 0;
        for (long j = 0; j < CPA1_CHIRP_DOWN; ++j) s += XS(a + l + j) * s_down[j];
        c[l] = s / (sqrtf(e > 1e-12f ? e : 1e-12f) * s_down_norm);
        if (c[l] > c[bi]) bi = l;
    }
    double frac = 0;
    if (bi > 0 && bi < nl - 1) {
        double y0 = c[bi - 1], y1 = c[bi], y2 = c[bi + 1], d = y0 - 2 * y1 + y2;
        if (d != 0) frac = 0.5 * (y0 - y2) / d;
    }
    *pos = (double)(a + bi) + frac;
    *cc = c[bi];
    return true;
}

void cpa1_receive(const int16_t* x, size_t n, size_t start,
                  const uint8_t* const masks[256], void* work, cpa1_rx_t* out) {
    uint8_t (*bd)[CPA1_DATA_PAYLOAD] = out->blk_data;
    memset(out, 0, sizeof(*out));
    out->blk_data = bd;
    out->start = start;
    if (!cpa1_modem_init()) return;
    brx_t r;
    memset(&r, 0, sizeof(r));
    brx_setup(&r, work);
    r.x = x; r.n = n; r.start = (long)start; r.sym0 = (long)start + CPA1_CHIRP_UP + CPA1_SYNC_GAP;
    r.eps = 0;
    uint16_t all[CPA1_NDATA], bins[CPA1_NDATA];
    cpa1_mask_bins(NULL, all);
    if (!train(&r)) return;
    float pk = 0;
    for (size_t i = start; i < start + CPA1_CHIRP_UP && i < n; ++i) { float v = fabsf(XS(i)); if (v > pk) pk = v; }
    out->peak_dbfs = 20.0f * log10f(pk > 1e-9f ? pk : 1e-9f);
    uint8_t h[CPA1_HDR_LEN];
    if (!decode_header(&r, h, all)) { out->hdr_fail = true; memcpy(out->snr_db, r.snr_db, sizeof(r.snr_db)); return; }
    memcpy(out->header, h, CPA1_HDR_LEN);
    out->ok = true;
    out->flags = h[1]; out->data_prof = h[2] & 15; out->ctrl_prof = h[2] >> 4; out->mask_id = h[3];
    out->seq = (uint16_t)(h[4] | (h[5] << 8));
    out->link_id = (uint32_t)h[6] | ((uint32_t)h[7] << 8) | ((uint32_t)h[8] << 16) | ((uint32_t)h[9] << 24);
    out->nblk = h[10]; out->atten = h[11];
    size_t nb, cs, ds;
    sizes(h, masks, bins, &nb, &cs, &ds);
    if (ds > CPA1_RX_MAX_DATA_SYMS) { out->ok = false; out->hdr_fail = true; return; }
    // clock drift from the down-chirp
    long nominal = (long)start + CPA1_CHIRP_UP + CPA1_SYNC_GAP + (long)(2 + CPA1_HDR_SYMS + cs + ds) * CPA1_NSYM;
    double dpos; float cc;
    if (locate_down(x, n, nominal, 160, &dpos, &cc) && cc > 0.2f) {
        double span = (double)(nominal - (long)start);
        r.eps = (dpos - nominal) / span;
        out->eps_ppm = (float)(r.eps * 1e6);
        train(&r);
    }
    memcpy(out->snr_db, r.snr_db, sizeof(r.snr_db));
    float mn = r.snr_db[0];
    for (unsigned k = 1; k < CPA1_NUSED; ++k) if (r.snr_db[k] < mn) mn = r.snr_db[k];
    out->snr_min = mn;
    r.perr = 0; r.pn = 0;
    // header again (drift known) -> data-aided SNR
    {
        uint8_t* hb = s_ws->hb;
        size_t L = cpa1_encode_section(h, CPA1_HDR_LEN, cpa1_hdr_prof, hb);
        size_t T = CPA1_HDR_SYMS * CPA1_NDATA;
        cpa1_scrambler_bits(CPA1_SEED_PAD, hb + L, T - L);
        r.keep_hdr = true;
        section(&r, 1, all, CPA1_NDATA, 0, CPA1_HDR_SYMS);
        r.keep_hdr = false;
        float* refv = s_ws->refv;
        for (size_t i = 0; i < T; ++i) {
            size_t s, q, t;
            cpa1_il_where(i, CPA1_HDR_SYMS, CPA1_NDATA, &s, &q, &t);
            refv[s * CPA1_NDATA + q] = 2.0f * hb[i] - 1.0f;
        }
        double sh = 0, se = 0;
        double shc[CPA1_NDATA], sec_[CPA1_NDATA];
        memset(shc, 0, sizeof(shc)); memset(sec_, 0, sizeof(sec_));
        for (size_t s = 0; s < CPA1_HDR_SYMS; ++s)
            for (size_t q = 0; q < CPA1_NDATA; ++q) {
                cpx z = r.hz[s * CPA1_NDATA + q];
                float hh = r.hh[s * CPA1_NDATA + q];
                float dr = z.re - refv[s * CPA1_NDATA + q];
                float er = (dr * dr + z.im * z.im) * hh;
                sh += hh; se += er; shc[q] += hh; sec_[q] += er;
            }
        out->snr_da = (float)(10.0 * log10((sh > 1e-12 ? sh : 1e-12) / (se > 1e-12 ? se : 1e-12)));
        for (size_t q = 0; q < CPA1_NDATA; ++q)
            out->snr_da_carrier[q] = (float)(10.0 * log10((shc[q] > 1e-12 ? shc[q] : 1e-12) / (sec_[q] > 1e-12 ? sec_[q] : 1e-12)));
    }
    {
        double e = 0;
        size_t a = (size_t)r.sym0, b = a + 2 * CPA1_NSYM;
        if (b > n) b = n;
        for (size_t i = a; i < b; ++i) { float v = XS(i); e += (double)v * v; }
        double rms = b > a ? sqrt(e / (double)(b - a)) : 0;
        out->sig_dbfs = (float)(20.0 * log10(rms > 1e-9 ? rms : 1e-9));
    }
    // ACK
    cpa1_prof_t cp = cpa1_ctrl_prof[out->ctrl_prof];
    size_t Lc = cpa1_coded_len(CPA1_CTRL_CW, cp.rate) * cp.rep;
    if (section(&r, cp.m, all, CPA1_NDATA, CPA1_HDR_SYMS, cs)) {
        gather(&r, 0, Lc, cs, CPA1_NDATA, cp.m, r.blk);
        uint8_t cw[CPA1_CTRL_CW];
        cpa1_decode_section(r.blk, CPA1_CTRL_CW, cp, cw, r.vit);
        out->ctrl_ok = cpa1_ctrl_unpack(cw, out->ack);
    }
    double pe = r.perr / (double)(r.pn > 0 ? r.pn : 1);
    out->pilot_snr = (float)(-10.0 * log10(pe > 1e-6 ? pe : 1e-6));
    out->end = start + CPA1_CHIRP_UP + CPA1_SYNC_GAP + (2 + CPA1_HDR_SYMS + cs + ds) * CPA1_NSYM + CPA1_CHIRP_DOWN;
    {
        uint32_t clip = 0;
        size_t b = out->end < n ? out->end : n;
        for (size_t i = start; i < b; ++i) if (x[i] >= 32112 || x[i] <= -32113) clip++;   // |v| >= 0.98
        out->clip = clip;
    }
    // data
    if (out->nblk) {
        cpa1_prof_t dp = cpa1_data_prof[out->data_prof];
        size_t per = cpa1_coded_len(CPA1_DATA_CW, dp.rate) * dp.rep;
        bool ok = section(&r, dp.m, bins, nb, (unsigned)(CPA1_HDR_SYMS + cs), ds);
        for (unsigned b = 0; b < out->nblk; ++b) {
            if (!ok) { out->blocks_bad++; continue; }
            gather(&r, b * per, per, ds, nb, dp.m, r.blk);
            uint8_t cw[CPA1_DATA_CW];
            cpa1_decode_section(r.blk, CPA1_DATA_CW, dp, cw, r.vit);
            uint16_t idx; uint8_t fl; size_t len;
            unsigned k = out->nblocks_ok;
            if (cpa1_data_unpack(cw, b, &idx, &fl, out->blk_data[k], &len)) {
                out->blk_idx[k] = idx; out->blk_flags[k] = fl; out->blk_len[k] = (uint8_t)len;
                out->nblocks_ok++;
            } else {
                out->blocks_bad++;
            }
        }
    }
}

// ---------------------------------------------------------------- R frames (§6.7)
#define R_TONES   16
#define R_F0      1500.0f
#define R_DF      375.0f
#define R_GLIDE   240
#define R_GUARD   480
#define R_WIN     (CPA1_R_SYM - R_GUARD)          // 1440 analysed samples per symbol
#define R_NBITS   (2 * (8 * CPA1_R_LEN + 6))      // 204
#define R_SEED    0x2B

typedef struct {
    float   win[R_WIN];                           // Hann
    float   E[CPA1_R_NSYM * R_TONES];
    float   llr[R_NBITS];
    uint8_t bits[R_NBITS];
    uint8_t wh[R_NBITS];                          // whitening
    uint64_t vit[256];                           // Viterbi work (cpa1_viterbi_work(12) = 1632 B)
} r_ws_t;
static r_ws_t* s_rws;

static bool r_init(void) {
    if (s_rws) return true;
    if (!cpa1_modem_init()) return false;
    s_rws = (r_ws_t*)big_alloc(sizeof(r_ws_t));
    if (!s_rws) return false;
    for (unsigned i = 0; i < R_WIN; ++i)                       // numpy.hanning(R_WIN)
        s_rws->win[i] = (float)(0.5 - 0.5 * cos(2.0 * M_PI * i / (R_WIN - 1)));
    cpa1_scrambler_bits(R_SEED, s_rws->wh, R_NBITS);
    return true;
}

static float r_tone(unsigned k, unsigned s) {
    return R_F0 + R_DF * (float)k + ((s & 1u) ? R_DF * 0.5f : 0.0f);
}

void cpa1_r_frame(uint8_t f[CPA1_R_LEN], uint8_t type, uint32_t link_id, uint8_t try_no,
                  int8_t level, uint8_t b8, uint8_t b9) {
    f[0] = type; f[1] = CPA1_R_VER;
    f[2] = (uint8_t)link_id; f[3] = (uint8_t)(link_id >> 8);
    f[4] = (uint8_t)(link_id >> 16); f[5] = (uint8_t)(link_id >> 24);
    f[6] = try_no; f[7] = (uint8_t)level; f[8] = b8; f[9] = b9;
    uint16_t c = cpa1_crc16(f, 10);
    f[10] = (uint8_t)c; f[11] = (uint8_t)(c >> 8);
}

size_t cpa1_r_burst(const uint8_t frame[CPA1_R_LEN], float gain, int16_t* out, size_t cap) {
    if (cap < CPA1_R_BURST_LEN || !r_init()) return 0;
    uint8_t* c = s_rws->bits;
    cpa1_conv_encode(frame, CPA1_R_LEN, CPA1_R12, c);
    uint8_t tones[CPA1_R_NSYM];
    memset(tones, 0, sizeof tones);
    for (unsigned i = 0; i < R_NBITS; ++i)
        tones[i % CPA1_R_NSYM] |= (uint8_t)(((c[i] ^ s_rws->wh[i]) & 1u) << (3 - i / CPA1_R_NSYM));
    size_t o = 0;
    for (unsigned i = 0; i < CPA1_CHIRP_UP; ++i) out[o++] = to_i16(s_up[i] * gain);
    for (unsigned i = 0; i < CPA1_SYNC_GAP; ++i) out[o++] = 0;
    const float a = 1.41421356f * gain;
    const double k2pi = 2.0 * M_PI / CPA1_FS;
    double ph = 0.0;                                   // double: no drift over 2 s
    float prev = r_tone(tones[0], 0);
    const unsigned total = CPA1_R_NSYM * CPA1_R_SYM;
    for (unsigned s = 0; s < CPA1_R_NSYM; ++s) {
        const float ft = r_tone(tones[s], s);
        for (unsigned j = 0; j < CPA1_R_SYM; ++j) {
            const unsigned n = s * CPA1_R_SYM + j;
            float w = 1.0f;
            if (n < CPA1_CHIRP_FADE) w = 0.5f - 0.5f * cosf((float)M_PI * n / CPA1_CHIRP_FADE);
            else if (n >= total - CPA1_CHIRP_FADE) {
                unsigned r = total - 1 - n;
                w = 0.5f - 0.5f * cosf((float)M_PI * r / CPA1_CHIRP_FADE);
            }
            out[o++] = to_i16(sinf((float)ph) * w * a);
            const double f = j < R_GLIDE ? prev + (double)(ft - prev) * j / R_GLIDE : (double)ft;
            ph += k2pi * f;
            if (ph > 2.0 * M_PI) ph -= 2.0 * M_PI;
        }
        prev = ft;
    }
    for (unsigned i = 0; i < CPA1_CHIRP_DOWN; ++i) out[o++] = to_i16(s_down[i] * gain);
    return o;
}

// Energy of the 16 tones of symbol s in x[a, a + R_WIN) (Hann window), tone
// phasors by recurrence (no tables).
static void r_energies(const int16_t* x, size_t a, unsigned s, float* E) {
    for (unsigned k = 0; k < R_TONES; ++k) {
        const double w = 2.0 * M_PI * r_tone(k, s) / CPA1_FS;
        const float cr = (float)cos(w), ci = (float)-sin(w);
        float pr = 1.0f, pi = 0.0f, sr = 0.0f, si = 0.0f;
        for (unsigned i = 0; i < R_WIN; ++i) {
            const float v = XS(a + i) * s_rws->win[i];
            sr += v * pr; si += v * pi;
            const float t = pr * cr - pi * ci;
            pi = pr * ci + pi * cr; pr = t;
            if ((i & 255u) == 255u) {                    // keep |phasor| = 1
                const float g = 1.5f - 0.5f * (pr * pr + pi * pi);
                pr *= g; pi *= g;
            }
        }
        E[k] = sr * sr + si * si;
    }
}

static int fcmp_r(const void* a, const void* b) {
    const float x = *(const float*)a, y = *(const float*)b;
    return x < y ? -1 : x > y;
}

bool cpa1_r_receive(const int16_t* x, size_t n, size_t start, cpa1_r_t* out) {
    memset(out, 0, sizeof *out);
    if (!r_init()) return false;
    const size_t s0 = start + CPA1_CHIRP_UP + CPA1_SYNC_GAP;
    const size_t body = (size_t)CPA1_R_NSYM * CPA1_R_SYM;
    if (s0 + body + CPA1_CHIRP_DOWN + 200 > n) return false;
    // drift from the down-chirp (+-200 samples around where it should be)
    double eps = 0.0;
    {
        const long exp_dn = (long)(s0 + body);
        double bestc = 0.0; long bestd = 0;
        for (long d = -200; d <= 200; ++d) {
            const long p = exp_dn + d;
            if (p < 0) continue;
            float c = 0.0f, e = 0.0f;
            for (unsigned i = 0; i < CPA1_CHIRP_DOWN; ++i) {
                const float v = XS(p + i);
                c += v * s_down[i]; e += v * v;
            }
            const double cn = c / (sqrt(e > 1e-12f ? e : 1e-12f) * s_down_norm);
            if (cn > bestc) { bestc = cn; bestd = d; }
        }
        if (bestc > 0.3) eps = (double)bestd / (double)body;
    }
    float* E = s_rws->E;
    double smax = 0.0, srest = 0.0;
    for (unsigned s = 0; s < CPA1_R_NSYM; ++s) {
        const size_t a = s0 + (size_t)lround((double)(s * CPA1_R_SYM + R_GUARD) * (1.0 + eps));
        float* e = E + s * R_TONES;
        r_energies(x, a, s, e);
        float tmp[R_TONES], mx = 0.0f, sum = 0.0f;
        memcpy(tmp, e, sizeof tmp);
        qsort(tmp, R_TONES, sizeof(float), fcmp_r);
        const float med = 0.5f * (tmp[R_TONES / 2 - 1] + tmp[R_TONES / 2]) + 1e-12f;
        for (unsigned k = 0; k < R_TONES; ++k) { if (e[k] > mx) mx = e[k]; sum += e[k]; }
        smax += mx; srest += (sum - mx) / (R_TONES - 1);
        for (unsigned k = 0; k < R_TONES; ++k) e[k] /= med;   // per-symbol noise normalization
    }
    for (unsigned i = 0; i < R_NBITS; ++i) {
        const unsigned s = i % CPA1_R_NSYM, b = 3 - i / CPA1_R_NSYM;
        const float* e = E + s * R_TONES;
        float e1 = 0.0f, e0 = 0.0f;
        for (unsigned k = 0; k < R_TONES; ++k) {
            if ((k >> b) & 1u) { if (e[k] > e1) e1 = e[k]; }
            else if (e[k] > e0) e0 = e[k];
        }
        float l = e1 - e0;
        if (l > 30.0f) l = 30.0f;
        if (l < -30.0f) l = -30.0f;
        s_rws->llr[i] = s_rws->wh[i] ? -l : l;
    }
    uint8_t f[CPA1_R_LEN];
    const cpa1_prof_t pr = { 1, CPA1_R12, 1 };
    cpa1_decode_section(s_rws->llr, CPA1_R_LEN, pr, f, s_rws->vit);
    out->snr = (float)(10.0 * log10(smax / (srest + 1e-12)));
    const uint16_t c = cpa1_crc16(f, 10);
    if (f[10] != (uint8_t)c || f[11] != (uint8_t)(c >> 8)) return false;
    if (f[1] != CPA1_R_VER || (f[0] != CPA1_R_CALL && f[0] != CPA1_R_ANSWER)) return false;
    out->type = f[0];
    out->link_id = (uint32_t)f[2] | ((uint32_t)f[3] << 8) | ((uint32_t)f[4] << 16) | ((uint32_t)f[5] << 24);
    out->try_no = f[6]; out->level = (int8_t)f[7]; out->b8 = f[8]; out->b9 = f[9];
    out->end = start + (size_t)lround((double)CPA1_R_BURST_LEN * (1.0 + eps));
    return true;
}
