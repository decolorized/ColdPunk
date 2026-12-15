// Sound link CPA1 on the device (0.3.38): ES8311 codec over I2C (Wire),
// ESP-IDF 5 I2S standard mode (Arduino core 3.x), amplifier pin, and the
// listening task. See audio.h and tools/docs/audio_link.md.
//
// NOT YET RUN ON A BOARD. What must be checked first on ES3C28P:
//   * the codec I2C bus: the LCDWiki schematic names it "AU_SCL IIC_SCL
//     CTP_SCL", i.e. the touch bus SDA 16 / SCL 15, address 0x18 (checked
//     2026-12-13 against the schematic and the pin table, not on a board);
//   * the ES8311 register sequence (from Espressif's es8311 driver, 48 kHz,
//     MCLK = 256 fs = 12.288 MHz, I2S slave, 16-bit);
//   * which I2S slot carries the microphone (assumed left);
//   * the time from the PC down-chirp to the start of the answer (§7.3
//     T_TURN_MAX 400 ms; a full A9 burst of 64 blocks needs ~64 Viterbi runs).
//
// SPDX-License-Identifier: MIT
#include "audio.h"

#include <string.h>

#include "display_drivers.h"   // board_config.h + HAS_AUDIO
#include "hal.h"               // mw_sd_* (debug recordings)

#if HAS_AUDIO

#include <Arduino.h>
#include <Wire.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <driver/i2s_std.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "log.h"
#include "../transfer/link.h"
#include "../crypto/memzero.h"

#ifndef AUDIO_CODEC_ADDR
#define AUDIO_CODEC_ADDR 0x18
#endif
#ifndef AUDIO_PA_ON_LEVEL
#define AUDIO_PA_ON_LEVEL 1
#endif
#ifndef AUDIO_PA_PIN
#define AUDIO_PA_PIN -1
#endif
#if defined(AUDIO_I2C_SDA) && defined(AUDIO_I2C_SCL)
#define AUDIO_I2C_SDA_PIN AUDIO_I2C_SDA
#define AUDIO_I2C_SCL_PIN AUDIO_I2C_SCL
#elif defined(TOUCH_SDA) && defined(TOUCH_SCL)
#define AUDIO_I2C_SDA_PIN TOUCH_SDA
#define AUDIO_I2C_SCL_PIN TOUCH_SCL
#else
#define AUDIO_I2C_SDA_PIN -1
#define AUDIO_I2C_SCL_PIN -1
#endif

// Capture window, 11 s mono (was 12 s). The longest burst (A0/C0 with an
// 8 s data section, cpa1_dev_max_burst()) is ~9.9 s; static_assert below.
// 2026-12-13: the answer is built in this same buffer (see g_a.out): the
// link is half-duplex, after a decoded burst the capture is dropped anyway
// (wpos = 0 after play). That saves ~930 KB of PSRAM, which is what the
// owner's board lacked ("no RAM: ... dev 0, PSRAM 1222 KB").
#define CAP_SAMPLES   (11 * CPA1_FS)
#define KEEP_SAMPLES  (2 * CPA1_CHIRP_UP)
#define CHUNK_FRAMES  512
#define SCAN_STEP     4096                   // run the chirp search every 4096 new samples
#define TURN_MIN_MS   100                    // §7.3 T_TURN_MIN
#define DEAF_MS       50                     // §7.3: not listening while and 50 ms after sending
#define TAG           "audio"
// 2026-12-14: the owner's screen showed "chirp 7, hdr- 7, ok 0/0" at a
// clean -30 dBFS: bursts heard, no header decoded. The decoder read I2S
// itself, between an 8192-point FFT search per 4096 samples and the header
// decode; whenever one of those took longer than the DMA ring (8 x 512
// frames = 85 ms), samples were dropped right after the chirp and the
// header no longer lined up. Now a separate reader task (higher priority,
// same core) only moves I2S data into a 3 s PSRAM ring and the decoder
// takes it from there; lost samples are counted ("lost" on the meter).
#define RING_SAMPLES  (3 * CPA1_FS)
#define DMA_DESC      8                      // I2S DMA ring: DMA_DESC x CHUNK_FRAMES x 4 B per direction

namespace {

struct audio_t {
    bool               running;
    volatile bool      stop;
    TaskHandle_t       task;
    TaskHandle_t       rtask;    // I2S reader (2026-12-14)
    int16_t*           ring;     // microphone ring, mono, RING_SAMPLES (PSRAM)
    int16_t*           rio;      // reader's stereo chunk
    volatile uint32_t  rhead;    // samples written by the reader (ever)
    volatile uint32_t  rtail;    // samples taken by the decoder (ever)
    SemaphoreHandle_t  mu;
    i2s_chan_handle_t  tx, rx;
    uint8_t            addr;
    int16_t*           cap;      // capture, mono
    int16_t*           out;      // answer, mono: the same memory as cap
    size_t             out_cap;
    int16_t*           io;       // stereo chunk
    void*              work;     // receiver work
    uint8_t          (*bd)[CPA1_DATA_PAYLOAD];
    cpa1_dev_t*        dev;
    uint8_t            pga;      // ES8311 reg 0x14 PGA step 0..10 (3 dB)
    uint8_t            gain;     // total input gain, dB: PGA (0..30) + ADC scale (0..42)
    uint32_t           agc_hold; // millis() before which the idle AGC does not act
    uint32_t           last_rx_ms;
    bool               any_rx;
};
audio_t g_a;

// 2026-12-13: why the last mw_audio_start() failed, for the screen and the log
// ("Аудиокодек не отвечает" alone did not tell a dead bus from no memory).
char g_diag[160];

void diag_set(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void diag_set(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(g_diag, sizeof g_diag, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof g_diag) n = (int)sizeof g_diag - 1;
    snprintf(g_diag + n, sizeof g_diag - (size_t)n, "; RAM %u (%u) KB, PSRAM %u (%u) KB",
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024u),
             (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) / 1024u),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024u),
             (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM) / 1024u));
    MW_LOGE(TAG, "start failed: %s", g_diag);
}

void* ps_alloc(size_t n) {
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(n);
}
void ps_free(void* p) { free(p); }

// ------------------------------------------------------------------ codec
bool es_write(uint8_t reg, uint8_t val) {
    Wire.beginTransmission(g_a.addr);
    Wire.write(reg);
    Wire.write(val);
    return Wire.endTransmission() == 0;
}

bool es_read(uint8_t reg, uint8_t* val) {
    Wire.beginTransmission(g_a.addr);
    Wire.write(reg);
    if (Wire.endTransmission(false) != 0) return false;
    if (Wire.requestFrom((int)g_a.addr, 1) != 1) return false;
    *val = (uint8_t)Wire.read();
    return true;
}

bool i2c_ack(uint8_t a) {
    Wire.beginTransmission(a);
    return Wire.endTransmission() == 0;
}

// Reads the ES8311 chip ID (0xFD = 0x83, 0xFE = 0x11) at 0x18 / 0x19. Tried
// three times: the first access after MCLK starts may come too early.
bool codec_probe() {
    static const uint8_t addrs[2] = {AUDIO_CODEC_ADDR, AUDIO_CODEC_ADDR == 0x18 ? 0x19 : 0x18};
    int id_a = -1;
    uint8_t id1 = 0, id2 = 0;
    for (int tryn = 0; tryn < 3; ++tryn) {
        for (uint8_t a : addrs) {
            g_a.addr = a;
            id1 = id2 = 0;
            bool r1 = es_read(0xFD, &id1), r2 = es_read(0xFE, &id2);
            if (r1 && r2 && id1 == 0x83 && id2 == 0x11) {
                MW_LOGI(TAG, "ES8311 at 0x%02X", (unsigned)a);
                return true;
            }
            if (r1 || r2) id_a = a;
        }
        delay(10);
    }
    // Not found: list what answers on the bus, so the photo of the screen
    // tells "bus dead" (nothing, or only 0x38 = touch) from "other chip".
    char seen[64];
    size_t n = 0;
    seen[0] = 0;
    for (uint8_t a = 0x08; a < 0x78 && n + 6 < sizeof seen; ++a)
        if (i2c_ack(a)) n += (size_t)snprintf(seen + n, sizeof seen - n, "%s%02X", n ? " " : "", (unsigned)a);
    if (id_a >= 0)
        diag_set("codec: 0x%02X ID %02X %02X (need 83 11); I2C SDA%d SCL%d: %s",
                 (unsigned)id_a, (unsigned)id1, (unsigned)id2, (int)AUDIO_I2C_SDA_PIN, (int)AUDIO_I2C_SCL_PIN,
                 n ? seen : "-");
    else
        diag_set("codec: no ACK at 0x%02X/0x%02X; I2C SDA%d SCL%d: %s",
                 (unsigned)addrs[0], (unsigned)addrs[1], (int)AUDIO_I2C_SDA_PIN, (int)AUDIO_I2C_SCL_PIN,
                 n ? seen : "nothing");
    return false;
}

// 2026-12-14 ("the microphone hears, but only a few dB"): the input gain is
// one number in 3 dB steps, 0..72 dB = analog PGA 0..30 dB (reg 0x14, 3 dB
// steps) + ADC digital scale 0..42 dB (reg 0x16 bits 2:0, 6 dB steps), PGA
// first. Espressif's esp_codec_dev uses PGA 30 dB + 24..42 dB scale; ours
// was 24 + 12 = 36 dB and only moved after a DECODED burst, so a signal too
// weak to decode never got louder. Start: GAIN_START; then the idle AGC
// below (agc_idle) and adjust_gain() after each decoded burst.
#define GAIN_MAX    72
#define GAIN_START  54                              // PGA 30 dB + scale 24 dB, as Espressif

void codec_set_gain(int db) {
    if (db < 0) db = 0;
    if (db > GAIN_MAX) db = GAIN_MAX;
    db -= db % 3;
    int scale = db > 30 ? (db - 30 + 5) / 6 : 0;   // 6 dB steps, the rest on the PGA
    if (scale > 7) scale = 7;
    int pga = (db - 6 * scale) / 3;
    if (pga > 10) pga = 10;
    if (pga < 0) pga = 0;
    g_a.pga = (uint8_t)pga;
    g_a.gain = (uint8_t)(3 * pga + 6 * scale);
    es_write(0x14, (uint8_t)(0x10 | pga));          // MIC1P/MIC1N, PGA step * 3 dB
    es_write(0x16, (uint8_t)(0x20 | scale));        // ADC scale step * 6 dB
}

int g_init_fail_reg = -1;

bool codec_write_chk(uint8_t reg, uint8_t val) {
    bool ok = es_write(reg, val);
    if (!ok && g_init_fail_reg < 0) g_init_fail_reg = reg;
    return ok;
}

bool codec_init() {
#define es_write codec_write_chk
    g_init_fail_reg = -1;
    // Reset, then slave mode with all clocks from MCLK (256 fs).
    bool ok = es_write(0x00, 0x1F);
    delay(20);
    ok &= es_write(0x00, 0x00);
    ok &= es_write(0x00, 0x80);
    ok &= es_write(0x01, 0x3F);
    // 12.288 MHz / 48 kHz: pre_div 1, x1, adc/dac div 1, osr 0x10, lrck 256, bclk /4
    ok &= es_write(0x02, 0x00);
    ok &= es_write(0x05, 0x00);
    ok &= es_write(0x03, 0x10);
    ok &= es_write(0x04, 0x10);
    ok &= es_write(0x07, 0x00);
    ok &= es_write(0x08, 0xFF);
    ok &= es_write(0x06, 0x03);
    // I2S, 16 bit, both directions
    ok &= es_write(0x09, 0x0C);
    ok &= es_write(0x0A, 0x0C);
    // analog power-up
    ok &= es_write(0x0B, 0x00);
    ok &= es_write(0x0C, 0x00);
    ok &= es_write(0x10, 0x1F);
    ok &= es_write(0x11, 0x7F);
    ok &= es_write(0x0D, 0x01);
    ok &= es_write(0x0E, 0x02);
    ok &= es_write(0x12, 0x00);
    ok &= es_write(0x13, 0x10);
    // 2026-12-13, after "the device does not hear": aligned with Espressif's
    // esp_codec_dev es8311.c (open/start): ADC ramp 0x15 = 0x40, GPIO 0x44 =
    // 0x08 (I2C noise immunity, ADC data on ASDOUT as is). Was no 0x15,
    // 0x44 = 0. 2026-12-14: gain PGA 30 + scale 24 dB (codec_set_gain).
    codec_set_gain(GAIN_START);
    ok &= es_write(0x15, 0x40);
    ok &= es_write(0x17, 0xBF);                     // ADC volume 0 dB
    ok &= es_write(0x1B, 0x0A);
    ok &= es_write(0x1C, 0x6A);                     // ADC HPF on (DC removal)
    ok &= es_write(0x37, 0x08);
    ok &= es_write(0x32, 0xBF);                     // DAC volume 0 dB: level is digital (§8.3)
    ok &= es_write(0x31, 0x00);                     // DAC unmuted
    ok &= es_write(0x44, 0x08);                     // no ADC->DAC loopback, I2C filter
    ok &= es_write(0x45, 0x00);
#undef es_write
    if (!ok) diag_set("codec: write to reg 0x%02X failed (addr 0x%02X)", (unsigned)g_init_fail_reg, (unsigned)g_a.addr);
    return ok;
}

void codec_off() {
    es_write(0x32, 0x00);
    es_write(0x31, 0x60);                           // mute DAC
    es_write(0x17, 0x00);                           // ADC volume to -95 dB
    es_write(0x0E, 0xFF);                           // PGA and ADC modulator off
    es_write(0x12, 0x02);                           // DAC off
    es_write(0x0D, 0xFC);                           // analog off
    es_write(0x00, 0x00);
}

void amp(bool on) {
#if AUDIO_PA_PIN >= 0
    digitalWrite(AUDIO_PA_PIN, on ? AUDIO_PA_ON_LEVEL : !AUDIO_PA_ON_LEVEL);
#else
    (void)on;
#endif
}

// ------------------------------------------------------------------ I2S
void i2s_stop();

bool i2s_fail(const char* step, esp_err_t e) {
    diag_set("I2S %s: %s (0x%x)", step, esp_err_to_name(e), (unsigned)e);
    i2s_stop();
    return false;
}

// Starts MCLK/BCLK/LRCK. Done BEFORE the codec is probed: the ES8311 is
// clocked from MCLK and Espressif's own examples bring I2S up first.
// The DMA ring sits in internal RAM (2 x DMA_DESC x 2 KB = 32 KB); with less
// free it retries with half the ring.
bool i2s_start() {
    i2s_chan_config_t cc = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    cc.dma_desc_num = DMA_DESC;
    cc.dma_frame_num = CHUNK_FRAMES;
    cc.auto_clear = true;
    esp_err_t e = i2s_new_channel(&cc, &g_a.tx, &g_a.rx);
    if (e == ESP_ERR_NO_MEM) {
        g_a.tx = g_a.rx = nullptr;
        cc.dma_desc_num = DMA_DESC / 2;
        MW_LOGI(TAG, "I2S: no RAM for %d DMA buffers, trying %d", DMA_DESC, (int)cc.dma_desc_num);
        e = i2s_new_channel(&cc, &g_a.tx, &g_a.rx);
    }
    if (e != ESP_OK) return i2s_fail("channel", e);
    i2s_std_config_t sc = {};
    sc.clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(CPA1_FS);
    sc.clk_cfg.mclk_multiple = I2S_MCLK_MULTIPLE_256;
    sc.slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_STEREO);
    sc.gpio_cfg.mclk = (gpio_num_t)AUDIO_I2S_MCLK;
    sc.gpio_cfg.bclk = (gpio_num_t)AUDIO_I2S_BCLK;
    sc.gpio_cfg.ws = (gpio_num_t)AUDIO_I2S_LRCK;
    sc.gpio_cfg.dout = (gpio_num_t)AUDIO_I2S_DOUT;
    sc.gpio_cfg.din = (gpio_num_t)AUDIO_I2S_DIN;
    if ((e = i2s_channel_init_std_mode(g_a.tx, &sc)) != ESP_OK) return i2s_fail("tx init", e);
    if ((e = i2s_channel_init_std_mode(g_a.rx, &sc)) != ESP_OK) return i2s_fail("rx init", e);
    if ((e = i2s_channel_enable(g_a.tx)) != ESP_OK) return i2s_fail("tx enable", e);
    if ((e = i2s_channel_enable(g_a.rx)) != ESP_OK) return i2s_fail("rx enable", e);
    return true;
}

void i2s_stop() {
    if (g_a.tx) { i2s_channel_disable(g_a.tx); i2s_del_channel(g_a.tx); g_a.tx = nullptr; }
    if (g_a.rx) { i2s_channel_disable(g_a.rx); i2s_del_channel(g_a.rx); g_a.rx = nullptr; }
}

// 2026-12-13: input meter for the screen ("the device does not hear"):
// RMS of both I2S slots over 0.5 s windows, the peak, how many reads came
// back, and the burst detector counters. The microphone slot is picked by
// level: if the other slot is 12 dB louder for two windows in a row (and not
// digital silence), the capture switches to it.
struct meter_t {
    double   sl, sr;          // sums of squares of the window
    int32_t  pk;              // peak |sample| of the window, mic slot
    uint32_t n;               // frames in the window
    float    dbl, dbr;        // last window, dBFS (-120 = silence)
    int32_t  peak;            // last window
    uint8_t  slot;            // 0 left, 1 right
    uint8_t  louder;          // windows the other slot was louder
    uint32_t reads, rd_err;   // I2S reads with data / failed or empty
    uint32_t det, hdr_bad;    // chirps found / headers not decoded
    uint32_t lost;            // samples the decoder fell behind and lost
    uint32_t wav;             // debug recordings written to the SD card
    bool     win;             // a window has just closed (for agc_idle)
    // 2026-12-14: what became of the PC bursts ("no sign that it connects")
    uint32_t rx_ok, rx_bad;   // whole bursts with header decoded / not
    uint32_t answered;        // bursts the link accepted and answered
    uint32_t calls, call_ans; // v6.0: "R2-D2" CALLs heard / answered (§6.7)
    float    last_sig, last_snr;  // last heard burst: level dBFS, header SNR dB
    // 2026-12-14: chirp search time per call (one call per 4096 new samples =
    // 85 ms of sound; above that the decoder falls behind and "lost" grows)
    uint32_t find_n, find_max_us;
    // the last answer: ms from the end of the PC burst to our sound, level
    uint32_t ans_ms;
    float    ans_db;
    uint64_t find_us;
};
meter_t g_m;

float to_db(double ss, uint32_t n) {
    if (!n || ss <= 0) return -120.0f;
    float d = 10.0f * log10f((float)(ss / n) / (32768.0f * 32768.0f));
    return d < -120.0f ? -120.0f : d;
}

void meter_add(const int16_t* io, size_t frames) {
    for (size_t i = 0; i < frames; ++i) {
        int32_t l = io[2 * i], r = io[2 * i + 1];
        g_m.sl += (double)l * l;
        g_m.sr += (double)r * r;
        int32_t a = g_m.slot ? r : l;
        if (a < 0) a = -a;
        if (a > g_m.pk) g_m.pk = a;
    }
    g_m.n += (uint32_t)frames;
    if (g_m.n < CPA1_FS / 2) return;
    g_m.win = true;
    g_m.dbl = to_db(g_m.sl, g_m.n);
    g_m.dbr = to_db(g_m.sr, g_m.n);
    g_m.peak = g_m.pk;
    const float mine = g_m.slot ? g_m.dbr : g_m.dbl, other = g_m.slot ? g_m.dbl : g_m.dbr;
    if (other > -100.0f && other > mine + 12.0f) {
        if (++g_m.louder >= 2) {
            g_m.slot ^= 1;
            g_m.louder = 0;
            MW_LOGI(TAG, "microphone is in the %s I2S slot", g_m.slot ? "right" : "left");
        }
    } else {
        g_m.louder = 0;
    }
    g_m.sl = g_m.sr = 0;
    g_m.pk = 0;
    g_m.n = 0;
}

// The reader: I2S -> meter -> ring (the microphone slot only). Nothing slow
// here, so the DMA never overflows while the decoder computes.
void reader_task(void*) {
    while (!g_a.stop) {
        size_t got = 0;
        if (i2s_channel_read(g_a.rx, g_a.rio, CHUNK_FRAMES * 4, &got, pdMS_TO_TICKS(100)) != ESP_OK || !got) {
            g_m.rd_err++;
            continue;
        }
        g_m.reads++;
        const size_t frames = got / 4;
        meter_add(g_a.rio, frames);
        const unsigned sl = g_m.slot;
        uint32_t h = g_a.rhead;
        for (size_t i = 0; i < frames; ++i, ++h) g_a.ring[h % RING_SAMPLES] = g_a.rio[2 * i + sl];
        __atomic_store_n(&g_a.rhead, h, __ATOMIC_RELEASE);
    }
    g_a.rtask = nullptr;
    vTaskDelete(nullptr);
}

// The decoder side: up to CHUNK_FRAMES new samples from the ring into the
// capture. 0 when none yet (waits a little). *lost = the ring overran and
// samples are missing before these (the burst being received is broken).
size_t read_chunk(size_t* wpos, bool* lost) {
    *lost = false;
    uint32_t h = __atomic_load_n(&g_a.rhead, __ATOMIC_ACQUIRE);
    uint32_t t = g_a.rtail;
    if (h - t > RING_SAMPLES - CHUNK_FRAMES) {         // overran (with a chunk of margin)
        g_m.lost += (h - t) - (RING_SAMPLES - CHUNK_FRAMES);
        t = h - (RING_SAMPLES - CHUNK_FRAMES);
        *lost = true;
    }
    size_t avail = h - t;
    if (!avail) {
        g_a.rtail = t;
        vTaskDelay(pdMS_TO_TICKS(5));
        return 0;
    }
    if (avail > CHUNK_FRAMES) avail = CHUNK_FRAMES;
    for (size_t i = 0; i < avail; ++i) g_a.cap[*wpos + i] = g_a.ring[(t + i) % RING_SAMPLES];
    g_a.rtail = t + (uint32_t)avail;
    *wpos += avail;
    return avail;
}

void play(const int16_t* x, size_t n) {
    amp(true);
    vTaskDelay(pdMS_TO_TICKS(10));
    for (size_t o = 0; o < n && !g_a.stop;) {
        size_t f = n - o < CHUNK_FRAMES ? n - o : CHUNK_FRAMES;
        for (size_t i = 0; i < f; ++i) g_a.io[2 * i] = g_a.io[2 * i + 1] = x[o + i];
        size_t w = 0;
        i2s_channel_write(g_a.tx, g_a.io, f * 4, &w, portMAX_DELAY);
        o += f;
    }
    // silence so the DMA ring drains the last samples before the amp goes off
    memset(g_a.io, 0, CHUNK_FRAMES * 4);
    for (int k = 0; k < 10; ++k) { size_t w = 0; i2s_channel_write(g_a.tx, g_a.io, CHUNK_FRAMES * 4, &w, portMAX_DELAY); }
    amp(false);
}

// Two tones, 880 Hz then 1320 Hz, 150 ms each with 5 ms ramps, RMS at the
// max-volume level (cpa1_max_level_dbfs). Built in the capture buffer, which
// is free before the listening task starts.
void beep(unsigned pct) {
    const float rms = powf(10.0f, cpa1_max_level_dbfs(pct) / 20.0f);
    const float a = rms * 1.41421356f * 32767.0f;
    const size_t seg = CPA1_FS * 150 / 1000, ramp = CPA1_FS * 5 / 1000;
    const float f[2] = {880.0f, 1320.0f};
    size_t n = 0;
    for (int k = 0; k < 2; ++k)
        for (size_t i = 0; i < seg && n < CAP_SAMPLES; ++i, ++n) {
            float g = 1.0f;
            if (i < ramp) g = (float)i / ramp;
            else if (i >= seg - ramp) g = (float)(seg - 1 - i) / ramp;
            g_a.cap[n] = (int16_t)lrintf(a * g * sinf(6.2831853f * f[k] * (float)i / CPA1_FS));
        }
    play(g_a.cap, n);
    MW_LOGI(TAG, "test beep played");
}

// 2026-12-14 ("the device does not recognise the sound"): a burst whose
// header did not decode is saved to the SD card as cpa1_dbg_N.wav (48 kHz
// mono 16-bit, from 0.1 s before the chirp to 0.1 s after the header), at
// most 3 per screen visit, so it can be decoded offline with the Python
// reference (tools/audio_link/cpa1_rx.py). Handshake bursts only carry
// public values (HELLO, PAKE messages); never anything decrypted.
#define WAV_MAX_PER_VISIT 3
void dump_wav(const int16_t* x, size_t n) {
    if (g_m.wav >= WAV_MAX_PER_VISIT || !n || !mw_sd_present()) return;
    char name[32];
    int k = 1;
    for (; k <= 99; ++k) {
        snprintf(name, sizeof name, "cpa1_dbg_%d.wav", k);
        if (!mw_sd_exists(name)) break;
    }
    if (k > 99) return;
    const size_t bytes = 44 + n * 2;
    uint8_t* b = (uint8_t*)ps_alloc(bytes);
    if (!b) return;
    auto le32 = [](uint8_t* p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; };
    auto le16 = [](uint8_t* p, uint16_t v) { p[0] = v; p[1] = v >> 8; };
    memcpy(b, "RIFF", 4); le32(b + 4, (uint32_t)(bytes - 8)); memcpy(b + 8, "WAVEfmt ", 8);
    le32(b + 16, 16); le16(b + 20, 1); le16(b + 22, 1); le32(b + 24, CPA1_FS);
    le32(b + 28, CPA1_FS * 2); le16(b + 32, 2); le16(b + 34, 16);
    memcpy(b + 36, "data", 4); le32(b + 40, (uint32_t)(n * 2));
    for (size_t i = 0; i < n; ++i) le16(b + 44 + 2 * i, (uint16_t)x[i]);
    const mw_err_t e = mw_sd_write_file(name, b, bytes);
    free(b);
    mw_sd_release();
    if (e == MW_OK) {
        g_m.wav++;
        MW_LOGI(TAG, "debug recording %s (%u samples)", name, (unsigned)n);
    }
}

// Discard what the microphone took while we were sending, plus DEAF_MS.
void flush_rx() {
    if (g_a.rtask) {
        // the reader keeps reading: wait out the echo, then drop the ring
        vTaskDelay(pdMS_TO_TICKS(DEAF_MS + 20));
        g_a.rtail = __atomic_load_n(&g_a.rhead, __ATOMIC_ACQUIRE);
        return;
    }
    uint32_t t0 = millis();
    size_t got = 0;
    while (millis() - t0 < DEAF_MS + 20)
        i2s_channel_read(g_a.rx, g_a.io, CHUNK_FRAMES * 4, &got, pdMS_TO_TICKS(20));
}

// ------------------------------------------------------------------ port
size_t port_handle(const uint8_t* msg, size_t len, uint8_t* out, size_t cap) {
    return mw_link_handle(msg, len, out, cap);
}

bool port_busy() { return mw_link_state() == MW_LINK_STATE_BUSY; }

bool port_log_pop(uint8_t* level, char* line, size_t cap) {
    static const char* const k_private[] = {"[auth]", "[pin]", "[unlock]", "[pass", "[devauth]", "[secure"};
    mw_log_level_t lv;
    char buf[MW_LOG_LINE_MAX];
    for (int k = 0; k < 8; ++k) {
        if (!mw_log_pop(&lv, buf, sizeof buf)) return false;
        bool priv = false;
        for (const char* t : k_private) if (strncmp(buf, t, strlen(t)) == 0) priv = true;
        if (priv || (lv != MW_LOG_PROGRESS && lv != MW_LOG_ERROR)) continue;
        *level = (uint8_t)lv;
        strncpy(line, buf, cap - 1);
        line[cap - 1] = '\0';
        return true;
    }
    return false;
}

// Input gain between bursts only (§8.3): keep the training RMS near -20 dBFS.
void adjust_gain(const cpa1_rx_t& r) {
    size_t span = r.end > r.start ? r.end - r.start : 1;
    if ((r.clip > span / 2000 && r.sig_dbfs > -16.0f) || r.sig_dbfs > -8.0f) {
        codec_set_gain((int)g_a.gain - 6);
    } else if (r.sig_dbfs < -36.0f) {
        codec_set_gain((int)g_a.gain + 6);
    }
}

// Idle AGC, once per 0.5 s meter window, only while no burst is being
// received and not within 2 s after one: the gain never moves inside a
// burst. Near clipping (peak > -3 dBFS): -6 dB. Quiet (window RMS below
// -50 dBFS and peak below -20 dBFS): +3 dB, up to GAIN_MAX. So with nothing
// to hear it climbs until the room noise is about -50 dBFS, and a loud PC
// burst pulls it back before the next one.
void agc_idle() {
    if ((int32_t)(millis() - g_a.agc_hold) < 0) return;
    const float mine = g_m.slot ? g_m.dbr : g_m.dbl;
    if (g_m.peak > 23000) {
        codec_set_gain((int)g_a.gain - 6);
    } else if (g_m.peak < 3300 && mine < -50.0f && g_a.gain < GAIN_MAX) {
        codec_set_gain((int)g_a.gain + 3);
    }
}

void audio_task(void*) {
    size_t wpos = 0, scan = 0, last_scan = 0;
    bool found = false, r_wait = false;   // r_wait: no OFDM header, maybe a CALL (§6.7)
    size_t bstart = 0, need = 0;
    while (!g_a.stop) {
        if (wpos + CHUNK_FRAMES > CAP_SAMPLES) {
            size_t keep_from = found ? bstart : (wpos > KEEP_SAMPLES ? wpos - KEEP_SAMPLES : 0);
            if (found && keep_from == 0) {             // a burst longer than the window: give up on it
                found = false; keep_from = wpos - KEEP_SAMPLES;
            }
            memmove(g_a.cap, g_a.cap + keep_from, (wpos - keep_from) * sizeof(int16_t));
            wpos -= keep_from;
            scan = scan > keep_from ? scan - keep_from : 0;
            last_scan = last_scan > keep_from ? last_scan - keep_from : 0;
            if (found) bstart -= keep_from;
        }
        bool lost = false;
        const size_t got = read_chunk(&wpos, &lost);
        if (lost && found) {                           // samples missing inside the burst
            found = false;
            scan = wpos > got ? wpos - got : 0;
        }
        if (!got) continue;
        if (g_m.win) {
            g_m.win = false;
            if (!found) agc_idle();
        }
        xSemaphoreTake(g_a.mu, portMAX_DELAY);
        cpa1_dev_tick(g_a.dev, millis());
        xSemaphoreGive(g_a.mu);
        if (!found) {
            if (wpos - last_scan < SCAN_STEP) continue;
            last_scan = wpos;
            size_t pos, next;
            const int64_t t0 = esp_timer_get_time();
            const bool hit = cpa1_find_burst(g_a.cap, wpos, scan, 0.25f, &pos, &next);
            const uint32_t dt = (uint32_t)(esp_timer_get_time() - t0);
            g_m.find_n++;
            g_m.find_us += dt;
            if (dt > g_m.find_max_us) g_m.find_max_us = dt;
            if (hit) {
                g_m.det++;
                found = true; bstart = pos; need = 0; r_wait = false;
            } else {
                scan = next;
            }
            continue;
        }
        if (!need) {
            if (wpos < bstart + cpa1_rx_header_need()) continue;
            size_t len = 0;
            if (!r_wait) {
                xSemaphoreTake(g_a.mu, portMAX_DELAY);
                const uint8_t* const* masks = cpa1_dev_rx_masks(g_a.dev);
                len = cpa1_rx_peek_len(g_a.cap, wpos, bstart, masks, g_a.work);
                xSemaphoreGive(g_a.mu);
                if (!len) r_wait = true;
            }
            if (!len) {
                // v6.0 (§6.7): no OFDM header - maybe the PC's slow "R2-D2" CALL.
                // Wait for the whole frame (2.2 s) and try it before giving up.
                if (wpos < bstart + CPA1_R_BURST_LEN + 400) continue;
                cpa1_r_t rr;
                if (cpa1_r_receive(g_a.cap, wpos, bstart, &rr) && rr.type == CPA1_R_CALL) {
                    const uint32_t t_end = millis();
                    g_m.calls++;
                    g_m.last_sig = -99.0f; g_m.last_snr = rr.snr;
                    uint8_t f[CPA1_R_LEN];
                    float lv = 0;
                    xSemaphoreTake(g_a.mu, portMAX_DELAY);
                    const bool ans = cpa1_dev_on_call(g_a.dev, &rr, millis(), f, &lv);
                    xSemaphoreGive(g_a.mu);
                    // the answer is built in the capture buffer (shared): drop the capture
                    const size_t n = ans ? cpa1_r_burst(f, powf(10.0f, lv / 20.0f), g_a.out, g_a.out_cap) : 0;
                    found = false; r_wait = false;
                    if (n) {
                        g_m.call_ans++;
                        g_m.ans_db = lv;
                        const uint32_t el = millis() - t_end;
                        g_m.ans_ms = el < TURN_MIN_MS ? TURN_MIN_MS : el;
                        if (el < TURN_MIN_MS) vTaskDelay(pdMS_TO_TICKS(TURN_MIN_MS - el));
                        play(g_a.out, n);
                        flush_rx();
                        wpos = scan = last_scan = 0;
                    } else {
                        scan = rr.end; last_scan = 0;
                    }
                    g_a.agc_hold = millis() + 2000;
                    continue;
                }
                r_wait = false;
                // heard, header not decoded
                cpa1_rx_t r;
                memset(&r, 0, sizeof r);
                r.hdr_fail = true;
                {   // level of what was heard, for the meter
                    const size_t n0 = cpa1_rx_header_need(), e0 = bstart + n0 < wpos ? bstart + n0 : wpos;
                    double ss = 0;
                    for (size_t i = bstart; i < e0; ++i) ss += (double)g_a.cap[i] * g_a.cap[i];
                    g_m.last_sig = to_db(ss, (uint32_t)(e0 - bstart));
                    g_m.last_snr = -99.0f;
                    const size_t pre = CPA1_FS / 10;
                    const size_t d0 = bstart > pre ? bstart - pre : 0;
                    const size_t d1 = e0 + pre < wpos ? e0 + pre : wpos;
                    dump_wav(g_a.cap + d0, d1 - d0);
                }
                g_m.hdr_bad++;
                xSemaphoreTake(g_a.mu, portMAX_DELAY);
                cpa1_dev_on_burst(g_a.dev, &r, millis());
                xSemaphoreGive(g_a.mu);
                found = false; scan = bstart + CPA1_CHIRP_UP;
                continue;
            }
            need = len + 400;
            continue;
        }
        if (wpos < bstart + need) continue;
        // the whole burst is here
        uint32_t t_end = millis();
        cpa1_rx_t r;
        r.blk_data = g_a.bd;
        xSemaphoreTake(g_a.mu, portMAX_DELAY);
        cpa1_receive(g_a.cap, wpos, bstart, cpa1_dev_rx_masks(g_a.dev), g_a.work, &r);
        bool answer = cpa1_dev_on_burst(g_a.dev, &r, millis());
        size_t n = answer ? cpa1_dev_build(g_a.dev, g_a.out, g_a.out_cap) : 0;
        if (answer) { g_a.last_rx_ms = millis(); g_a.any_rx = true; }
        if (r.ok) g_m.rx_ok++; else g_m.rx_bad++;
        if (n) g_m.answered++;
        g_m.last_sig = r.sig_dbfs;
        g_m.last_snr = r.ok ? r.snr_da : -99.0f;
        xSemaphoreGive(g_a.mu);
        if (r.ok) adjust_gain(r);
        g_a.agc_hold = millis() + 2000;
        if (n) {
            uint32_t el = millis() - t_end;
            {
                cpa1_status_t st;
                xSemaphoreTake(g_a.mu, portMAX_DELAY);
                cpa1_dev_status(g_a.dev, &st);
                xSemaphoreGive(g_a.mu);
                g_m.ans_db = st.level_dbfs;
                g_m.ans_ms = el < TURN_MIN_MS ? TURN_MIN_MS : el;
            }
            if (el < TURN_MIN_MS) vTaskDelay(pdMS_TO_TICKS(TURN_MIN_MS - el));
            if (el > 400) MW_LOGD(TAG, "answer late: %u ms after the PC burst", (unsigned)el);
            play(g_a.out, n);
            flush_rx();
            wpos = scan = last_scan = 0;
        } else if (answer) {
            // the build may have written into the capture (same buffer): drop it
            wpos = scan = last_scan = 0;
        } else {
            scan = r.end ? r.end : bstart + CPA1_CHIRP_UP;
            last_scan = 0;
        }
        found = false;
        mw_memzero(g_a.bd, CPA1_MAX_BLOCKS * CPA1_DATA_PAYLOAD);
    }
    g_a.task = nullptr;
    vTaskDelete(nullptr);
}

void free_all() {
    if (g_a.dev) { cpa1_dev_destroy(g_a.dev); g_a.dev = nullptr; }
    if (g_a.cap) { mw_memzero(g_a.cap, CAP_SAMPLES * sizeof(int16_t)); free(g_a.cap); g_a.cap = nullptr; }
    g_a.out = nullptr;                               // points into cap
    if (g_a.io) { free(g_a.io); g_a.io = nullptr; }
    if (g_a.rio) { free(g_a.rio); g_a.rio = nullptr; }
    if (g_a.ring) { mw_memzero(g_a.ring, RING_SAMPLES * sizeof(int16_t)); free(g_a.ring); g_a.ring = nullptr; }
    if (g_a.work) { free(g_a.work); g_a.work = nullptr; }
    if (g_a.bd) { mw_memzero(g_a.bd, CPA1_MAX_BLOCKS * CPA1_DATA_PAYLOAD); free(g_a.bd); g_a.bd = nullptr; }
}

}  // namespace

extern "C" {

bool mw_audio_available(void) { return true; }
const char* mw_audio_diag(void) { return g_diag; }

void mw_audio_meter_text(char* buf, size_t cap) {
    if (!cap) return;
    if (!g_a.running) { buf[0] = 0; return; }
    // Line 1: the microphone. Line 2: the PC bursts - chirps found, headers
    // not decoded, whole bursts decoded / not, answered; the last one's level
    // and SNR. "ok" growing with "ans 0" = heard and decoded, but the link
    // drops it (another protocol version on the PC, other link id).
    // "find A/B ms": chirp search, average / worst per call; the budget is
    // 85 ms per call (4096 samples), "lost" grows when it is exceeded.
    int n = snprintf(buf, cap, "MIC L %d R %d dBFS, pk %d, gain %d dB, %s; I2S %u/%u, lost %u, find %u/%u ms",
             (int)lrintf(g_m.dbl), (int)lrintf(g_m.dbr), (int)g_m.peak, (int)g_a.gain,
             g_m.slot ? "R" : "L", (unsigned)g_m.reads, (unsigned)g_m.rd_err, (unsigned)g_m.lost,
             (unsigned)(g_m.find_n ? (g_m.find_us / g_m.find_n + 500) / 1000 : 0),
             (unsigned)((g_m.find_max_us + 500) / 1000));
    if (n < 0 || (size_t)n >= cap) return;
    n += snprintf(buf + n, cap - (size_t)n, "\nPC: call %u/%u, chirp %u, hdr- %u, ok %u/%u, ans %u%s",
             (unsigned)g_m.calls, (unsigned)g_m.call_ans, (unsigned)g_m.det, (unsigned)(g_m.hdr_bad + g_m.rx_bad), (unsigned)g_m.rx_ok,
             (unsigned)(g_m.rx_ok + g_m.rx_bad), (unsigned)g_m.answered, g_m.wav ? ", wav" : "");
    // the answer: delay after the PC burst (the PC waits ~1.7 s) and level
    if ((g_m.answered || g_m.call_ans) && n > 0 && (size_t)n < cap)
        snprintf(buf + n, cap - (size_t)n, " (%u ms, %d dBFS)", (unsigned)g_m.ans_ms, (int)lrintf(g_m.ans_db));
    if (g_m.det) {
        size_t m = strlen(buf);
        if (g_m.last_snr > -90.0f)
            snprintf(buf + m, cap - m, "; last %d dBFS, SNR %d dB", (int)lrintf(g_m.last_sig), (int)lrintf(g_m.last_snr));
        else
            snprintf(buf + m, cap - m, "; last %d dBFS", (int)lrintf(g_m.last_sig));
    }
}
bool mw_audio_running(void) { return g_a.running; }

mw_err_t mw_audio_start(unsigned max_vol_pct) {
    if (g_a.running) return MW_OK;
    g_diag[0] = 0;
    if (!g_a.mu) g_a.mu = xSemaphoreCreateMutex();
    if (!g_a.mu) { diag_set("no RAM for the mutex"); return MW_ERR_MEMORY; }
    if (!cpa1_modem_init()) { diag_set("no RAM for the modem tables"); return MW_ERR_MEMORY; }
    if (!mw_link_inited()) mw_link_init();
#if AUDIO_PA_PIN >= 0
    pinMode(AUDIO_PA_PIN, OUTPUT);
#endif
    amp(false);
#if defined(AUDIO_I2C_SDA) && defined(AUDIO_I2C_SCL)
    if (!Wire.begin(AUDIO_I2C_SDA, AUDIO_I2C_SCL)) {   // no-op when the touch driver already did it
        diag_set("I2C bus SDA%d SCL%d does not start", (int)AUDIO_I2C_SDA, (int)AUDIO_I2C_SCL);
        return MW_ERR_IO;
    }
#endif
    // MCLK first, then the codec (was: codec probed with no clock at all).
    if (!i2s_start()) return MW_ERR_IO;
    delay(20);
    if (!codec_probe()) { i2s_stop(); return MW_ERR_IO; }
    // Largest blocks first (rx work 1.2 MB, device 2 MB in 5 blocks, capture
    // 1 MB), so a fragmented PSRAM fails less often.
    g_a.work = ps_alloc(cpa1_rx_work_size());
    cpa1_dev_port_t port = {};
    port.handle = port_handle;
    port.log_pop = port_log_pop;
    port.busy = port_busy;
    port.alloc = ps_alloc;
    port.free = ps_free;
    g_a.dev = cpa1_dev_create(&port, max_vol_pct);
    g_a.cap = (int16_t*)ps_alloc(CAP_SAMPLES * sizeof(int16_t));
    g_a.out_cap = cpa1_dev_max_burst();
    if (g_a.out_cap > CAP_SAMPLES) g_a.out_cap = CAP_SAMPLES;   // cannot happen, see CAP_SAMPLES
    g_a.out = g_a.cap;
    g_a.io = (int16_t*)heap_caps_malloc(CHUNK_FRAMES * 4, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    g_a.bd = (uint8_t(*)[CPA1_DATA_PAYLOAD])ps_alloc(CPA1_MAX_BLOCKS * CPA1_DATA_PAYLOAD);
    g_a.ring = (int16_t*)ps_alloc(RING_SAMPLES * sizeof(int16_t));
    g_a.rio = (int16_t*)ps_alloc(CHUNK_FRAMES * 4);
    if (!g_a.cap || !g_a.out || !g_a.io || !g_a.work || !g_a.bd || !g_a.dev || !g_a.ring || !g_a.rio) {
        diag_set("no RAM: cap %d out %d io %d work %d blk %d dev %d ring %d", g_a.cap != nullptr,
                 g_a.out != nullptr, g_a.io != nullptr, g_a.work != nullptr, g_a.bd != nullptr,
                 g_a.dev != nullptr, g_a.ring != nullptr && g_a.rio != nullptr);
        i2s_stop();
        free_all();
        return MW_ERR_MEMORY;
    }
    if (!codec_init()) {
        i2s_stop();
        codec_off();
        free_all();
        return MW_ERR_IO;
    }
    // 2026-12-14 (owner): a short two-tone beep when the screen opens, to
    // hear that the speaker and the amplifier work. Not a protocol burst
    // (the PC does not listen yet, §7.1); at the "Макс. громкость" level.
    g_a.stop = false;
    beep(max_vol_pct);
    flush_rx();
    memset(&g_m, 0, sizeof g_m);
    g_a.agc_hold = millis() + 1000;                  // let the ADC settle first
    g_m.dbl = g_m.dbr = -120.0f;
    g_a.stop = false;
    g_a.any_rx = false;
    g_a.running = true;
    mw_link_set_audio(true);
    g_a.rhead = 0;
    g_a.rtail = 0;
    if (xTaskCreatePinnedToCore(reader_task, "cpa1rd", 4096, nullptr, 6, &g_a.rtask, 1) != pdPASS) {
        diag_set("no RAM for the 4 KB reader stack");
        g_a.running = false;
        mw_audio_stop();
        return MW_ERR_MEMORY;
    }
    if (xTaskCreatePinnedToCore(audio_task, "cpa1", 16384, nullptr, 3, &g_a.task, 1) != pdPASS) {
        diag_set("no RAM for the 16 KB task stack");
        g_a.running = false;
        mw_audio_stop();
        return MW_ERR_MEMORY;
    }
    MW_LOGP("sound link: listening");
    return MW_OK;
}

void mw_audio_stop(void) {
    if (!g_a.running && !g_a.dev) return;
    g_a.stop = true;
    for (int i = 0; i < 300 && (g_a.task || g_a.rtask); ++i) delay(10);   // both end within one chunk / burst
    amp(false);
    i2s_stop();
    codec_off();
    mw_link_set_audio(false);
    xSemaphoreTake(g_a.mu, portMAX_DELAY);
    free_all();                                            // wipes the session keys
    xSemaphoreGive(g_a.mu);
    g_a.running = false;
    MW_LOGP("sound link: off");
}

void mw_audio_status(cpa1_status_t* st) {
    memset(st, 0, sizeof *st);
    if (!g_a.dev) return;
    xSemaphoreTake(g_a.mu, portMAX_DELAY);
    cpa1_dev_status(g_a.dev, st);
    xSemaphoreGive(g_a.mu);
}

void mw_audio_restart(void) {
    if (!g_a.dev) return;
    xSemaphoreTake(g_a.mu, portMAX_DELAY);
    cpa1_dev_reset(g_a.dev);
    xSemaphoreGive(g_a.mu);
}

void mw_audio_keep_link(void) {
    if (!g_a.dev) return;
    xSemaphoreTake(g_a.mu, portMAX_DELAY);
    cpa1_dev_keep_link(g_a.dev);
    xSemaphoreGive(g_a.mu);
}

void mw_audio_set_pairs(const mw_pair_table_t* t) {
    if (!g_a.dev) return;
    xSemaphoreTake(g_a.mu, portMAX_DELAY);
    cpa1_dev_set_pairs(g_a.dev, t);
    xSemaphoreGive(g_a.mu);
}

bool mw_audio_pair_accept(const uint8_t dev_pub[32]) {
    if (!g_a.dev) return false;
    xSemaphoreTake(g_a.mu, portMAX_DELAY);
    const bool ok = cpa1_dev_pair_accept(g_a.dev, dev_pub);
    xSemaphoreGive(g_a.mu);
    return ok;
}

uint32_t mw_audio_idle_ms(void) {
    if (!g_a.any_rx) return UINT32_MAX;
    return millis() - g_a.last_rx_ms;
}

}  // extern "C"

#else  // !HAS_AUDIO

extern "C" {
bool     mw_audio_available(void) { return false; }
const char* mw_audio_diag(void) { return ""; }
void mw_audio_meter_text(char* buf, size_t cap) { if (cap) buf[0] = 0; }
mw_err_t mw_audio_start(unsigned) { return MW_ERR_NOT_SUPPORTED; }
void     mw_audio_stop(void) {}
bool     mw_audio_running(void) { return false; }
void     mw_audio_status(cpa1_status_t* st) { memset(st, 0, sizeof *st); }
void     mw_audio_restart(void) {}
void     mw_audio_keep_link(void) {}
void     mw_audio_set_pairs(const mw_pair_table_t*) {}
bool     mw_audio_pair_accept(const uint8_t*) { return false; }
uint32_t mw_audio_idle_ms(void) { return UINT32_MAX; }
}

#endif
