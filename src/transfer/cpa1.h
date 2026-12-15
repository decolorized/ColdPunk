// ============================================================================
// CPA1 - the sound (speaker / microphone) link, device side.
//
// Normative description: tools/docs/audio_link.md (v5.0). Python reference
// and tests: tools/audio_link/. This header carries the constants and the
// three layers, all platform independent (compiled into the host tests):
//
//   cpa1_fec.c    CRC16, scrambler, PN9, Reed-Solomon, convolutional code
//                 K=7 with puncturing + soft Viterbi, interleaver maps.
//   cpa1_modem.c  OFDM: burst transmitter (bit exact with cpa1_ref.py) and
//                 receiver (a C port of cpa1_rx.py: chirp search, channel
//                 from the training symbols, pilot tracking, impulsive noise
//                 de-weighting, clock drift from the down-chirp, data-aided
//                 SNR, LLRs, decoding of header / ACK / data blocks).
//   cpa1_link.c   the device endpoint (cpa1_proto.py, role "dev"): block
//                 streams with selective repeat, records, the secure session
//                 (handshake v2, 0.3.40: the device shows a random code and
//                 checks it itself - PAKE on X25519, crypto/pake.c - HKDF,
//                 ChaCha20-Poly1305), ACK block
//                 with the §10.6 tag rules, rate / mask / volume adaptation,
//                 quiet start (§8.4), progress "X KB of Y KB" (§9.1), and the
//                 bridge to the protocol-3 dispatcher mw_link_handle().
//
// The audio hardware (ES8311 codec, I2S, amplifier) and the task that runs
// capture -> decode -> reply live in hal/audio_es8311.cpp.
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_CPA1_H
#define MW_CPA1_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "../crypto/pair.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------- constants
#define CPA1_FS            48000
#define CPA1_NFFT          1024
#define CPA1_NCP           256
#define CPA1_NSYM          1280
#define CPA1_BIN_LO        32
#define CPA1_BIN_HI        191
#define CPA1_NUSED         160
#define CPA1_NPILOT        20
#define CPA1_NDATA         140
#define CPA1_CHIRP_UP      4096
#define CPA1_CHIRP_DOWN    2048
#define CPA1_CHIRP_FADE    64
#define CPA1_SYNC_GAP      256
#define CPA1_ZC_ROOT       7
#define CPA1_ROT_K         37
#define CPA1_HDR_LEN       16
#define CPA1_HDR_SYMS      8
#define CPA1_ACK_LEN       52
#define CPA1_ACK_SIGNED    44          // bytes covered by the tag
#define CPA1_CTRL_INFO     56          // ACK + CRC32
#define CPA1_CTRL_CW       72          // RS(72,56)
#define CPA1_CTRL_NSYM_RS  16
#define CPA1_DATA_INFO     223
#define CPA1_DATA_CW       255         // RS(255,223)
#define CPA1_DATA_NSYM_RS  32
#define CPA1_DATA_PAYLOAD  215
#define CPA1_WINDOW        64
#define CPA1_MAX_BLOCKS    64
#define CPA1_SEED_PAD      0x7F
#define CPA1_SEED_CTRL     0x5D
#define CPA1_HDR_MAGIC     0xA1
#define CPA1_N_DATA_PROF   10
#define CPA1_N_CTRL_PROF   3
#define CPA1_BACKOFF       24          // FFT window starts this far inside the CP

// header flags
#define CPA1_F_DEV         0x01        // direction: 1 = device -> PC
#define CPA1_F_MORE        0x02
#define CPA1_F_RETX        0x04
#define CPA1_F_BUSY        0x08

// code rates
enum { CPA1_R12 = 0, CPA1_R23 = 1, CPA1_R34 = 2 };

typedef struct {
    uint8_t m;      // bits per carrier: 1, 2, 4, 6
    uint8_t rate;   // CPA1_R12 / R23 / R34
    uint8_t rep;    // repetition
} cpa1_prof_t;

extern const cpa1_prof_t cpa1_data_prof[CPA1_N_DATA_PROF];   // A0..A9
extern const cpa1_prof_t cpa1_ctrl_prof[CPA1_N_CTRL_PROF];   // C0..C2
extern const cpa1_prof_t cpa1_hdr_prof;                      // BPSK 1/2 x4

// ---------------------------------------------------------------- FEC
uint16_t cpa1_crc16(const uint8_t* b, size_t n);             // CCITT-FALSE
uint32_t cpa1_crc32(const uint8_t* b, size_t n);             // IEEE (zlib)
// x^7 + x^4 + 1, 7-bit state. Bit `i` of the sequence that starts at `seed`.
void     cpa1_scrambler_bits(uint8_t seed, uint8_t* bits, size_t n);
void     cpa1_scramble(uint8_t* buf, size_t n, uint8_t seed);  // in place
uint8_t  cpa1_data_seed(unsigned pos);                         // (pos % 127) + 1
uint8_t  cpa1_pn9(unsigned i);                                 // i % 511
float    cpa1_pilot_value(unsigned sym, unsigned pilot);       // +-1

// Reed-Solomon over GF(256), poly 0x11D, fcr 0, generator 2. `k` message
// bytes, `nsym` parity bytes appended (shortened codes: k + nsym < 255).
void     cpa1_rs_encode(const uint8_t* msg, size_t k, unsigned nsym, uint8_t* parity);
// Corrects up to nsym/2 byte errors in place. Returns the number of
// corrected bytes, or -1 when the word cannot be decoded.
int      cpa1_rs_decode(uint8_t* cw, size_t n, unsigned nsym);

// Number of coded bits of `nbytes` bytes (6 tail bits) at a rate, without
// repetition.
size_t   cpa1_coded_len(size_t nbytes, unsigned rate);
// Coded bits (one 0/1 per byte), returns the count = cpa1_coded_len().
size_t   cpa1_conv_encode(const uint8_t* in, size_t nbytes, unsigned rate, uint8_t* bits);
// Section bits of one info string with repetition (encode_section()).
size_t   cpa1_encode_section(const uint8_t* in, size_t nbytes, cpa1_prof_t p, uint8_t* bits);

// Soft decoding of a section: `llr` holds rep * coded_len LLRs in section
// order (>0 favours 1). `work` needs cpa1_viterbi_work(nbytes) bytes.
size_t   cpa1_viterbi_work(size_t nbytes);
void     cpa1_decode_section(const float* llr, size_t nbytes, cpa1_prof_t p,
                             uint8_t* out, void* work);

// Interleaver (§5.6): number of OFDM symbols for L bits on nc carriers of m
// bits, and the (symbol, carrier, bit) of section bit i.
static inline size_t cpa1_il_syms(size_t L, size_t nc, unsigned m) {
    size_t nb = nc * m;
    size_t s = (L + nb - 1) / nb;
    return s ? s : 1;
}
static inline void cpa1_il_where(size_t i, size_t S, size_t nc,
                                 size_t* s, size_t* q, size_t* t) {
    size_t r = i / S;
    *s = i % S;
    *q = (r % nc + *s * CPA1_ROT_K) % nc;
    *t = r / nc;
}
// Inverse: the section bit that goes to (s, q, t).
static inline size_t cpa1_il_index(size_t s, size_t q, size_t t, size_t S, size_t nc) {
    size_t qq = (q + nc - (s * CPA1_ROT_K) % nc) % nc;
    return (t * nc + qq) * S + s;
}

// ---------------------------------------------------------------- blocks
void cpa1_burst_header(uint8_t out[CPA1_HDR_LEN], uint8_t flags, uint8_t data_prof,
                       uint8_t ctrl_prof, uint8_t mask_id, uint16_t seq,
                       uint32_t link_id, uint8_t nblk, uint8_t atten);
bool cpa1_header_ok(const uint8_t h[CPA1_HDR_LEN]);
void cpa1_ctrl_block(const uint8_t ack[CPA1_ACK_LEN], uint8_t out[CPA1_CTRL_CW]);
// payload <= 215 bytes; pos = place of the block in its burst.
void cpa1_data_block(uint16_t idx, const uint8_t* payload, size_t len, unsigned pos,
                     uint8_t flags, uint8_t out[CPA1_DATA_CW]);
// The 52-byte ACK from a decoded 72-byte code word; false on RS/CRC failure.
bool cpa1_ctrl_unpack(uint8_t cw[CPA1_CTRL_CW], uint8_t ack[CPA1_ACK_LEN]);
// Data block from a decoded 255-byte word: false on RS/CRC/length failure.
bool cpa1_data_unpack(uint8_t cw[CPA1_DATA_CW], unsigned pos, uint16_t* idx,
                      uint8_t* flags, uint8_t* payload, size_t* len);

// Data bins enabled by a 20-byte mask (NULL = all 140). Returns the count.
size_t cpa1_mask_bins(const uint8_t* mask20, uint16_t* bins);

// ---------------------------------------------------------------- modem
// Must be called once (tables: FFT twiddles, chirps, training symbol).
// Returns false when out of memory.
bool   cpa1_modem_init(void);

typedef struct {
    const uint8_t* header;        // 16 bytes
    const uint8_t* ctrl;          // 72 bytes (code word)
    const uint8_t* blocks;        // nblk * 255 bytes (code words)
    unsigned       nblk;
    uint8_t        data_prof;
    uint8_t        ctrl_prof;
    const uint8_t* mask;          // 20 bytes or NULL
    float          gain;          // linear, 10^(level_dBFS/20)
} cpa1_tx_t;

// Samples of the burst (for buffer sizing).
size_t cpa1_burst_len(unsigned data_prof, unsigned ctrl_prof, unsigned nblk, size_t nbins);
// Writes the burst as int16 mono. `bits_work` needs cpa1_tx_work(...) bytes.
size_t cpa1_tx_work(unsigned data_prof, unsigned ctrl_prof, unsigned nblk);
size_t cpa1_tx_burst(const cpa1_tx_t* t, int16_t* out, size_t cap, void* bits_work);

// Normalized correlation search for the up-chirp in x[from, n). Returns true
// and the start index of the strongest peak within CHIRP_UP samples after
// the first crossing of `thr` (cpa1_rx.find_bursts). `*next` = where the
// next search may start (keep the last CHIRP_UP samples when it returns
// false so a chirp across two buffers is found).
bool cpa1_find_burst(const int16_t* x, size_t n, size_t from, float thr,
                     size_t* pos, size_t* next);

#define CPA1_RX_MAX_DATA_SYMS  320

typedef struct {
    bool     ok;                  // header decoded
    bool     hdr_fail;            // burst heard but the header did not decode
    uint8_t  header[CPA1_HDR_LEN];
    uint8_t  flags, data_prof, ctrl_prof, mask_id, nblk, atten;
    uint16_t seq;
    uint32_t link_id;
    bool     ctrl_ok;
    uint8_t  ack[CPA1_ACK_LEN];
    float    snr_db[CPA1_NUSED];  // per used bin, from the training symbols
    float    snr_da;              // data-aided SNR on the header, dB
    float    snr_da_carrier[CPA1_NDATA];
    float    snr_min;
    float    pilot_snr;
    float    peak_dbfs;
    float    sig_dbfs;
    float    eps_ppm;
    uint32_t clip;
    size_t   start, end;          // samples
    // data
    unsigned blocks_bad;
    unsigned nblocks_ok;
    uint16_t blk_idx[CPA1_MAX_BLOCKS];
    uint8_t  blk_flags[CPA1_MAX_BLOCKS];
    uint8_t  blk_len[CPA1_MAX_BLOCKS];
    uint8_t  (*blk_data)[CPA1_DATA_PAYLOAD];   // caller-provided [64][215]
} cpa1_rx_t;

// Work memory for cpa1_receive (LLR grid of the largest data section +
// Viterbi). Allocate once (PSRAM on the device).
size_t cpa1_rx_work_size(void);

// Samples needed after `start` before the header can be decoded.
size_t cpa1_rx_header_need(void);
// Decodes only the header (no drift correction) and returns the expected
// total burst length in samples (end - start), or 0 if the header failed.
size_t cpa1_rx_peek_len(const int16_t* x, size_t n, size_t start,
                        const uint8_t* const masks[256], void* work);

// Decodes one burst whose up-chirp starts at `start`. masks[id] = the 20-byte
// masks this receiver proposed (NULL entries = unknown). out->blk_data must
// point to 64*215 bytes.
void cpa1_receive(const int16_t* x, size_t n, size_t start,
                  const uint8_t* const masks[256], void* work, cpa1_rx_t* out);


// ---------------------------------------------------------------- R frames (§6.7)
// 2026-12-15 (doc v6.0): the "R2-D2" call. Before the first OFDM burst the PC
// sends CALL frames and the device ANSWERs: slow 16-tone FSK (51 symbols of
// 40 ms, a 5 ms glide between tones), the same chirps around it, ~45 bit/s.
#define CPA1_R_LEN         12
#define CPA1_R_SYM         1920
#define CPA1_R_NSYM        51
#define CPA1_R_BURST_LEN   (CPA1_CHIRP_UP + CPA1_SYNC_GAP + CPA1_R_NSYM * CPA1_R_SYM + CPA1_CHIRP_DOWN)
#define CPA1_R_CALL        0x52
#define CPA1_R_ANSWER      0x72
#define CPA1_R_VER         1

typedef struct {
    uint8_t  type, try_no, b8, b9;
    int8_t   level;               // sender's level, dBFS RMS
    uint32_t link_id;
    float    snr;                 // tone-to-empty-tone ratio, dB
    size_t   end;                 // sample after the down-chirp
} cpa1_r_t;

void   cpa1_r_frame(uint8_t out[CPA1_R_LEN], uint8_t type, uint32_t link_id, uint8_t try_no,
                    int8_t level, uint8_t b8, uint8_t b9);
// The whole frame (chirp, tones, chirp) at RMS `gain` (1.0 = 0 dBFS).
// Returns CPA1_R_BURST_LEN, or 0 if cap is too small.
size_t cpa1_r_burst(const uint8_t frame[CPA1_R_LEN], float gain, int16_t* out, size_t cap);
// Decodes an R frame whose up-chirp starts at `start` (needs
// start + CPA1_R_BURST_LEN + 200 samples, fewer = false). CRC + version checked.
bool   cpa1_r_receive(const int16_t* x, size_t n, size_t start, cpa1_r_t* out);

// ---------------------------------------------------------------- device endpoint
// Adaptation constants (§8): thresholds of the data-aided SNR per profile.
#define CPA1_MAX_PROFILE     9
#define CPA1_V_START       (-36.0f)
#define CPA1_V_STEP          6.0f
#define CPA1_V_MAX_PRE     (-12.0f)
// v6.0 (2026-12-15): every link starts at A0/C0, the rate moves one step at a time;
// after an ANSWER to a CALL the next new link_id starts at the ANSWER's level.
#define CPA1_START_DATA      0
#define CPA1_START_CTRL      0
#define CPA1_T_HINT_MS      120000u
#define CPA1_MAX_VOL_DEFAULT 70           // "Макс. громкость", percent
#define CPA1_HS_VERSION      2            // handshake v2 (HELLO / HELLO_R / CONFIRM)
#define CPA1_T_CONFIRM_MS  60000u         // HELLO_R sent, waiting for the PC's CONFIRM
#define CPA1_N_FAIL          3            // wrong codes before the device stops answering
#define CPA1_E_CODE          9            // ABORT reason: the code typed on the PC is wrong
#define CPA1_E_PAIR          10           // 0.3.41: paired HELLO not taken (unknown PC / bad proof)
#define CPA1_HF_PAIRED       0x01         // HELLO / HELLO_R flags: paired handshake (§10.8)
#define CPA1_IN_PAIR_OFFER   0x04         // SEALED inner, PC -> device: S_pc | n | name
#define CPA1_IN_PAIRED       0x05         // SEALED inner, device -> PC: S_dev
#define CPA1_FEAT_PAIR       0x01         // CONFIRMED byte 1: the device takes PAIR_OFFER
#define CPA1_FEAT_PAIRED     0x02         //                   this session is a paired one
#define CPA1_T_IDLE_MS     600000u
#define CPA1_REC_MAX       300000u        // longest record accepted
#define CPA1_PROGRESS_MIN  1024u

// §8.3: device setting 10..100 % -> highest digital RMS level, dBFS.
float cpa1_max_level_dbfs(unsigned pct);

typedef struct {
    // Protocol-3 dispatcher (mw_link_handle): one message in, the reply out.
    size_t (*handle)(const uint8_t* msg, size_t len, uint8_t* out, size_t cap);
    // Next log line for the PC (levels 0/1 only are sent over sound, §11.6).
    bool   (*log_pop)(uint8_t* level, char* line, size_t cap);
    // Protocol-3 state is BUSY (sets the BUSY flag of the device bursts).
    bool   (*busy)(void);
    void*  (*alloc)(size_t n);            // NULL: malloc
    void   (*free)(void* p);
    void   (*random)(void* out, size_t n); // NULL: mw_random_bytes (tests: fixed bytes)
} cpa1_dev_port_t;

typedef enum {
    CPA1_S_LISTEN = 0,     // no link_id yet: microphone on, waiting for the PC
    CPA1_S_HANDSHAKE,      // a PC is calling / HELLO_R sent, waiting for its CONFIRM
    CPA1_S_READY,          // the PC proved the code, protocol 3 runs
    CPA1_S_ABORTED,        // ABORT sent or received (reason in abort_reason)
    CPA1_S_CLOSED          // the session broke (bad tag / counter) or CLOSE
} cpa1_state_t;

typedef struct {
    cpa1_state_t state;
    uint8_t  abort_reason;
    char     code[8];         // "123456": on screen until the PC proved it ("" when READY)
    uint8_t  fails;           // sessions that ended without the right code
    bool     locked;          // CPA1_N_FAIL reached: the device no longer answers
    char     peer_name[33];   // program name from HELLO, printable ASCII only
    bool     new_link;        // a PC with another link_id calls while confirmed
    uint8_t  prof_tx, prof_rx, ctrl_tx;
    float    level_dbfs;      // my transmit level
    float    snr_db;          // last data-aided SNR
    uint32_t bursts_rx;
    bool     rx_prog;  uint32_t rx_done, rx_total;    // §9.1, bytes
    bool     tx_prog;  uint32_t tx_done, tx_total;
    uint32_t acks_bad_tag;
    // 0.3.41 pairing (§10.8)
    bool     paired;          // this session: a paired PC, no code
    char     pair_name[MW_PAIR_NAME_MAX + 1];
    bool     pair_offer;      // code session, the PC offers to be remembered
    uint8_t  pair_offer_pub[32];
    char     pair_offer_name[MW_PAIR_NAME_MAX + 1];
    bool     pair_sent;
} cpa1_status_t;

typedef struct cpa1_dev cpa1_dev_t;

// Allocates the endpoint (about 650 KB: stream buffers; PSRAM on the device).
cpa1_dev_t* cpa1_dev_create(const cpa1_dev_port_t* port, unsigned max_vol_pct);
void        cpa1_dev_destroy(cpa1_dev_t* d);
// Back to listening: forgets the link, the session and all keys. A new code
// after a confirmed session; the count of wrong codes stays.
void        cpa1_dev_reset(cpa1_dev_t* d);
// The user keeps the confirmed link when another PC calls (clears new_link).
void        cpa1_dev_keep_link(cpa1_dev_t* d);
// Timeouts (T_CONFIRM, T_IDLE). now_ms: any monotonic clock.
void        cpa1_dev_tick(cpa1_dev_t* d, uint32_t now_ms);
// A decoded burst (cpa1_receive). Returns true when the device must answer.
bool        cpa1_dev_on_burst(cpa1_dev_t* d, const cpa1_rx_t* r, uint32_t now_ms);
// Masks this receiver proposed, for cpa1_receive().
const uint8_t* const* cpa1_dev_rx_masks(const cpa1_dev_t* d);
// The answer burst. Returns the samples written (0 = no room).
size_t      cpa1_dev_build(cpa1_dev_t* d, int16_t* out, size_t cap);
// Upper bound of the answer length in samples (for the output buffer).
// v6.0 (§7.1): a decoded CALL -> true and the ANSWER frame + its level
// (dBFS RMS, -36 + 6 x try, at most -12) when the device should answer.
bool        cpa1_dev_on_call(cpa1_dev_t* d, const cpa1_r_t* r, uint32_t now_ms,
                             uint8_t frame[CPA1_R_LEN], float* level);
size_t      cpa1_dev_max_burst(void);
void        cpa1_dev_status(const cpa1_dev_t* d, cpa1_status_t* st);
// 0.3.41 pairing (§10.8): the paired PCs (copied; NULL = none, offers are
// still taken), and "Запомнить этот ПК" ticked: SEALED{PAIRED(dev_pub)}.
void        cpa1_dev_set_pairs(cpa1_dev_t* d, const mw_pair_table_t* t);
bool        cpa1_dev_pair_accept(cpa1_dev_t* d, const uint8_t dev_pub[32]);

#ifdef __cplusplus
}
#endif
#endif
