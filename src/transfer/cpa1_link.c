// CPA1 device endpoint (tools/docs/audio_link.md §7-§11, v5.0: handshake v2).
// A C port of tools/audio_link/cpa1_proto.py, role "dev": TxStream,
// RxStream, Session and Endpoint. The PC is the master; the device only
// answers PC bursts.
//
// SPDX-License-Identifier: MIT
#include "cpa1.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../crypto/aead_chacha.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"
#include "../crypto/x25519.h"
#include "../crypto/pair.h"
#include "../crypto/pake.h"
#include "../hal/secure_mem.h"

#define REC_HELLO     1
#define REC_HELLO_R   2
#define REC_CONFIRM   3                 // v2 (REVEAL in v1): tag_pc[16]
#define REC_ABORT     4
#define REC_SEALED    0x10
#define IN_CONFIRMED  1
#define IN_LINK       2
#define IN_CLOSE      3
#define SEALED_LINK_OVERHEAD (8 + 1 + 24 + 16)

#define TX_CAP   (CPA1_REC_MAX + 64 * 1024)     // outgoing stream bytes
#define RX_CAP   (CPA1_REC_MAX + 2 * CPA1_DATA_PAYLOAD)
#define LINK_OUT (256u * 1024u + 64u)            // protocol-3 reply buffer
#define NREC     8

static const float TH[CPA1_N_DATA_PROF] = {0, 0, 2, 4, 6.5f, 10, 12.5f, 14.5f, 18, 20};
#define MARGIN 2.0f
static const uint8_t CTRL_FOR_DATA[CPA1_N_DATA_PROF] = {0, 1, 1, 2, 2, 2, 2, 2, 2, 2};

static uint16_t d16(uint16_t a, uint16_t b) { return (uint16_t)(a - b); }

float cpa1_max_level_dbfs(unsigned pct) {
    if (pct < 10) pct = 10;
    if (pct > 100) pct = 100;
    float v = -5.9f + 20.0f * log10f((float)pct / 100.0f);
    return roundf(v * 10.0f) / 10.0f;
}

typedef struct { uint16_t idx; uint32_t off; uint8_t len; bool used; } txslot_t;
typedef struct { uint32_t a, b, shown, acked; } txrec_t;
typedef struct { uint16_t idx; uint8_t len; bool used; uint8_t data[CPA1_DATA_PAYLOAD]; } rxslot_t;

typedef enum { SS_IDLE, SS_WAIT_CONFIRM, SS_CONFIRMED, SS_ABORTED, SS_CLOSED } sstate_t;

// 0.3.44: the secrets of a link, in internal RAM only (never PSRAM).
typedef struct {
    uint8_t tag_pc[16];
    uint8_t k_tx[32], k_rx[32], a_tx[32], a_rx[32];
    char    code[8];                // the code on the screen (§10.2)
} cpa1_sec_t;

struct cpa1_dev {
    cpa1_dev_port_t port;
    float    max_level;
    // v6.0 (§7.1): level of the last ANSWER to a CALL, the start level of the
    // next new link_id for CPA1_T_HINT_MS
    bool     hint_ok;
    float    hint_level;
    uint32_t hint_ms;
    // ---- tx stream (stream offsets are absolute; tbuf[0] = offset tbase)
    uint8_t* tbuf;
    uint32_t tbase, tlen, tcut;              // written / cut into blocks (absolute)
    txslot_t pend[CPA1_WINDOW];
    unsigned npend;
    uint16_t next_idx;
    txrec_t  recs[NREC];
    unsigned nrec;
    // ---- rx stream
    uint16_t ne;
    rxslot_t ooo[CPA1_WINDOW];
    uint8_t* obuf;
    uint32_t olen;
    // ---- link
    uint32_t link_id;
    uint16_t seq;
    uint8_t  data_prof, ctrl_prof, tx_mask_id;
    uint8_t  tx_masks[256][20];
    bool     tx_mask_ok[256];
    uint8_t  rx_masks[256][20];
    const uint8_t* rx_mask_ptr[256];
    float    level;
    bool     heard_any, sent_any, peer_tagged, busy;
    unsigned miss;
    uint16_t ack_seq;
    bool     have_meas;
    float    m_peak, m_snr_min, m_pilot;
    uint32_t m_clip;
    uint8_t  peer_rec;
    float    max_data_s;
    uint8_t  prop_id, next_mask_id;
    int8_t   vol_req;
    uint8_t  heard_bad;
    unsigned clean, hold;
    bool     vol_useless;
    int8_t   last_req;
    float    last_snr;
    uint8_t  hs_cap;
    bool     new_link;
    uint32_t bursts_rx, acks_bad_tag;
    float    last_snr_da;
    uint8_t  last_rx_prof;
    uint32_t last_rx_ms, confirm_since_ms;
    bool     clock_ok;
    // ---- session
    sstate_t ss;
    uint8_t  abort_reason;
    // 0.3.44: tag, session keys and the code live in internal RAM (`s`,
    // secure_mem.h); the device struct itself and its buffers are in PSRAM.
    cpa1_sec_t* s;
    bool     keys;
    uint64_t ctr_tx, ctr_rx;
    // ---- the code on the screen (survives link resets, §10.2)
    bool     attempt;            // HELLO_R sent for this session: a guess was spent
    bool     used;               // a session was confirmed with the current code
    uint8_t  fails;
    char     peer_name[33];
    // ---- pairing (0.3.41, §10.8)
    mw_pair_table_t* pairs;      // kept across links (dalloc)
    bool     pairing_on;
    bool     paired;             // this session
    char     pair_name[MW_PAIR_NAME_MAX + 1];
    bool     offer, offer_sent;
    uint8_t  offer_pub[32];
    char     offer_name[MW_PAIR_NAME_MAX + 1];
    // ---- buffers
    uint8_t* bits_work;
    uint8_t  blocks[CPA1_MAX_BLOCKS][CPA1_DATA_CW];
};

static void* dalloc(cpa1_dev_t* d, size_t n) { return d->port.alloc ? d->port.alloc(n) : malloc(n); }
static void dfree(cpa1_dev_t* d, void* p) { if (!p) return; if (d->port.free) d->port.free(p); else free(p); }

static void put32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t* p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static void put64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
static uint64_t get64(const uint8_t* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }

// ------------------------------------------------------------------ reset
static void wipe_session(cpa1_dev_t* d) {
    if (d->s) {
        mw_memzero(d->s->tag_pc, sizeof d->s->tag_pc); mw_memzero(d->s->k_tx, sizeof d->s->k_tx);
        mw_memzero(d->s->k_rx, sizeof d->s->k_rx); mw_memzero(d->s->a_tx, sizeof d->s->a_tx);
        mw_memzero(d->s->a_rx, sizeof d->s->a_rx);
    }
    d->keys = false;
}

static void get_random(cpa1_dev_t* d, void* out, size_t n) {
    if (d->port.random) d->port.random(out, n);
    else mw_random_bytes(out, n);
}

static void new_code(cpa1_dev_t* d) {
    if (!d->s) return;
    mw_pake_random_code(d->s->code, d->port.random);
    d->used = false;
}

// The session that got HELLO_R ended without the right CONFIRM (wrong code,
// ABORT, timeout, another PC): one failed try and a new code (§10.2).
static void attempt_end(cpa1_dev_t* d) {
    if (!d->attempt) return;
    d->attempt = false;
    if (d->ss == SS_CONFIRMED) return;
    if (d->fails < 255) d->fails++;
    new_code(d);
}

static void link_reset(cpa1_dev_t* d, uint32_t link_id) {
    attempt_end(d);
    wipe_session(d);
    if (d->tbuf) mw_memzero(d->tbuf, TX_CAP);
    if (d->obuf) mw_memzero(d->obuf, RX_CAP);
    d->tbase = d->tlen = d->tcut = 0;
    memset(d->pend, 0, sizeof d->pend); d->npend = 0; d->next_idx = 0;
    memset(d->recs, 0, sizeof d->recs); d->nrec = 0;
    d->ne = 0; mw_memzero(d->ooo, sizeof d->ooo); d->olen = 0;
    d->link_id = link_id; d->seq = 0;
    d->data_prof = CPA1_START_DATA; d->ctrl_prof = CPA1_START_CTRL; d->tx_mask_id = 0;   // v6.0: A0/C0
    memset(d->tx_mask_ok, 0, sizeof d->tx_mask_ok);
    memset(d->rx_mask_ptr, 0, sizeof d->rx_mask_ptr);
    d->level = CPA1_V_START;
    d->heard_any = d->sent_any = d->peer_tagged = false;
    d->miss = 0; d->ack_seq = 0xFFFF; d->have_meas = false;
    d->peer_rec = CPA1_START_DATA; d->max_data_s = 8.0f;
    d->prop_id = 0; d->next_mask_id = 1; d->vol_req = 0; d->heard_bad = 0;
    d->clean = d->hold = 0; d->vol_useless = false; d->last_req = 0; d->last_snr = 0;
    d->hs_cap = CPA1_MAX_PROFILE; d->new_link = false;
    d->ss = SS_IDLE; d->abort_reason = 0; d->ctr_tx = d->ctr_rx = 0;
    d->peer_name[0] = '\0';
    d->confirm_since_ms = 0;
    d->paired = d->offer = d->offer_sent = false;
    mw_memzero(d->pair_name, sizeof d->pair_name);
    mw_memzero(d->offer_pub, sizeof d->offer_pub);
    mw_memzero(d->offer_name, sizeof d->offer_name);
}

// Largest burst cpa1_dev_build() makes: the same block count rule there
// (max_data_s <= 8 s, all 140 bins), for every data and control profile.
static size_t bits_work_size(void) {
    size_t best = 0;
    for (unsigned dp = 0; dp < CPA1_N_DATA_PROF; ++dp) {
        cpa1_prof_t pr = cpa1_data_prof[dp];
        size_t per = cpa1_coded_len(CPA1_DATA_CW, pr.rate) * pr.rep;
        size_t capb = (size_t)(int)(8.0f * 37.5f) * CPA1_NDATA * pr.m;
        size_t n = capb / per;
        if (n < 1) n = 1;
        if (n > CPA1_MAX_BLOCKS) n = CPA1_MAX_BLOCKS;
        for (unsigned cp = 0; cp < CPA1_N_CTRL_PROF; ++cp) {
            size_t w = cpa1_tx_work(dp, cp, (unsigned)n);
            if (w > best) best = w;
        }
    }
    return best;
}

cpa1_dev_t* cpa1_dev_create(const cpa1_dev_port_t* port, unsigned pct) {
    cpa1_dev_port_t p;
    memset(&p, 0, sizeof p);
    if (port) p = *port;
    cpa1_dev_t* d = (cpa1_dev_t*)(p.alloc ? p.alloc(sizeof(cpa1_dev_t)) : malloc(sizeof(cpa1_dev_t)));
    if (!d) return NULL;
    memset(d, 0, sizeof *d);
    d->port = p;
    d->max_level = cpa1_max_level_dbfs(pct);
    d->tbuf = (uint8_t*)dalloc(d, TX_CAP);
    d->obuf = (uint8_t*)dalloc(d, RX_CAP);
    // 2026-12-13 (PSRAM): no separate protocol-3 reply buffer (replies are
    // built straight in tbuf, on_link_msg), and bits_work sized for the
    // largest burst cpa1_dev_build can make, not A0 x 64 blocks (~1 MB).
    d->bits_work = (uint8_t*)dalloc(d, bits_work_size());
    // 0.3.44: the pairing table (device key) and the session secrets in
    // internal RAM only (secure_mem.h), not from port.alloc (PSRAM).
    d->pairs = (mw_pair_table_t*)mw_secure_alloc(sizeof *d->pairs);
    d->s = (cpa1_sec_t*)mw_secure_alloc(sizeof *d->s);
    if (!d->tbuf || !d->obuf || !d->bits_work || !d->pairs || !d->s) { cpa1_dev_destroy(d); return NULL; }
    link_reset(d, 0);
    new_code(d);
    return d;
}

void cpa1_dev_destroy(cpa1_dev_t* d) {
    if (!d) return;
    link_reset(d, 0);
    dfree(d, d->tbuf); dfree(d, d->obuf); dfree(d, d->bits_work);
    mw_secure_free(d->pairs, sizeof *d->pairs);
    mw_secure_free(d->s, sizeof *d->s);
    d->pairs = NULL;
    d->s = NULL;
    void (*fr)(void*) = d->port.free;
    mw_memzero(d, sizeof *d);
    if (fr) fr(d); else free(d);
}

void cpa1_dev_reset(cpa1_dev_t* d) {
    const bool used = d->used || (d->ss == SS_CONFIRMED && !d->paired);   // paired: code untouched
    link_reset(d, 0);
    if (used) new_code(d);                       // a code is good for one session only
}

// ------------------------------------------------------------------ tx stream
static uint32_t shown_size(uint8_t t, uint32_t n) {
    return (t == REC_SEALED && n > SEALED_LINK_OVERHEAD) ? n - SEALED_LINK_OVERHEAD : n;
}

static uint32_t tx_low_needed(const cpa1_dev_t* d) {
    uint32_t low = d->tcut;
    for (unsigned i = 0; i < CPA1_WINDOW; ++i)
        if (d->pend[i].used && d->pend[i].off < low) low = d->pend[i].off;
    for (unsigned i = 0; i < d->nrec; ++i)
        if (d->recs[i].acked < d->recs[i].b - d->recs[i].a && d->recs[i].a < low) low = d->recs[i].a;
    return low;
}

// Reserve `n` bytes at the end of the stream; returns the pointer or NULL.
static uint8_t* tx_reserve(cpa1_dev_t* d, size_t n) {
    if ((size_t)(d->tlen - d->tbase) + n > TX_CAP) {
        uint32_t low = tx_low_needed(d);
        uint32_t drop = low - d->tbase;
        if (drop) {
            memmove(d->tbuf, d->tbuf + drop, d->tlen - low);
            d->tbase = low;
        }
        if ((size_t)(d->tlen - d->tbase) + n > TX_CAP) return NULL;
    }
    return d->tbuf + (d->tlen - d->tbase);
}

static void tx_commit(cpa1_dev_t* d, size_t n) {
    const uint8_t* p = d->tbuf + (d->tlen - d->tbase);
    uint32_t t = p[0], len = get32(p + 1);
    if (d->nrec == NREC) {                       // forget the oldest finished record
        unsigned k = 0;
        for (; k < NREC; ++k) if (d->recs[k].acked >= d->recs[k].b - d->recs[k].a) break;
        if (k == NREC) k = 0;
        memmove(&d->recs[k], &d->recs[k + 1], (NREC - 1 - k) * sizeof(txrec_t));
        d->nrec--;
    }
    txrec_t* r = &d->recs[d->nrec++];
    r->a = d->tlen; r->b = d->tlen + (uint32_t)n; r->shown = shown_size((uint8_t)t, len); r->acked = 0;
    d->tlen += (uint32_t)n;
}

static bool tx_record(cpa1_dev_t* d, uint8_t type, const uint8_t* body, size_t n) {
    uint8_t* p = tx_reserve(d, n + 5);
    if (!p) return false;
    p[0] = type; put32(p + 1, (uint32_t)n);
    if (n) memcpy(p + 5, body, n);
    tx_commit(d, n + 5);
    return true;
}

static bool tx_has_data(const cpa1_dev_t* d) { return d->npend || d->tcut < d->tlen; }

static void tx_acked(cpa1_dev_t* d, txslot_t* s) {
    uint32_t a = s->off, b = s->off + s->len;
    for (unsigned i = 0; i < d->nrec; ++i) {
        uint32_t lo = a > d->recs[i].a ? a : d->recs[i].a;
        uint32_t hi = b < d->recs[i].b ? b : d->recs[i].b;
        if (hi > lo) d->recs[i].acked += hi - lo;
    }
    s->used = false;
    d->npend--;
}

static void tx_on_ack(cpa1_dev_t* d, uint16_t ne, uint64_t bm) {
    for (unsigned i = 0; i < CPA1_WINDOW; ++i) {
        txslot_t* s = &d->pend[i];
        if (!s->used) continue;
        uint16_t dd = d16(ne, s->idx);
        if (dd >= 1 && dd <= 32767) { tx_acked(d, s); continue; }
        int e = (int)d16(s->idx, ne) - 1;
        if (e >= 0 && e < 64 && ((bm >> e) & 1u)) tx_acked(d, s);
    }
}

// Blocks for the next burst: the pending ones (oldest first), then new ones.
static unsigned tx_blocks(cpa1_dev_t* d, unsigned maxn, uint16_t* idx, uint32_t* off, uint8_t* len) {
    unsigned n = 0;
    uint16_t base = d->next_idx;
    if (d->npend) {
        uint16_t ref = (uint16_t)(d->next_idx - 32768);
        bool first = true;
        for (unsigned i = 0; i < CPA1_WINDOW; ++i)
            if (d->pend[i].used && (first || d16(d->pend[i].idx, ref) < d16(base, ref))) { base = d->pend[i].idx; first = false; }
    }
    // pending, sorted by distance from base
    for (uint16_t k = 0; k < CPA1_WINDOW && n < maxn; ++k) {
        uint16_t want = (uint16_t)(base + k);
        for (unsigned i = 0; i < CPA1_WINDOW; ++i)
            if (d->pend[i].used && d->pend[i].idx == want) {
                idx[n] = want; off[n] = d->pend[i].off; len[n] = d->pend[i].len; n++;
                break;
            }
    }
    while (n < maxn && d->tcut < d->tlen && d16(d->next_idx, base) < CPA1_WINDOW) {
        unsigned slot = 0;
        while (slot < CPA1_WINDOW && d->pend[slot].used) slot++;
        if (slot == CPA1_WINDOW) break;
        uint32_t l = d->tlen - d->tcut;
        if (l > CPA1_DATA_PAYLOAD) l = CPA1_DATA_PAYLOAD;
        txslot_t* s = &d->pend[slot];
        s->idx = d->next_idx; s->off = d->tcut; s->len = (uint8_t)l; s->used = true;
        d->npend++;
        idx[n] = s->idx; off[n] = s->off; len[n] = s->len; n++;
        d->tcut += l;
        d->next_idx++;
    }
    return n;
}

static bool tx_progress(const cpa1_dev_t* d, uint32_t* done, uint32_t* total) {
    for (unsigned i = 0; i < d->nrec; ++i) {
        const txrec_t* r = &d->recs[i];
        uint32_t L = r->b - r->a;
        if (r->acked < L) {
            if (r->shown < CPA1_PROGRESS_MIN) return false;
            *done = (uint32_t)((uint64_t)r->acked * r->shown / L);
            *total = r->shown;
            return true;
        }
    }
    return false;
}

// ------------------------------------------------------------------ rx stream
static void rx_put(cpa1_dev_t* d, uint16_t idx, const uint8_t* p, uint8_t len) {
    uint16_t dd = d16(idx, d->ne);
    if (dd >= CPA1_WINDOW) return;
    for (unsigned i = 0; i < CPA1_WINDOW; ++i) if (d->ooo[i].used && d->ooo[i].idx == idx) return;
    unsigned slot = 0;
    while (slot < CPA1_WINDOW && d->ooo[slot].used) slot++;
    if (slot == CPA1_WINDOW) return;
    d->ooo[slot].used = true; d->ooo[slot].idx = idx; d->ooo[slot].len = len;
    memcpy(d->ooo[slot].data, p, len);
    for (;;) {
        unsigned k = 0;
        for (; k < CPA1_WINDOW; ++k) if (d->ooo[k].used && d->ooo[k].idx == d->ne) break;
        if (k == CPA1_WINDOW) break;
        if (d->olen + d->ooo[k].len <= RX_CAP) {
            memcpy(d->obuf + d->olen, d->ooo[k].data, d->ooo[k].len);
            d->olen += d->ooo[k].len;
        } else {
            d->olen = RX_CAP + 1;               // overflow: the record check aborts
        }
        mw_memzero(&d->ooo[k], sizeof d->ooo[k]);
        d->ne++;
    }
}

static uint64_t rx_bitmap(const cpa1_dev_t* d) {
    uint64_t bm = 0;
    for (unsigned i = 0; i < CPA1_WINDOW; ++i) {
        if (!d->ooo[i].used) continue;
        int e = (int)d16(d->ooo[i].idx, d->ne) - 1;
        if (e >= 0 && e < 64) bm |= (uint64_t)1 << e;
    }
    return bm;
}

static bool rx_progress(const cpa1_dev_t* d, uint32_t* done, uint32_t* total) {
    if (d->olen < 5 || d->olen > RX_CAP) return false;
    uint32_t n = get32(d->obuf + 1);
    uint32_t shown = shown_size(d->obuf[0], n);
    if (shown < CPA1_PROGRESS_MIN || n == 0) return false;
    uint32_t got = d->olen - 5;
    for (unsigned i = 0; i < CPA1_WINDOW; ++i) if (d->ooo[i].used) got += d->ooo[i].len;
    if (got > n) got = n;
    *done = (uint32_t)((uint64_t)got * shown / n);
    *total = shown;
    return true;
}

// ------------------------------------------------------------------ session
static void hkdf_expand_str(uint8_t* out, size_t n, const uint8_t prk[32], const char* info) {
    mw_hkdf_expand(out, n, prk, (const uint8_t*)info, strlen(info));
}

static void abort_session(cpa1_dev_t* d, uint8_t reason) {
    uint8_t b = reason;
    tx_record(d, REC_ABORT, &b, 1);
    d->ss = SS_ABORTED;
    d->abort_reason = reason;
    wipe_session(d);
    attempt_end(d);
}

static void close_session(cpa1_dev_t* d, uint8_t reason) {
    if (d->ss == SS_CONFIRMED && !d->paired) d->used = true;
    d->ss = SS_CLOSED;
    d->abort_reason = reason;
    wipe_session(d);
    attempt_end(d);
}

// SEALED record built in place: [type][len][ctr][inner...][tag]
static bool seal_inner_begin(cpa1_dev_t* d, size_t inner_cap, uint8_t** inner) {
    uint8_t* p = tx_reserve(d, 5 + 8 + inner_cap + MW_AEAD_TAG_LEN);
    if (!p) return false;
    *inner = p + 13;
    return true;
}

static void seal_inner_finish(cpa1_dev_t* d, size_t inner_len) {
    uint8_t* p = d->tbuf + (d->tlen - d->tbase);
    uint64_t ctr = d->ctr_tx++;
    uint32_t body = (uint32_t)(8 + inner_len + MW_AEAD_TAG_LEN);
    p[0] = REC_SEALED; put32(p + 1, body);
    put64(p + 5, ctr);
    uint8_t nonce[12] = {0}, aad[17];
    put64(nonce + 4, ctr);
    memcpy(aad, "CPA1", 4); put32(aad + 4, d->link_id); aad[8] = REC_SEALED; put64(aad + 9, ctr);
    mw_aead_chacha_seal(d->s->k_tx, nonce, aad, sizeof aad, p + 13, inner_len, p + 13);
    tx_commit(d, 5 + body);
}

static bool seal_small(cpa1_dev_t* d, const uint8_t* inner, size_t n) {
    uint8_t* q;
    if (!seal_inner_begin(d, n, &q)) return false;
    memcpy(q, inner, n);
    seal_inner_finish(d, n);
    return true;
}

// A protocol-3 message (reply or LOG event) to the PC.
static bool send_link_msg(cpa1_dev_t* d, const uint8_t* msg, size_t n) {
    uint8_t* q;
    if (!seal_inner_begin(d, 1 + n, &q)) return false;
    q[0] = IN_LINK;
    memcpy(q + 1, msg, n);
    seal_inner_finish(d, 1 + n);
    return true;
}

// HELLO v2 (§10.2): ver 2 | 0 | link_id u32 | nonce_pc[16] | Y_pc[32] | m | name[m].
// The PC made Y_pc from the code the user typed; the answer carries the
// device's share and tag_dev, which the PC can only check with that code.
static void on_hello_paired(cpa1_dev_t* d, const uint8_t* b, uint32_t n);

static void on_hello(cpa1_dev_t* d, const uint8_t* b, uint32_t n) {
    if (n >= 2 && b[0] == CPA1_HS_VERSION && b[1] == CPA1_HF_PAIRED) { on_hello_paired(d, b, n); return; }
    if (n < 2 || b[0] != CPA1_HS_VERSION || b[1] != 0) {
        // A v1 HELLO (or a newer one): ABORT 3 and keep listening. The PC
        // calls with v1 first to find out the firmware (§10.2): no try is
        // spent and nothing is shown here.
        uint8_t r = 3;
        tx_record(d, REC_ABORT, &r, 1);
        return;
    }
    if (n < 55 || get32(b + 2) != d->link_id) { abort_session(d, 7); return; }
    unsigned nl = b[54];
    if (nl > 32) nl = 32;
    if (55 + nl > n) nl = n - 55;
    unsigned o = 0;
    for (unsigned i = 0; i < nl; ++i) {
        uint8_t ch = b[55 + i];
        d->peer_name[o++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
    }
    d->peer_name[o] = '\0';
    const uint8_t* sid = b + 2;                       // link_id | nonce_pc
    const uint8_t* y_pc = b + 22;
    uint8_t g[32], y[32], isk[32], hr[68];
    mw_pake_generator(g, d->s->code, "cpa2", sid, 20);
    get_random(d, y, 32);
    hr[0] = CPA1_HS_VERSION; hr[1] = 0;
    bool ok = mw_pake_share(hr + 2, y, g);             // Y_dev
    ok = ok && mw_pake_isk(isk, y, y_pc, y_pc, hr + 2, sid, 20);
    mw_memzero(y, sizeof y);
    mw_memzero(g, sizeof g);
    if (!ok) { mw_memzero(isk, sizeof isk); abort_session(d, 6); return; }
    get_random(d, hr + 34, 16);                        // nonce_dev
    hr[50] = CPA1_MAX_PROFILE; hr[51] = 3;
    // th = SHA-256("ColdPunk-audio-v2" | link_id | HELLO | HELLO_R[0..52))
    uint8_t th[32], prk[32], lid[4];
    mw_sha256_ctx c;
    mw_sha256_init(&c);
    mw_sha256_update(&c, (const uint8_t*)"ColdPunk-audio-v2", 17);
    put32(lid, d->link_id);
    mw_sha256_update(&c, lid, 4);
    mw_sha256_update(&c, b, n);
    mw_sha256_update(&c, hr, 52);
    mw_sha256_final(&c, th);
    mw_hkdf_extract(prk, th, 32, isk, 32);
    hkdf_expand_str(d->s->k_rx, 32, prk, "cpa2 key pc->dev");
    hkdf_expand_str(d->s->k_tx, 32, prk, "cpa2 key dev->pc");
    hkdf_expand_str(d->s->a_rx, 32, prk, "cpa2 ack pc->dev");
    hkdf_expand_str(d->s->a_tx, 32, prk, "cpa2 ack dev->pc");
    hkdf_expand_str(hr + 52, 16, prk, "cpa2 confirm dev");
    hkdf_expand_str(d->s->tag_pc, 16, prk, "cpa2 confirm pc");
    d->keys = true;
    mw_memzero(isk, sizeof isk); mw_memzero(prk, sizeof prk); mw_memzero(th, sizeof th);
    tx_record(d, REC_HELLO_R, hr, sizeof hr);
    mw_memzero(hr, sizeof hr);
    d->attempt = true;                                 // from here a wrong / missing CONFIRM costs a try
    d->ss = SS_WAIT_CONFIRM;
}

// Paired HELLO (0.3.41, §10.8): ver 2 | 1 | link_id | nonce_pc[16] | E_pc[32] |
// pc_id[8] | m | name[m]. Both static keys are proven, no code. An unknown
// PC gets ABORT 10 and no try is spent (there is nothing to guess); the
// device keeps listening for the code HELLO that follows.
static void on_hello_paired(cpa1_dev_t* d, const uint8_t* b, uint32_t n) {
    if (n < 63 || get32(b + 2) != d->link_id) { abort_session(d, 7); return; }
    const mw_pair_pc_t* pc = mw_pair_find(d->pairs, b + 54);
    if (!pc) {
        // Like the v1 probe: ABORT 10 and keep listening, so the PC goes on
        // with the code in the same call (it dropped this device's record).
        uint8_t r = CPA1_E_PAIR;
        tx_record(d, REC_ABORT, &r, 1);
        return;
    }
    unsigned nl = b[62];
    if (nl > 32) nl = 32;
    if (63 + nl > n) nl = n - 63;
    unsigned o = 0;
    for (unsigned i = 0; i < nl; ++i) {
        uint8_t ch = b[63 + i];
        d->peer_name[o++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
    }
    d->peer_name[o] = '\0';
    const uint8_t* sid = b + 2;
    uint8_t e[32], isk[32], hr[68];
    get_random(d, e, 32);
    hr[0] = CPA1_HS_VERSION; hr[1] = CPA1_HF_PAIRED;
    mw_x25519_base(hr + 2, e);                          // E_dev
    const bool ok = mw_pair_isk_dev(isk, e, d->pairs->dev_priv, b + 22, pc->pc_pub, hr + 2, sid, 20);
    mw_memzero(e, sizeof e);
    if (!ok) { mw_memzero(isk, sizeof isk); abort_session(d, 6); return; }
    get_random(d, hr + 34, 16);
    hr[50] = CPA1_MAX_PROFILE; hr[51] = 3;
    uint8_t th[32], prk[32], lid[4];
    mw_sha256_ctx c;
    mw_sha256_init(&c);
    mw_sha256_update(&c, (const uint8_t*)"ColdPunk-audio-v2p", 18);
    put32(lid, d->link_id);
    mw_sha256_update(&c, lid, 4);
    mw_sha256_update(&c, b, n);
    mw_sha256_update(&c, hr, 52);
    mw_sha256_final(&c, th);
    mw_hkdf_extract(prk, th, 32, isk, 32);
    hkdf_expand_str(d->s->k_rx, 32, prk, "cpa2 key pc->dev");
    hkdf_expand_str(d->s->k_tx, 32, prk, "cpa2 key dev->pc");
    hkdf_expand_str(d->s->a_rx, 32, prk, "cpa2 ack pc->dev");
    hkdf_expand_str(d->s->a_tx, 32, prk, "cpa2 ack dev->pc");
    hkdf_expand_str(hr + 52, 16, prk, "cpa2 confirm dev");
    hkdf_expand_str(d->s->tag_pc, 16, prk, "cpa2 confirm pc");
    d->keys = true;
    mw_memzero(isk, sizeof isk); mw_memzero(prk, sizeof prk); mw_memzero(th, sizeof th);
    tx_record(d, REC_HELLO_R, hr, sizeof hr);
    mw_memzero(hr, sizeof hr);
    d->paired = true;                                  // no guess spent: d->attempt stays false
    snprintf(d->pair_name, sizeof d->pair_name, "%s", pc->name);
    d->ss = SS_WAIT_CONFIRM;
}

// CONFIRM v2: the PC proves it used the code on the screen. Only here does
// the device accept the PC; a wrong one ends the session with ABORT 9.
static void on_confirm(cpa1_dev_t* d, const uint8_t* b, uint32_t n) {
    if (n != 16 || !mw_ct_equal(b, d->s->tag_pc, 16)) {
        // a failed pairing proof counts like a wrong code (N_FAIL)
        if (d->paired && d->fails < 255) d->fails++;
        abort_session(d, d->paired ? CPA1_E_PAIR : CPA1_E_CODE);
        return;
    }
    mw_memzero(d->s->tag_pc, sizeof d->s->tag_pc);
    d->attempt = false;
    if (!d->paired) { d->fails = 0; d->used = true; }
    d->ss = SS_CONFIRMED;
    uint8_t in[2] = { IN_CONFIRMED, (uint8_t)((d->pairing_on ? CPA1_FEAT_PAIR : 0) |
                                              (d->paired ? CPA1_FEAT_PAIRED : 0)) };
    seal_small(d, in, 2);
}

static void on_link_msg(cpa1_dev_t* d, const uint8_t* msg, size_t n) {
    if (!d->port.handle) return;
    // reply straight into the outgoing stream: [IN_LINK][reply]
    uint8_t* q;
    if (!seal_inner_begin(d, 1 + LINK_OUT, &q)) {
        if (!seal_inner_begin(d, 1 + 1024, &q)) return;
        size_t r = d->port.handle(msg, n, q + 1, 1024);    // at least an ERROR fits
        if (!r) return;
        q[0] = IN_LINK;
        seal_inner_finish(d, 1 + r);
        return;
    }
    size_t r = d->port.handle(msg, n, q + 1, LINK_OUT);
    if (!r) return;
    q[0] = IN_LINK;
    seal_inner_finish(d, 1 + r);
}

static void session_feed(cpa1_dev_t* d, uint8_t t, uint8_t* b, uint32_t n) {
    if (d->ss == SS_ABORTED || d->ss == SS_CLOSED) return;
    if (d->ss == SS_CONFIRMED && t != REC_SEALED) return;          // §10.4: plaintext ignored
    if (t == REC_ABORT) {
        d->ss = SS_ABORTED; d->abort_reason = n ? b[0] : 0; wipe_session(d); attempt_end(d);
        return;
    }
    if (t == REC_HELLO && d->ss == SS_IDLE) { on_hello(d, b, n); return; }
    if (t == REC_CONFIRM && d->ss == SS_WAIT_CONFIRM) { on_confirm(d, b, n); return; }
    if (t == REC_SEALED && d->ss != SS_CONFIRMED) { abort_session(d, 7); return; }
    if (t == REC_SEALED) {
        if (n < 8 + MW_AEAD_TAG_LEN + 1) { close_session(d, 6); return; }
        uint64_t ctr = get64(b);
        if (ctr != d->ctr_rx) { close_session(d, 6); return; }
        uint8_t nonce[12] = {0}, aad[17];
        memcpy(nonce + 4, b, 8);
        memcpy(aad, "CPA1", 4); put32(aad + 4, d->link_id); aad[8] = REC_SEALED; memcpy(aad + 9, b, 8);
        uint8_t* inner = b + 8;
        size_t ilen = n - 8 - MW_AEAD_TAG_LEN;
        if (mw_aead_chacha_open(d->s->k_rx, nonce, aad, sizeof aad, b + 8, n - 8, inner) != 0) {
            close_session(d, 6);
            return;
        }
        d->ctr_rx++;
        if (inner[0] == IN_LINK) on_link_msg(d, inner + 1, ilen - 1);
        else if (inner[0] == IN_CLOSE) close_session(d, ilen > 1 ? inner[1] : 0);
        else if (inner[0] == CPA1_IN_PAIR_OFFER && d->pairing_on && !d->paired && ilen >= 34 &&
                 inner[33] <= MW_PAIR_NAME_MAX && ilen == 34u + inner[33]) {
            memcpy(d->offer_pub, inner + 1, 32);          // §10.8: until "Запомнить" is ticked
            for (unsigned i = 0; i < inner[33]; ++i) {
                const uint8_t c = inner[34 + i];
                d->offer_name[i] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
            }
            d->offer_name[inner[33]] = 0;
            d->offer = true;
        }
        mw_memzero(inner, ilen);
        return;
    }
    abort_session(d, 7);
}

static void parse_records(cpa1_dev_t* d) {
    uint32_t pos = 0;
    if (d->olen > RX_CAP) { abort_session(d, 7); d->olen = 0; return; }
    while (d->olen - pos >= 5) {
        uint8_t t = d->obuf[pos];
        uint32_t n = get32(d->obuf + pos + 1);
        if (n > CPA1_REC_MAX) { abort_session(d, 7); d->olen = 0; return; }
        if (d->olen - pos < 5 + n) break;
        session_feed(d, t, d->obuf + pos + 5, n);
        pos += 5 + n;
    }
    if (pos) {
        mw_memzero(d->obuf, pos);
        memmove(d->obuf, d->obuf + pos, d->olen - pos);
        d->olen -= pos;
    }
}

// ------------------------------------------------------------------ adaptation
static void ack_tag(const uint8_t key[32], const uint8_t* hdr, const uint8_t* ack44, uint8_t out[8]) {
    uint8_t m[14 + 44], mac[32];
    memcpy(m, hdr, 14); memcpy(m + 14, ack44, 44);
    mw_hmac_sha256(key, 32, m, sizeof m, mac);
    memcpy(out, mac, 8);
}

static int fcmpf(const void* a, const void* b) {
    float x = *(const float*)a, y = *(const float*)b;
    return x < y ? -1 : x > y;
}

static void recommend(cpa1_dev_t* d, const cpa1_rx_t* r) {
    float snr = r->snr_da;
    int best = 0;
    for (int p = 0; p <= CPA1_MAX_PROFILE; ++p) if (snr >= TH[p] + MARGIN) best = p;
    int cur = r->data_prof, nb = r->nblk, bad = (int)r->blocks_bad;
    int rec;
    if (d->hold) d->hold--;
    // v6.0 (owner 2026-12-15): smooth, one profile step per burst up or down
    if (nb && bad * 10 >= nb) {
        rec = cur > 0 ? cur - 1 : 0;
        d->clean = 0; d->hold = 10;
    } else {
        if (nb) d->clean++;
        rec = cur;
        if (best > cur && d->clean >= 1) { rec = cur + 1; d->clean = 0; }
        else if (best <= cur && d->clean >= 3 && d->hold == 0 && cur < CPA1_MAX_PROFILE && snr >= TH[cur + 1] - 2.0f) {
            rec = cur + 1; d->clean = 0;
        }
        if (best < cur - 1) rec = cur - 1;          // the measure collapsed: one step down
    }
    d->peer_rec = (uint8_t)(rec > CPA1_MAX_PROFILE ? CPA1_MAX_PROFILE : rec);
    // mask: data carriers far below the median
    float s[CPA1_NDATA], tmp[CPA1_NDATA];
    uint16_t bins[CPA1_NDATA];
    cpa1_mask_bins(NULL, bins);
    for (unsigned q = 0; q < CPA1_NDATA; ++q) {
        float a = r->snr_db[bins[q] - CPA1_BIN_LO], b = r->snr_da_carrier[q] + 3.0f;
        s[q] = a < b ? a : b;
    }
    memcpy(tmp, s, sizeof s);
    qsort(tmp, CPA1_NDATA, sizeof(float), fcmpf);
    float med = 0.5f * (tmp[CPA1_NDATA / 2 - 1] + tmp[CPA1_NDATA / 2]);
    unsigned nbad = 0;
    for (unsigned q = 0; q < CPA1_NDATA; ++q) if (s[q] < med - 10.0f) nbad++;
    if (nbad >= 2 && CPA1_NDATA - nbad >= 35) {
        uint8_t m[20] = {0};
        for (unsigned q = 0; q < CPA1_NDATA; ++q)
            if (!(s[q] < med - 10.0f)) {
                unsigned k = bins[q] - CPA1_BIN_LO;
                m[k / 8] |= (uint8_t)(1u << (k % 8));
            }
        bool same = d->prop_id && d->rx_mask_ptr[d->prop_id] && !memcmp(d->rx_masks[d->prop_id], m, 20);
        if (!same) {
            uint8_t mid = d->next_mask_id;
            d->next_mask_id = (uint8_t)(d->next_mask_id % 255 + 1);
            memcpy(d->rx_masks[mid], m, 20);
            d->rx_mask_ptr[mid] = d->rx_masks[mid];
            d->prop_id = mid;
        }
    }
    // volume (§8.3)
    float sig = r->sig_dbfs;
    size_t span = r->end > r->start ? r->end - r->start : 1;
    float clip_frac = (float)r->clip / (float)span;
    int8_t v;
    int bcap = cur > CPA1_MAX_PROFILE ? CPA1_MAX_PROFILE : cur;
    if (clip_frac > 5e-4f && sig > -16.0f) v = -6;
    else if (sig > -12.0f) v = -3;
    else if (snr > TH[bcap] + 10.0f && cur >= CPA1_MAX_PROFILE) v = -3;
    else if (best < CPA1_MAX_PROFILE && sig < -24.0f) v = 3;
    else if (best < CPA1_MAX_PROFILE && sig < -15.0f && snr < TH[best + 1] + MARGIN && !d->vol_useless) v = 3;
    else v = 0;
    d->vol_req = v;
    if (d->last_req > 0 && snr - d->last_snr < 1.5f) d->vol_useless = true;
    if (nb && bad * 4 >= nb) d->vol_useless = false;
    d->last_req = v; d->last_snr = snr;
}

static void ack_bytes(cpa1_dev_t* d, const uint8_t* hdr, uint8_t ack[CPA1_ACK_LEN]) {
    memset(ack, 0, CPA1_ACK_LEN);
    ack[0] = (uint8_t)d->ack_seq; ack[1] = (uint8_t)(d->ack_seq >> 8);
    ack[2] = (uint8_t)d->ne; ack[3] = (uint8_t)(d->ne >> 8);
    put64(ack + 4, rx_bitmap(d));
    float pk = d->have_meas ? d->m_peak : -128.0f;
    if (pk > 0) pk = 0;
    if (pk < -128) pk = -128;
    ack[12] = (uint8_t)(int8_t)(int)pk;
    ack[13] = (uint8_t)(d->have_meas ? (d->m_clip > 255 ? 255 : d->m_clip) : 0);
    float a = d->have_meas ? 2.0f * d->m_snr_min : 0, b = d->have_meas ? 2.0f * d->m_pilot : 0;
    ack[14] = (uint8_t)(a < 0 ? 0 : a > 255 ? 255 : (int)a);
    ack[15] = (uint8_t)(b < 0 ? 0 : b > 255 ? 255 : (int)b);
    ack[16] = d->peer_rec;
    ack[17] = (uint8_t)(int)(d->max_data_s * 10.0f);
    ack[18] = d->prop_id;
    if (d->prop_id && d->rx_mask_ptr[d->prop_id]) memcpy(ack + 19, d->rx_masks[d->prop_id], 20);
    else memset(ack + 19, 0xFF, 20);
    ack[39] = (uint8_t)d->vol_req;
    ack[40] = d->heard_bad;
    ack[41] = (uint8_t)(int8_t)-60;
    if (d->ss == SS_CONFIRMED) ack_tag(d->s->a_tx, hdr, ack, ack + 44);
}

static void rung_down(cpa1_dev_t* d) {
    int cap = d->hs_cap < d->data_prof ? d->hs_cap : d->data_prof;
    d->hs_cap = (uint8_t)(cap > 0 ? cap - 1 : 0);
    if (d->data_prof > d->hs_cap) d->data_prof = d->hs_cap;
    if (d->ctrl_prof > CTRL_FOR_DATA[d->hs_cap]) d->ctrl_prof = CTRL_FOR_DATA[d->hs_cap];
}

// §10.6, device side. 1 = tagged (verified), 0 = plain, -1 = drop.
static int ack_auth(cpa1_dev_t* d, const uint8_t* ack, const uint8_t* hdr) {
    static const uint8_t zero[8] = {0};
    bool confirmed = d->ss == SS_CONFIRMED;
    if (!memcmp(ack + 44, zero, 8)) return (confirmed && d->peer_tagged) ? -1 : 0;
    // The PC tags only after it opened CONFIRMED: before the right CONFIRM a tag,
    // even a valid one, can only come from a man in the middle.
    if (!confirmed || !d->keys) return -1;
    uint8_t t[8];
    ack_tag(d->s->a_rx, hdr, ack, t);
    return mw_ct_equal(t, ack + 44, 8) ? 1 : -1;
}

static bool on_ack(cpa1_dev_t* d, const uint8_t* ack, const uint8_t* hdr) {
    int auth = ack_auth(d, ack, hdr);
    if (auth < 0) { d->acks_bad_tag++; return false; }
    bool tagged = auth == 1;
    if (tagged) d->peer_tagged = true;
    uint16_t ack_seq = (uint16_t)(ack[0] | (ack[1] << 8));
    uint16_t ne = (uint16_t)(ack[2] | (ack[3] << 8));
    uint64_t bm = get64(ack + 4);
    uint8_t rec = ack[16], mx = ack[17], mid = ack[18];
    int8_t vol = (int8_t)ack[39];
    uint8_t heard_bad = ack[40];
    tx_on_ack(d, ne, bm);
    if (d->sent_any && ack_seq != (uint16_t)(d->seq - 1)) d->miss++;
    else d->miss = 0;
    uint8_t lim = tagged ? CPA1_MAX_PROFILE : 3;
    // §8.1 v6.0: one profile step per ACK towards the recommendation
    const int cur = d->data_prof;
    int dp = rec;
    if (dp > cur + 1) dp = cur + 1;
    if (dp < cur - 1) dp = cur - 1;
    if (dp > lim) dp = lim;
    if (dp > CPA1_MAX_PROFILE) dp = CPA1_MAX_PROFILE;
    if (heard_bad && dp > cur) dp = cur;          // never faster while the peer cannot decode
    d->data_prof = (uint8_t)(dp < 0 ? 0 : dp);
    float vmax = tagged ? d->max_level : (d->max_level < CPA1_V_MAX_PRE ? d->max_level : CPA1_V_MAX_PRE);
    if (heard_bad && !tagged) {
        if (d->level < vmax) { if (!d->miss) d->miss = 1; }
        else rung_down(d);
    } else if (heard_bad) {
        d->data_prof = cur > 0 ? (uint8_t)(cur - 1) : 0;
        if (d->ctrl_prof) d->ctrl_prof--;
    } else if (d->ctrl_prof < 2 && rec >= 3) {
        d->ctrl_prof++;
    }
    if (!tagged && d->hs_cap < CPA1_MAX_PROFILE) {
        if (d->data_prof > d->hs_cap) d->data_prof = d->hs_cap;
        if (d->ctrl_prof > CTRL_FOR_DATA[d->hs_cap]) d->ctrl_prof = CTRL_FOR_DATA[d->hs_cap];
    }
    if (mid && !d->tx_mask_ok[mid]) { memcpy(d->tx_masks[mid], ack + 19, 20); d->tx_mask_ok[mid] = true; }
    d->tx_mask_id = mid && d->tx_mask_ok[mid] ? mid : 0;
    float nl = d->level + (d->miss ? CPA1_V_STEP : (float)vol);
    if (nl > vmax) nl = vmax;
    if (nl < -40.0f) nl = -40.0f;
    d->level = nl;
    float ms = mx / 10.0f;
    d->max_data_s = ms < 1.0f ? 1.0f : ms > 8.0f ? 8.0f : ms;
    return true;
}

// ------------------------------------------------------------------ bursts
const uint8_t* const* cpa1_dev_rx_masks(const cpa1_dev_t* d) { return d->rx_mask_ptr; }

static void pump_logs(cpa1_dev_t* d) {
    if (d->ss != SS_CONFIRMED || !d->port.log_pop) return;
    uint8_t lvl;
    char line[200];
    uint8_t msg[24 + 200];
    for (int budget = 0; budget < 8 && d->port.log_pop(&lvl, line, sizeof line); ++budget) {
        if (lvl > 1) continue;                               // §11.6: levels 0 and 1 only
        size_t n = strlen(line);
        static const uint8_t magic[8] = {0x4D, 0x57, 0x50, 0x4B, 0xC7, 0x3A, 0x5E, 0x91};
        memcpy(msg, magic, 8);
        msg[8] = 3; msg[9] = 0x90; msg[10] = lvl; msg[11] = 0;
        put32(msg + 12, (uint32_t)n);
        put32(msg + 16, cpa1_crc32(msg, 16));
        memcpy(msg + 20, line, n);
        put32(msg + 20 + n, cpa1_crc32(msg, 20 + n));
        send_link_msg(d, msg, 24 + n);
    }
}

void cpa1_dev_keep_link(cpa1_dev_t* d) { d->new_link = false; }

bool cpa1_dev_on_burst(cpa1_dev_t* d, const cpa1_rx_t* r, uint32_t now_ms) {
    if (!r->ok) {
        if (r->hdr_fail) d->heard_bad = 1;
        return false;
    }
    if (r->flags & CPA1_F_DEV) return false;                 // own echo / another device
    if (r->link_id == 0) return false;
    if (d->fails >= CPA1_N_FAIL && d->ss != SS_CONFIRMED) return false;   // §10.2: no more guesses
    if (r->link_id != d->link_id) {
        if (d->ss != SS_CONFIRMED) {
            const bool hint = d->hint_ok && now_ms - d->hint_ms <= CPA1_T_HINT_MS;
            const float hl = d->hint_level;
            link_reset(d, r->link_id);                       // new PC connection: quiet start again
            if (hint) d->level = hl;                         // v6.0: ...or where the ANSWER was heard
            d->hint_ok = false;
        } else {
            d->new_link = true;                              // §7.1: do not answer, ask the user
            return false;
        }
    }
    d->bursts_rx++;
    d->heard_any = true;
    d->last_rx_ms = now_ms; d->clock_ok = true;
    d->ack_seq = r->seq;
    d->have_meas = true;
    d->m_peak = r->peak_dbfs; d->m_clip = r->clip; d->m_snr_min = r->snr_min; d->m_pilot = r->snr_da;
    d->last_snr_da = r->snr_da; d->last_rx_prof = r->data_prof;
    recommend(d, r);
    if (r->ctrl_ok) on_ack(d, r->ack, r->header);
    else {
        d->heard_bad = 1;
        if (d->ss == SS_CONFIRMED) {
            if (d->ctrl_prof) d->ctrl_prof--;
            if (d->data_prof) d->data_prof--;            // v6.0: one step
        }
    }
    for (unsigned i = 0; i < r->nblocks_ok; ++i) rx_put(d, r->blk_idx[i], r->blk_data[i], r->blk_len[i]);
    sstate_t before = d->ss;
    parse_records(d);
    if (d->ss == SS_WAIT_CONFIRM && before != SS_WAIT_CONFIRM) d->confirm_since_ms = now_ms;
    pump_logs(d);
    return true;
}

void cpa1_dev_tick(cpa1_dev_t* d, uint32_t now_ms) {
    if (d->ss == SS_WAIT_CONFIRM && d->confirm_since_ms && now_ms - d->confirm_since_ms > CPA1_T_CONFIRM_MS)
        abort_session(d, 5);
    if (d->clock_ok && d->link_id && now_ms - d->last_rx_ms > CPA1_T_IDLE_MS) {
        if (d->ss == SS_CONFIRMED) close_session(d, 5);
        else link_reset(d, 0);
        d->clock_ok = false;
    }
}

bool cpa1_dev_on_call(cpa1_dev_t* d, const cpa1_r_t* r, uint32_t now_ms,
                      uint8_t frame[CPA1_R_LEN], float* level) {
    if (r->type != CPA1_R_CALL || r->link_id == 0) return false;
    if (d->ss == SS_CONFIRMED) return false;                          // §7.1: busy with a PC
    if (d->fails >= CPA1_N_FAIL) return false;                        // §10.2: no more guesses
    float vmax = d->max_level < CPA1_V_MAX_PRE ? d->max_level : CPA1_V_MAX_PRE;
    float lv = CPA1_V_START + CPA1_V_STEP * (float)r->try_no;
    if (lv > vmax) lv = vmax;
    d->hint_ok = true; d->hint_level = lv; d->hint_ms = now_ms;
    float s2 = 2.0f * r->snr;
    int q = (int)lrintf(s2 < -128.0f ? -128.0f : s2 > 127.0f ? 127.0f : s2);
    cpa1_r_frame(frame, CPA1_R_ANSWER, r->link_id, r->try_no, (int8_t)lrintf(lv), (uint8_t)(int8_t)q,
                 CPA1_MAX_PROFILE);
    *level = lv;
    return true;
}

size_t cpa1_dev_max_burst(void) {
    // worst case: A0/C0 with an 8 s data section
    return cpa1_burst_len(0, 0, 0, CPA1_NDATA) + (CPA1_RX_MAX_DATA_SYMS + 2) * CPA1_NSYM;
}

size_t cpa1_dev_build(cpa1_dev_t* d, int16_t* out, size_t cap) {
    cpa1_prof_t pr = cpa1_data_prof[d->data_prof];
    const uint8_t* mask = d->tx_mask_id ? d->tx_masks[d->tx_mask_id] : NULL;
    uint16_t bins[CPA1_NDATA];
    size_t nb = cpa1_mask_bins(mask, bins);
    size_t per = cpa1_coded_len(CPA1_DATA_CW, pr.rate) * pr.rep;
    size_t capb = (size_t)(int)(d->max_data_s * 37.5f) * nb * pr.m;
    size_t maxn = capb / per;
    if (maxn < 1) maxn = 1;
    if (maxn > CPA1_MAX_BLOCKS) maxn = CPA1_MAX_BLOCKS;
    // the answer must fit the output buffer
    while (maxn > 1 && cpa1_burst_len(d->data_prof, d->ctrl_prof, (unsigned)maxn, nb) > cap) maxn--;
    uint16_t idx[CPA1_MAX_BLOCKS]; uint32_t off[CPA1_MAX_BLOCKS]; uint8_t len[CPA1_MAX_BLOCKS];
    unsigned n = tx_has_data(d) ? tx_blocks(d, (unsigned)maxn, idx, off, len) : 0;
    uint8_t flags = CPA1_F_DEV;
    if (tx_has_data(d) && (d->npend + (d->tlen - d->tcut)) > n) flags |= CPA1_F_MORE;
    bool busy = d->port.busy && d->port.busy();
    if (busy) flags |= CPA1_F_BUSY;
    uint8_t hdr[CPA1_HDR_LEN], ack[CPA1_ACK_LEN], ctrl[CPA1_CTRL_CW];
    int att = (int)(-d->level);
    cpa1_burst_header(hdr, flags, d->data_prof, d->ctrl_prof, d->tx_mask_id, d->seq, d->link_id,
                      (uint8_t)n, (uint8_t)(att < 0 ? 0 : att > 255 ? 255 : att));
    d->seq++;
    ack_bytes(d, hdr, ack);
    cpa1_ctrl_block(ack, ctrl);
    for (unsigned i = 0; i < n; ++i)
        cpa1_data_block(idx[i], d->tbuf + (off[i] - d->tbase), len[i], i, 0, d->blocks[i]);
    cpa1_tx_t t;
    t.header = hdr; t.ctrl = ctrl; t.blocks = &d->blocks[0][0]; t.nblk = n;
    t.data_prof = d->data_prof; t.ctrl_prof = d->ctrl_prof; t.mask = mask;
    t.gain = powf(10.0f, d->level / 20.0f);
    size_t got = cpa1_tx_burst(&t, out, cap, d->bits_work);
    d->heard_bad = 0;
    d->sent_any = true;
    return got;
}

void cpa1_dev_set_pairs(cpa1_dev_t* d, const mw_pair_table_t* t) {
    if (!d || !d->pairs) return;
    if (t) *d->pairs = *t;
    else mw_memzero(d->pairs, sizeof *d->pairs);
    d->pairing_on = true;
}

bool cpa1_dev_pair_accept(cpa1_dev_t* d, const uint8_t dev_pub[32]) {
    if (!d || d->ss != SS_CONFIRMED || !d->offer || d->paired) return false;
    uint8_t in[33];
    in[0] = CPA1_IN_PAIRED;
    memcpy(in + 1, dev_pub, 32);
    seal_small(d, in, sizeof in);
    d->offer_sent = true;
    return true;
}

void cpa1_dev_status(const cpa1_dev_t* d, cpa1_status_t* st) {
    memset(st, 0, sizeof *st);
    switch (d->ss) {
    case SS_IDLE:        st->state = d->link_id ? CPA1_S_HANDSHAKE : CPA1_S_LISTEN; break;
    case SS_WAIT_CONFIRM: st->state = CPA1_S_HANDSHAKE; break;
    case SS_CONFIRMED:   st->state = CPA1_S_READY; break;
    case SS_ABORTED:     st->state = CPA1_S_ABORTED; break;
    default:             st->state = CPA1_S_CLOSED; break;
    }
    st->abort_reason = d->abort_reason;
    if (d->ss != SS_CONFIRMED) memcpy(st->code, d->s->code, sizeof st->code);
    st->fails = d->fails;
    st->locked = d->fails >= CPA1_N_FAIL && d->ss != SS_CONFIRMED;
    memcpy(st->peer_name, d->peer_name, sizeof st->peer_name);
    st->paired = d->paired;
    memcpy(st->pair_name, d->pair_name, sizeof st->pair_name);
    if (d->offer && d->ss == SS_CONFIRMED) {
        st->pair_offer = true;
        memcpy(st->pair_offer_pub, d->offer_pub, 32);
        memcpy(st->pair_offer_name, d->offer_name, sizeof st->pair_offer_name);
    }
    st->pair_sent = d->offer_sent;
    st->new_link = d->new_link;
    st->prof_tx = d->data_prof; st->prof_rx = d->last_rx_prof; st->ctrl_tx = d->ctrl_prof;
    st->level_dbfs = d->level;
    st->snr_db = d->last_snr_da;
    st->bursts_rx = d->bursts_rx;
    st->acks_bad_tag = d->acks_bad_tag;
    st->rx_prog = rx_progress(d, &st->rx_done, &st->rx_total);
    st->tx_prog = tx_progress(d, &st->tx_done, &st->tx_total);
}
