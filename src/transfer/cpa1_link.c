// CPA1 device endpoint (tools/docs/audio_link.md §7-§11, v4.3).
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

#define REC_HELLO     1
#define REC_HELLO_R   2
#define REC_REVEAL    3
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

typedef enum { SS_IDLE, SS_WAIT_REVEAL, SS_WAIT_USER, SS_CONFIRMED, SS_ABORTED, SS_CLOSED } sstate_t;

struct cpa1_dev {
    cpa1_dev_port_t port;
    float    max_level;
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
    uint32_t last_rx_ms, sas_since_ms;
    bool     clock_ok;
    // ---- session
    sstate_t ss;
    uint8_t  abort_reason;
    uint8_t  cmt[32], sk[32], pk[32], nonce[16];
    uint8_t  k_tx[32], k_rx[32], a_tx[32], a_rx[32];
    bool     keys;
    uint64_t ctr_tx, ctr_rx;
    char     sas[8];
    char     peer_name[33];
    // ---- buffers
    uint8_t* link_out;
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
    mw_memzero(d->sk, sizeof d->sk); mw_memzero(d->k_tx, sizeof d->k_tx);
    mw_memzero(d->k_rx, sizeof d->k_rx); mw_memzero(d->a_tx, sizeof d->a_tx);
    mw_memzero(d->a_rx, sizeof d->a_rx); mw_memzero(d->nonce, sizeof d->nonce);
    mw_memzero(d->sas, sizeof d->sas);
    d->keys = false;
}

static void link_reset(cpa1_dev_t* d, uint32_t link_id) {
    wipe_session(d);
    if (d->tbuf) mw_memzero(d->tbuf, TX_CAP);
    if (d->obuf) mw_memzero(d->obuf, RX_CAP);
    d->tbase = d->tlen = d->tcut = 0;
    memset(d->pend, 0, sizeof d->pend); d->npend = 0; d->next_idx = 0;
    memset(d->recs, 0, sizeof d->recs); d->nrec = 0;
    d->ne = 0; mw_memzero(d->ooo, sizeof d->ooo); d->olen = 0;
    d->link_id = link_id; d->seq = 0;
    d->data_prof = 2; d->ctrl_prof = 1; d->tx_mask_id = 0;
    memset(d->tx_mask_ok, 0, sizeof d->tx_mask_ok);
    memset(d->rx_mask_ptr, 0, sizeof d->rx_mask_ptr);
    d->level = CPA1_V_START;
    d->heard_any = d->sent_any = d->peer_tagged = false;
    d->miss = 0; d->ack_seq = 0xFFFF; d->have_meas = false;
    d->peer_rec = 2; d->max_data_s = 8.0f;
    d->prop_id = 0; d->next_mask_id = 1; d->vol_req = 0; d->heard_bad = 0;
    d->clean = d->hold = 0; d->vol_useless = false; d->last_req = 0; d->last_snr = 0;
    d->hs_cap = CPA1_MAX_PROFILE; d->new_link = false;
    d->ss = SS_IDLE; d->abort_reason = 0; d->ctr_tx = d->ctr_rx = 0;
    d->peer_name[0] = '\0';
    d->sas_since_ms = 0;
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
    d->link_out = (uint8_t*)dalloc(d, LINK_OUT);
    d->bits_work = (uint8_t*)dalloc(d, cpa1_tx_work(0, 0, CPA1_MAX_BLOCKS) > cpa1_tx_work(9, 2, CPA1_MAX_BLOCKS)
                                           ? cpa1_tx_work(0, 0, CPA1_MAX_BLOCKS) : cpa1_tx_work(9, 2, CPA1_MAX_BLOCKS));
    if (!d->tbuf || !d->obuf || !d->link_out || !d->bits_work) { cpa1_dev_destroy(d); return NULL; }
    link_reset(d, 0);
    return d;
}

void cpa1_dev_destroy(cpa1_dev_t* d) {
    if (!d) return;
    link_reset(d, 0);
    if (d->link_out) mw_memzero(d->link_out, LINK_OUT);
    dfree(d, d->tbuf); dfree(d, d->obuf); dfree(d, d->link_out); dfree(d, d->bits_work);
    void (*fr)(void*) = d->port.free;
    mw_memzero(d, sizeof *d);
    if (fr) fr(d); else free(d);
}

void cpa1_dev_reset(cpa1_dev_t* d) { link_reset(d, 0); }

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
}

static void close_session(cpa1_dev_t* d, uint8_t reason) {
    d->ss = SS_CLOSED;
    d->abort_reason = reason;
    wipe_session(d);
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
    mw_aead_chacha_seal(d->k_tx, nonce, aad, sizeof aad, p + 13, inner_len, p + 13);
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

static void derive(cpa1_dev_t* d, const uint8_t pk_pc[32], const uint8_t n_pc[16], bool* ok) {
    uint8_t sh[32], th[32], prk[32];
    mw_x25519(sh, d->sk, pk_pc);
    uint8_t z = 0;
    for (int i = 0; i < 32; ++i) z |= sh[i];
    if (!z) { *ok = false; return; }
    mw_sha256_ctx c;
    mw_sha256_init(&c);
    mw_sha256_update(&c, (const uint8_t*)"ColdPunk-audio-v1", 17);
    uint8_t lid[4]; put32(lid, d->link_id);
    mw_sha256_update(&c, lid, 4);
    mw_sha256_update(&c, d->cmt, 32);
    mw_sha256_update(&c, d->pk, 32);
    mw_sha256_update(&c, d->nonce, 16);
    mw_sha256_update(&c, pk_pc, 32);
    mw_sha256_update(&c, n_pc, 16);
    mw_sha256_final(&c, th);
    mw_hkdf_extract(prk, th, 32, sh, 32);
    hkdf_expand_str(d->k_rx, 32, prk, "cpa1 key pc->dev");
    hkdf_expand_str(d->k_tx, 32, prk, "cpa1 key dev->pc");
    hkdf_expand_str(d->a_rx, 32, prk, "cpa1 ack pc->dev");
    hkdf_expand_str(d->a_tx, 32, prk, "cpa1 ack dev->pc");
    uint8_t s4[4];
    hkdf_expand_str(s4, 4, prk, "cpa1 sas");
    uint32_t v = ((uint32_t)s4[0] << 24) | ((uint32_t)s4[1] << 16) | ((uint32_t)s4[2] << 8) | s4[3];
    snprintf(d->sas, sizeof d->sas, "%06u", (unsigned)(v % 1000000u));
    d->keys = true;
    mw_memzero(sh, sizeof sh); mw_memzero(prk, sizeof prk); mw_memzero(th, sizeof th);
    *ok = true;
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
    if (t == REC_ABORT) { d->ss = SS_ABORTED; d->abort_reason = n ? b[0] : 0; wipe_session(d); return; }
    if (t == REC_HELLO && d->ss == SS_IDLE) {
        if (n < 39 || b[0] != 1) { abort_session(d, 3); return; }
        memcpy(d->cmt, b + 6, 32);
        unsigned nl = b[38];
        if (nl > 32 || 39 + nl > n) nl = n > 39 ? (unsigned)(n - 39) : 0;
        if (nl > 32) nl = 32;
        unsigned o = 0;
        for (unsigned i = 0; i < nl; ++i) {
            uint8_t ch = b[39 + i];
            d->peer_name[o++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
        }
        d->peer_name[o] = '\0';
        mw_random_bytes(d->sk, 32);
        mw_x25519_base(d->pk, d->sk);
        mw_random_bytes(d->nonce, 16);
        uint8_t hr[52];
        hr[0] = 1; hr[1] = 0;
        memcpy(hr + 2, d->pk, 32); memcpy(hr + 34, d->nonce, 16);
        hr[50] = CPA1_MAX_PROFILE; hr[51] = 3;
        tx_record(d, REC_HELLO_R, hr, sizeof hr);
        d->ss = SS_WAIT_REVEAL;
        return;
    }
    if (t == REC_REVEAL && d->ss == SS_WAIT_REVEAL) {
        if (n < 48) { abort_session(d, 7); return; }
        uint8_t c[32];
        mw_sha256_ctx h;
        mw_sha256_init(&h);
        mw_sha256_update(&h, (const uint8_t*)"cpa1 commit", 11);
        mw_sha256_update(&h, b, 32);
        mw_sha256_update(&h, b + 32, 16);
        mw_sha256_final(&h, c);
        if (!mw_ct_equal(c, d->cmt, 32)) { abort_session(d, 1); return; }
        bool ok;
        derive(d, b, b + 32, &ok);
        if (!ok) { abort_session(d, 6); return; }
        d->ss = SS_WAIT_USER;
        return;
    }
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
        if (mw_aead_chacha_open(d->k_rx, nonce, aad, sizeof aad, b + 8, n - 8, inner) != 0) {
            close_session(d, 6);
            return;
        }
        d->ctr_rx++;
        if (inner[0] == IN_LINK) on_link_msg(d, inner + 1, ilen - 1);
        else if (inner[0] == IN_CLOSE) close_session(d, ilen > 1 ? inner[1] : 0);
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

void cpa1_dev_user_answer(cpa1_dev_t* d, bool match) {
    if (d->ss != SS_WAIT_USER) return;
    if (match) {
        d->ss = SS_CONFIRMED;
        uint8_t in = IN_CONFIRMED;
        seal_small(d, &in, 1);
    } else {
        abort_session(d, 2);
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
    if (nb && bad * 4 >= nb) {
        rec = best < cur - 2 ? best : cur - 2; if (rec < 0) rec = 0;
        d->clean = 0; d->hold = 10;
    } else if (nb && bad * 10 >= nb) {
        rec = best < cur - 1 ? best : cur - 1; if (rec < 0) rec = 0;
        d->clean = 0; d->hold = 10;
    } else {
        if (nb) d->clean++;
        rec = cur;
        if (best > cur && d->clean >= 1) { rec = best < cur + 2 ? best : cur + 2; d->clean = 0; }
        else if (best <= cur && d->clean >= 3 && d->hold == 0 && cur < CPA1_MAX_PROFILE && snr >= TH[cur + 1] - 2.0f) {
            rec = cur + 1; d->clean = 0;
        }
        if (best < cur - 1) rec = best + 1;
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
    if (d->ss == SS_CONFIRMED) ack_tag(d->a_tx, hdr, ack, ack + 44);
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
    // The PC tags only after it opened CONFIRMED: before "Совпадает" a tag,
    // even a valid one, can only come from a man in the middle.
    if (!confirmed || !d->keys) return -1;
    uint8_t t[8];
    ack_tag(d->a_rx, hdr, ack, t);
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
    uint8_t dp = rec < lim ? rec : lim;
    if (dp > CPA1_MAX_PROFILE) dp = CPA1_MAX_PROFILE;
    d->data_prof = dp;
    float vmax = tagged ? d->max_level : (d->max_level < CPA1_V_MAX_PRE ? d->max_level : CPA1_V_MAX_PRE);
    if (heard_bad && !tagged) {
        if (d->level < vmax) { if (!d->miss) d->miss = 1; }
        else rung_down(d);
    } else if (heard_bad) {
        d->data_prof = d->data_prof >= 2 ? d->data_prof - 2 : 0;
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
    if (r->link_id != d->link_id) {
        if (d->ss != SS_CONFIRMED) {
            link_reset(d, r->link_id);                       // new PC connection: quiet start again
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
            d->data_prof = d->data_prof >= 2 ? d->data_prof - 2 : 0;
        }
    }
    for (unsigned i = 0; i < r->nblocks_ok; ++i) rx_put(d, r->blk_idx[i], r->blk_data[i], r->blk_len[i]);
    sstate_t before = d->ss;
    parse_records(d);
    if (d->ss == SS_WAIT_USER && before != SS_WAIT_USER) d->sas_since_ms = now_ms;
    pump_logs(d);
    return true;
}

void cpa1_dev_tick(cpa1_dev_t* d, uint32_t now_ms) {
    if (d->ss == SS_WAIT_USER && d->sas_since_ms && now_ms - d->sas_since_ms > CPA1_T_SAS_MS) abort_session(d, 5);
    if (d->clock_ok && d->link_id && now_ms - d->last_rx_ms > CPA1_T_IDLE_MS) {
        if (d->ss == SS_CONFIRMED) close_session(d, 5);
        else link_reset(d, 0);
        d->clock_ok = false;
    }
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
    bool busy = d->ss == SS_WAIT_USER || (d->port.busy && d->port.busy());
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

void cpa1_dev_status(const cpa1_dev_t* d, cpa1_status_t* st) {
    memset(st, 0, sizeof *st);
    switch (d->ss) {
    case SS_IDLE:        st->state = d->link_id ? CPA1_S_HANDSHAKE : CPA1_S_LISTEN; break;
    case SS_WAIT_REVEAL: st->state = CPA1_S_HANDSHAKE; break;
    case SS_WAIT_USER:   st->state = CPA1_S_SAS; break;
    case SS_CONFIRMED:   st->state = CPA1_S_READY; break;
    case SS_ABORTED:     st->state = CPA1_S_ABORTED; break;
    default:             st->state = CPA1_S_CLOSED; break;
    }
    st->abort_reason = d->abort_reason;
    if (d->ss == SS_WAIT_USER) memcpy(st->sas, d->sas, sizeof st->sas);
    memcpy(st->peer_name, d->peer_name, sizeof st->peer_name);
    st->new_link = d->new_link;
    st->prof_tx = d->data_prof; st->prof_rx = d->last_rx_prof; st->ctrl_tx = d->ctrl_prof;
    st->level_dbfs = d->level;
    st->snr_db = d->last_snr_da;
    st->bursts_rx = d->bursts_rx;
    st->acks_bad_tag = d->acks_bad_tag;
    st->rx_prog = rx_progress(d, &st->rx_done, &st->rx_total);
    st->tx_prog = tx_progress(d, &st->tx_done, &st->tx_total);
}
