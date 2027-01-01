// CPB1 device endpoint: frames, credits, records, secure session, protocol 3.
// See cpb1.h and tools/docs/ble_link.md (v2.0). No platform code here.
//
// SPDX-License-Identifier: MIT
#include "cpb1.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../crypto/aead_chacha.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../crypto/pair.h"
#include "../crypto/pake.h"
#include "../hal/secure_mem.h"
#include "../crypto/random.h"
#include "../crypto/x25519.h"
#include "link.h"

const uint8_t cpb1_uuid_svc[16]  = { CPB1_UUID128_BASE };
const uint8_t cpb1_uuid_rx[16]   = { 0xd9, 0xed, 0x50, 0x25, 0x66, 0x81, 0xda, 0x8b,
                                     0x07, 0x4a, 0x4b, 0xf7, 0x9c, 0xb9, 0x44, 0xac };
const uint8_t cpb1_uuid_tx[16]   = { 0xda, 0xed, 0x50, 0x25, 0x66, 0x81, 0xda, 0x8b,
                                     0x07, 0x4a, 0x4b, 0xf7, 0x9c, 0xb9, 0x44, 0xac };
const uint8_t cpb1_uuid_info[16] = { 0xdb, 0xed, 0x50, 0x25, 0x66, 0x81, 0xda, 0x8b,
                                     0x07, 0x4a, 0x4b, 0xf7, 0x9c, 0xb9, 0x44, 0xac };

#define REC_HDR      5
#define SEAL_OVER    (8 + MW_AEAD_TAG_LEN)          // ctr + tag
#define HELLO_MIN    55                             // v2: ver 2, link 4, nonce 16, Y_pc 32, m 1
#define HELLO_MAX    (HELLO_MIN + CPB1_PROG_MAX)    // 87
#define HELLO_P_MIN  63                             // paired: ... E_pc 32, pc_id 8, m 1
#define HELLO_P_MAX  (HELLO_P_MIN + CPB1_PROG_MAX)  // 95
#define OFFER_MIN    34                             // PAIR_OFFER: type, S_pc 32, n
#define HELLO_R_FIX  68                             // v2: ver 2, Y_dev 32, nonce 16, tag 16, proto, nn
#define CONFIRM_LEN  16
#define SID_LEN      20                             // link_id | nonce_pc
#define ABORT_MAX    65
// 0.3.89: the buffers that stay; a longer record takes a larger one for its time.
#define RX_BASE      CPB1_BASE_BODY
#define TX_BASE      (REC_HDR + CPB1_BASE_BODY + 8192)
#define NBOUND       128                            // record ends kept for a clean cut
#define CTR_LIMIT    0xFFFFFFFFull                  // §8.5: the session ends before 2^32

// ------------------------------------------------------------------ helpers
static void put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static uint16_t get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static void put32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
static uint64_t get64(const uint8_t* p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }

static bool is_hex_up(char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'); }

bool cpb1_name_valid(const char* s) {
    if (!s || strncmp(s, "ColdPunk ", 9) != 0) return false;
    const char* p = s + 9;
    const size_t n = strlen(p);
    if (n == 5 && p[0] == '?') return is_hex_up(p[1]) && is_hex_up(p[2]) && is_hex_up(p[3]) && is_hex_up(p[4]);
    if (n != 4 && n != 9) return false;
    for (size_t i = 0; i < n; ++i) {
        if (i == 4) { if (p[i] != '-') return false; continue; }
        if (!is_hex_up(p[i])) return false;
    }
    return true;
}

size_t cpb1_adv_data(const char* name, uint8_t out[31]) {
    const size_t n = name ? strlen(name) : 0;
    if (n == 0 || 3 + 2 + n > 31) return 0;
    out[0] = 2; out[1] = 0x01; out[2] = 0x06;         // LE General Discoverable, no BR/EDR
    out[3] = (uint8_t)(1 + n); out[4] = 0x09;          // Complete Local Name
    memcpy(out + 5, name, n);
    return 5 + n;
}

size_t cpb1_scan_rsp(uint8_t out[31]) {
    out[0] = 17; out[1] = 0x07;                        // Complete List of 128-bit UUIDs
    memcpy(out + 2, cpb1_uuid_svc, 16);
    return 18;
}

size_t cpb1_info_value(const char* name, bool busy, uint8_t* out, size_t cap) {
    const size_t n = name ? strlen(name) : 0;
    if (n > CPB1_NAME_MAX || cap < 12 + n) return 0;
    memcpy(out, "CPB1", 4);
    out[4] = CPB1_HS_VERSION;
    out[5] = (uint8_t)((busy ? CPB1_INFO_BUSY : 0) | CPB1_INFO_PAIR);
    out[6] = 3;
    put16(out + 7, (uint16_t)CPB1_W0);
    put16(out + 9, (uint16_t)CPB1_MTU_PREF);
    out[11] = (uint8_t)n;
    memcpy(out + 12, name, n);
    return 12 + n;
}

// §8.2: strict UTF-8 (no overlong forms, no surrogates, <= U+10FFFF), none of
// the control / direction / invisible code points.
static bool cp_forbidden(uint32_t c) {
    return c <= 0x1F || (c >= 0x7F && c <= 0x9F) || (c >= 0x200B && c <= 0x200F) ||
           (c >= 0x202A && c <= 0x202E) || (c >= 0x2060 && c <= 0x2069) || c == 0xFEFF;
}

bool cpb1_prog_name_check(const uint8_t* s, size_t n, char* shown, size_t cap) {
    size_t o = 0;
    if (shown && cap) shown[0] = 0;
    for (size_t i = 0; i < n;) {
        const uint8_t b = s[i];
        uint32_t c;
        size_t k;
        if (b < 0x80)                { c = b; k = 1; }
        else if ((b & 0xE0) == 0xC0) { c = b & 0x1F; k = 2; }
        else if ((b & 0xF0) == 0xE0) { c = b & 0x0F; k = 3; }
        else if ((b & 0xF8) == 0xF0) { c = b & 0x07; k = 4; }
        else return false;
        if (i + k > n) return false;
        for (size_t j = 1; j < k; ++j) {
            if ((s[i + j] & 0xC0) != 0x80) return false;
            c = (c << 6) | (s[i + j] & 0x3F);
        }
        if ((k == 2 && c < 0x80) || (k == 3 && c < 0x800) || (k == 4 && c < 0x10000)) return false;
        if (c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return false;
        if (cp_forbidden(c)) return false;
        if (shown && cap) {
            // The device font: ASCII and Cyrillic (U+0400..U+04FF); the rest as '?'.
            const bool keep = (c < 0x80) || (c >= 0x400 && c <= 0x4FF);
            const size_t w = keep ? k : 1;
            if (o + w < cap) {
                if (keep) memcpy(shown + o, s + i, k);
                else shown[o] = '?';
                o += w;
                shown[o] = 0;
            }
        }
        i += k;
    }
    return true;
}

// ------------------------------------------------------------------ state
// 0.3.44: the secrets of a connection, in internal RAM only (never PSRAM).
typedef struct {
    char    code[8];                // shown from the connection on (v2)
    uint8_t tag_pc[16];             // the CONFIRM the PC must send
    uint8_t k_rx[32], k_tx[32];
} cpb1_sec_t;

struct cpb1_dev {
    cpb1_port_t  port;
    uint32_t     rx_window;
    char         name[CPB1_NAME_MAX + 1];
    char         id[17];

    cpb1_state_t st;
    bool         subscribed, confirmed, drop, end_by_peer;
    uint8_t      end_reason;
    uint16_t     mtu;
    uint32_t     now, conn_ms, phase_ms, last_rx_ms;

    // ---- transport, RX direction (PC -> device)
    uint16_t     rx_seq;
    uint32_t     rx_stream;          // stream bytes received
    uint32_t     consumed;           // moved into the record buffer (per frame)
    uint32_t     consumed_sent;      // last CREDIT sent
    uint32_t     rx_limit;           // consumed_sent + window_sent (W0 before)
    bool         credit_pending;
    // ---- transport, TX direction (device -> PC)
    uint16_t     tx_seq;
    uint32_t     tx_stream;          // stream bytes handed to the radio
    uint32_t     peer_consumed;
    uint32_t     peer_limit;         // peer_consumed + window (W0 before)
    bool         close_pending;
    uint8_t      close_reason;
    bool         close_sent;

    // ---- record parser (RX)
    uint8_t      hdr[REC_HDR];
    uint8_t      hlen;
    uint8_t      rtype;
    uint32_t     rlen, rgot;
    uint8_t*     rbuf;               // rcap bytes
    // ---- send queue (TX): stream bytes [tsent, tlen) not yet in a frame
    uint8_t*     tbuf;               // tcap bytes
    size_t       rcap, tcap;         // 0.3.89
    size_t       tsent, tlen;
    uint32_t     tq_base;            // stream position of tbuf[0]
    uint32_t     bound[NBOUND];      // stream positions where queued records end
    uint32_t     sent_bound;         // end of the last record handed out whole
    unsigned     nbound;

    // ---- progress (§7.2)
    bool         rxp_on, rxp_done;
    uint32_t     rxp_Y;
    uint32_t     rxp_X;
    bool         txp_on;
    uint32_t     txp_start, txp_len, txp_Y;

    // ---- session
    uint32_t     link_id;
    // 0.3.44: code, CONFIRM tag and session keys in internal RAM (`s`,
    // secure_mem.h); this struct and its buffers are in PSRAM.
    cpb1_sec_t*  s;
    uint64_t     ctr_rx, ctr_tx;
    char         peer[CPB1_PEER_SHOWN];

    // ---- pairing (0.3.41, §8.8)
    mw_pair_table_t* pairs;          // kept across connections (dalloc)
    bool         pairing_on;         // cpb1_dev_set_pairs() was called
    bool         paired;             // this session
    char         pair_name[MW_PAIR_NAME_MAX + 1];
    bool         offer, offer_sent;
    uint8_t      offer_pub[32];
    char         offer_name[MW_PAIR_NAME_MAX + 1];
};

static void* dalloc(cpb1_dev_t* d, size_t n) { return d->port.alloc ? d->port.alloc(n) : malloc(n); }
static void dfree(cpb1_dev_t* d, void* p) { if (!p) return; if (d->port.free) d->port.free(p); else free(p); }

// `need` bytes, the first `keep` ones kept; false: no memory, nothing changed.
static bool buf_grow(cpb1_dev_t* d, uint8_t** buf, size_t* cap, size_t need, size_t keep) {
    if (need <= *cap) return true;
    uint8_t* p = (uint8_t*)dalloc(d, need);
    if (!p) return false;
    if (keep) memcpy(p, *buf, keep);
    mw_memzero(*buf, *cap);
    dfree(d, *buf);
    *buf = p;
    *cap = need;
    return true;
}

// Back to the usual size, the content is gone (no memory: it stays as it is).
static void buf_shrink(cpb1_dev_t* d, uint8_t** buf, size_t* cap, size_t base) {
    if (!*buf || *cap <= base) return;
    uint8_t* p = (uint8_t*)dalloc(d, base);
    if (!p) return;
    mw_memzero(*buf, *cap);
    dfree(d, *buf);
    *buf = p;
    *cap = base;
}

static void wipe_session(cpb1_dev_t* d) {
    if (d->s) mw_memzero(d->s, sizeof *d->s);
}

static void reset_conn(cpb1_dev_t* d) {
    wipe_session(d);
    if (d->rbuf) mw_memzero(d->rbuf, d->rcap);
    if (d->tbuf && d->tlen) mw_memzero(d->tbuf, d->tlen);
    const cpb1_port_t port = d->port;
    uint8_t* rb = d->rbuf;
    uint8_t* tb = d->tbuf;
    const size_t rcap = d->rcap, tcap = d->tcap;
    const uint32_t win = d->rx_window;
    mw_pair_table_t* pairs = d->pairs;
    cpb1_sec_t* sec = d->s;
    const bool pairing_on = d->pairing_on;
    char name[sizeof d->name], id[sizeof d->id];
    memcpy(name, d->name, sizeof name);
    memcpy(id, d->id, sizeof id);
    mw_memzero(d, sizeof *d);
    d->port = port;
    d->rbuf = rb;
    d->tbuf = tb;
    d->rcap = rcap;
    d->tcap = tcap;
    buf_shrink(d, &d->rbuf, &d->rcap, RX_BASE);
    buf_shrink(d, &d->tbuf, &d->tcap, TX_BASE);
    d->rx_window = win;
    d->pairs = pairs;
    d->s = sec;
    d->pairing_on = pairing_on;
    memcpy(d->name, name, sizeof name);
    memcpy(d->id, id, sizeof id);
    d->mtu = 23;
}

cpb1_dev_t* cpb1_dev_create(const cpb1_port_t* port, uint32_t rx_window) {
    cpb1_dev_t tmp;
    memset(&tmp, 0, sizeof tmp);
    if (port) tmp.port = *port;
    cpb1_dev_t* d = (cpb1_dev_t*)dalloc(&tmp, sizeof *d);
    if (!d) return NULL;
    memset(d, 0, sizeof *d);
    d->port = tmp.port;
    d->rx_window = rx_window < CPB1_W0 ? CPB1_W0 : rx_window;
    d->rbuf = (uint8_t*)dalloc(d, RX_BASE);
    d->rcap = RX_BASE;
    d->tbuf = (uint8_t*)dalloc(d, TX_BASE);
    d->tcap = TX_BASE;
    // 0.3.44: the pairing table (device key) and the session secrets in
    // internal RAM only (secure_mem.h), not from port.alloc (PSRAM).
    d->pairs = (mw_pair_table_t*)mw_secure_alloc(sizeof *d->pairs);
    d->s = (cpb1_sec_t*)mw_secure_alloc(sizeof *d->s);
    if (!d->rbuf || !d->tbuf || !d->pairs || !d->s) { cpb1_dev_destroy(d); return NULL; }
    reset_conn(d);
    return d;
}

void cpb1_dev_destroy(cpb1_dev_t* d) {
    if (!d) return;
    if (d->rbuf) { mw_memzero(d->rbuf, d->rcap); dfree(d, d->rbuf); }
    if (d->tbuf) { mw_memzero(d->tbuf, d->tcap); dfree(d, d->tbuf); }
    mw_secure_free(d->pairs, sizeof *d->pairs);
    d->rbuf = d->tbuf = NULL;
    d->pairs = NULL;
    wipe_session(d);
    mw_secure_free(d->s, sizeof *d->s);
    d->s = NULL;
    cpb1_port_t port = d->port;
    mw_memzero(d, sizeof *d);
    if (port.free) port.free(d); else free(d);
}

bool cpb1_dev_set_identity(cpb1_dev_t* d, const char* name, const char* id) {
    if (!d || !name || strlen(name) == 0 || strlen(name) > CPB1_NAME_MAX) return false;
    if (id && strlen(id) > 16) return false;
    snprintf(d->name, sizeof d->name, "%s", name);
    snprintf(d->id, sizeof d->id, "%s", id ? id : "");
    return true;
}

// ------------------------------------------------------------------ send queue
static void tq_compact(cpb1_dev_t* d) {
    if (d->tsent == 0) return;
    const size_t rest = d->tlen - d->tsent;
    memmove(d->tbuf, d->tbuf + d->tsent, rest);
    mw_memzero(d->tbuf + rest, d->tsent);
    d->tq_base += (uint32_t)d->tsent;
    d->tlen = rest;
    d->tsent = 0;
}

// Room for a record of `n` bytes at the end of the queue (NULL: no room).
static uint8_t* tq_reserve(cpb1_dev_t* d, size_t n) {
    if (d->nbound >= NBOUND) return NULL;
    if (d->tlen + n > d->tcap) tq_compact(d);
    if (d->tlen + n > d->tcap) return NULL;
    return d->tbuf + d->tlen;
}

static void tq_commit(cpb1_dev_t* d, size_t n) {
    d->tlen += n;
    d->bound[d->nbound++] = d->tq_base + (uint32_t)d->tlen;
}

static size_t tq_free(const cpb1_dev_t* d) { return d->tcap - (d->tlen - d->tsent); }

// Throws away the queued records that have not started to go out; a record
// already partly sent stays whole (the stream must not be cut in the middle).
static void tq_cut(cpb1_dev_t* d) {
    // A record is in flight when the stream stopped after the end of the
    // last whole record handed out.
    uint32_t keep_to = d->tx_stream;
    if (d->nbound && d->tx_stream > d->sent_bound) keep_to = d->bound[0];
    const size_t new_len = (size_t)(keep_to - d->tq_base);
    if (new_len < d->tlen) {
        mw_memzero(d->tbuf + new_len, d->tlen - new_len);
        d->tlen = new_len;
    }
    unsigned k = 0;
    for (unsigned i = 0; i < d->nbound; ++i)
        if (d->bound[i] <= keep_to) d->bound[k++] = d->bound[i];
    d->nbound = k;
    d->txp_on = false;
}

static bool tx_record(cpb1_dev_t* d, uint8_t type, const uint8_t* body, size_t n) {
    uint8_t* p = tq_reserve(d, REC_HDR + n);
    if (!p) return false;
    p[0] = type;
    put32(p + 1, (uint32_t)n);
    if (n) memcpy(p + REC_HDR, body, n);
    tq_commit(d, REC_HDR + n);
    return true;
}

static void nonce_aad(const cpb1_dev_t* d, uint64_t ctr, uint8_t nonce[12], uint8_t aad[17]) {
    memset(nonce, 0, 4);
    put64(nonce + 4, ctr);
    memcpy(aad, "CPB1", 4);
    put32(aad + 4, d->link_id);
    aad[8] = CPB1_R_SEALED;
    put64(aad + 9, ctr);
}

// SEALED record around an inner of `inner_len` bytes already at p + 13.
static void seal_finish(cpb1_dev_t* d, uint8_t* p, size_t inner_len) {
    const size_t body = 8 + inner_len + MW_AEAD_TAG_LEN;
    p[0] = CPB1_R_SEALED;
    put32(p + 1, (uint32_t)body);
    put64(p + 5, d->ctr_tx);
    uint8_t nonce[12], aad[17];
    nonce_aad(d, d->ctr_tx, nonce, aad);
    mw_aead_chacha_seal(d->s->k_tx, nonce, aad, sizeof aad, p + 13, inner_len, p + 13);
    d->ctr_tx++;
    tq_commit(d, REC_HDR + body);
}

static bool seal_small(cpb1_dev_t* d, const uint8_t* inner, size_t n) {
    uint8_t* p = tq_reserve(d, REC_HDR + 8 + n + MW_AEAD_TAG_LEN);
    if (!p) return false;
    memcpy(p + 13, inner, n);
    seal_finish(d, p, n);
    return true;
}

// ------------------------------------------------------------------ endings
static void end_session(cpb1_dev_t* d, uint8_t reason, bool by_peer) {
    if (d->st == CPB1_S_ENDED || d->st == CPB1_S_IDLE) return;
    d->st = CPB1_S_ENDED;
    d->end_reason = reason;
    d->end_by_peer = by_peer;
    d->drop = true;
    wipe_session(d);
}

// Transport / record error: CLOSE(reason) frame, drop (§6.5).
static void fail_transport(cpb1_dev_t* d, uint8_t reason) {
    if (d->st == CPB1_S_ENDED) return;
    tq_cut(d);
    d->close_pending = true;
    d->close_reason = reason;
    end_session(d, reason, false);
}

// Handshake error before the code is confirmed: ABORT(reason) record, drop.
static void fail_abort(cpb1_dev_t* d, uint8_t reason) {
    if (d->st == CPB1_S_ENDED) return;
    if (d->st == CPB1_S_READY) { fail_transport(d, reason); return; }
    tq_cut(d);
    const uint8_t b = reason;
    if (!tx_record(d, CPB1_R_ABORT, &b, 1)) { d->close_pending = true; d->close_reason = reason; }
    end_session(d, reason, false);
}

// Session broken after the code (bad tag / counter): drop, nothing is sent (§8.5).
static void fail_silent(cpb1_dev_t* d, uint8_t reason) {
    tq_cut(d);
    end_session(d, reason, false);
}

void cpb1_dev_close(cpb1_dev_t* d, uint8_t reason) {
    if (!d || d->st == CPB1_S_IDLE || d->st == CPB1_S_ENDED) return;
    if (d->st == CPB1_S_READY) {
        tq_cut(d);
        const uint8_t in[2] = { 0x03, reason };
        if (!seal_small(d, in, sizeof in)) { d->close_pending = true; d->close_reason = reason; }
        end_session(d, reason, false);
    } else {
        fail_abort(d, reason);
    }
}

// ------------------------------------------------------------------ session
static void hkdf_str(uint8_t* out, size_t n, const uint8_t prk[32], const char* info) {
    mw_hkdf_expand(out, n, prk, (const uint8_t*)info, strlen(info));
}

static void get_random(cpb1_dev_t* d, void* out, size_t n) {
    if (d->port.random) d->port.random(out, n);
    else mw_random_bytes(out, n);
}

// HELLO v2 (§8.2): ver 2 | 0 | link_id u32 | nonce_pc[16] | Y_pc[32] | m | prog[m].
// The PC built Y_pc from the code the user typed; the device answers with
// its own share and a confirmation the PC can only check with the right code.
static void on_hello_paired(cpb1_dev_t* d, const uint8_t* b, uint32_t n);

static void on_hello(cpb1_dev_t* d, const uint8_t* b, uint32_t n) {
    if (b[0] == CPB1_HS_VERSION && b[1] == CPB1_HF_PAIRED) { on_hello_paired(d, b, n); return; }
    if (b[0] != CPB1_HS_VERSION || b[1] != 0) { fail_abort(d, CPB1_E_VERSION); return; }
    if (n < HELLO_MIN) { fail_abort(d, CPB1_E_FORMAT); return; }
    const size_t m = b[54];
    if (m > CPB1_PROG_MAX || HELLO_MIN + m != n) { fail_abort(d, CPB1_E_FORMAT); return; }
    const uint32_t link = get32(b + 2);
    if (link == 0) { fail_abort(d, CPB1_E_FORMAT); return; }
    if (!cpb1_prog_name_check(b + HELLO_MIN, m, d->peer, sizeof d->peer)) {
        fail_abort(d, CPB1_E_FORMAT);
        return;
    }
    if (d->name[0] == 0 || d->s->code[0] == 0) { fail_abort(d, CPB1_E_FORMAT); return; }
    d->link_id = link;
    const uint8_t* sid = b + 2;                       // link_id | nonce_pc
    const uint8_t* y_pc = b + 22;

    // ci = "cpb2 " + the advertised name: a relay under another name fails.
    char ci[6 + CPB1_NAME_MAX];
    snprintf(ci, sizeof ci, "cpb2 %s", d->name);
    uint8_t g[32], y[32], isk[32];
    uint8_t r[HELLO_R_FIX + CPB1_NAME_MAX];
    mw_pake_generator(g, d->s->code, ci, sid, SID_LEN);
    get_random(d, y, 32);
    const size_t nn = strlen(d->name);
    r[0] = CPB1_HS_VERSION; r[1] = 0;
    bool ok = mw_pake_share(r + 2, y, g);              // Y_dev
    ok = ok && mw_pake_isk(isk, y, y_pc, y_pc, r + 2, sid, SID_LEN);
    mw_memzero(y, sizeof y);
    mw_memzero(g, sizeof g);
    if (!ok) { mw_memzero(isk, sizeof isk); fail_abort(d, CPB1_E_CRYPTO); return; }
    get_random(d, r + 34, 16);                         // nonce_dev
    r[66] = 3;
    r[67] = (uint8_t)nn;
    memcpy(r + HELLO_R_FIX, d->name, nn);

    // th = SHA-256("ColdPunk-ble-v2" | len|HELLO | len|HELLO_R without the tag)
    uint8_t th[32], prk[32], len4[4];
    mw_sha256_ctx h;
    mw_sha256_init(&h);
    mw_sha256_update(&h, (const uint8_t*)"ColdPunk-ble-v2", 15);
    put32(len4, n);                       mw_sha256_update(&h, len4, 4); mw_sha256_update(&h, b, n);
    put32(len4, (uint32_t)(52 + nn));     mw_sha256_update(&h, len4, 4);
    mw_sha256_update(&h, r, 50);
    mw_sha256_update(&h, r + 66, 2 + nn);
    mw_sha256_final(&h, th);
    mw_hkdf_extract(prk, th, 32, isk, 32);
    hkdf_str(d->s->k_rx, 32, prk, "cpb2 key pc->dev");
    hkdf_str(d->s->k_tx, 32, prk, "cpb2 key dev->pc");
    hkdf_str(r + 50, 16, prk, "cpb2 confirm dev");
    hkdf_str(d->s->tag_pc, 16, prk, "cpb2 confirm pc");
    mw_memzero(isk, sizeof isk);
    mw_memzero(prk, sizeof prk);
    mw_memzero(th, sizeof th);
    const bool sent = tx_record(d, CPB1_R_HELLO_R, r, HELLO_R_FIX + nn);
    mw_memzero(r, sizeof r);
    if (!sent) { fail_transport(d, CPB1_E_FORMAT); return; }
    d->st = CPB1_S_HELLO;
    d->phase_ms = d->now;
}

// Paired HELLO (0.3.41, §8.8): ver 2 | 1 | link_id | nonce_pc[16] | E_pc[32] |
// pc_id[8] | m | prog[m]. The PC proves its static key S_pc (stored when the
// user ticked "Запомнить этот ПК"), the device its S_dev: no code. A PC the
// device does not know gets ABORT 10 and may come again with the code; it
// costs no try (§4.1), there is nothing to guess.
static void on_hello_paired(cpb1_dev_t* d, const uint8_t* b, uint32_t n) {
    if (n < HELLO_P_MIN) { fail_abort(d, CPB1_E_FORMAT); return; }
    const size_t m = b[62];
    if (m > CPB1_PROG_MAX || HELLO_P_MIN + m != n) { fail_abort(d, CPB1_E_FORMAT); return; }
    const uint32_t link = get32(b + 2);
    if (link == 0 || d->name[0] == 0) { fail_abort(d, CPB1_E_FORMAT); return; }
    if (!cpb1_prog_name_check(b + HELLO_P_MIN, m, d->peer, sizeof d->peer)) {
        fail_abort(d, CPB1_E_FORMAT);
        return;
    }
    const mw_pair_pc_t* pc = mw_pair_find(d->pairs, b + 54);
    if (!pc) { fail_abort(d, CPB1_E_PAIR); return; }
    d->link_id = link;
    const uint8_t* sid = b + 2;
    const uint8_t* e_pc = b + 22;
    uint8_t e[32], isk[32];
    uint8_t r[HELLO_R_FIX + CPB1_NAME_MAX];
    const size_t nn = strlen(d->name);
    r[0] = CPB1_HS_VERSION; r[1] = CPB1_HF_PAIRED;
    get_random(d, e, 32);
    mw_x25519_base(r + 2, e);                              // E_dev
    const bool ok = mw_pair_isk_dev(isk, e, d->pairs->dev_priv, e_pc, pc->pc_pub, r + 2, sid, SID_LEN);
    mw_memzero(e, sizeof e);
    if (!ok) { mw_memzero(isk, sizeof isk); fail_abort(d, CPB1_E_CRYPTO); return; }
    get_random(d, r + 34, 16);                             // nonce_dev
    r[66] = 3;
    r[67] = (uint8_t)nn;
    memcpy(r + HELLO_R_FIX, d->name, nn);
    uint8_t th[32], prk[32], len4[4];
    mw_sha256_ctx h;
    mw_sha256_init(&h);
    mw_sha256_update(&h, (const uint8_t*)"ColdPunk-ble-v2p", 16);
    put32(len4, n);                       mw_sha256_update(&h, len4, 4); mw_sha256_update(&h, b, n);
    put32(len4, (uint32_t)(52 + nn));     mw_sha256_update(&h, len4, 4);
    mw_sha256_update(&h, r, 50);
    mw_sha256_update(&h, r + 66, 2 + nn);
    mw_sha256_final(&h, th);
    mw_hkdf_extract(prk, th, 32, isk, 32);
    hkdf_str(d->s->k_rx, 32, prk, "cpb2 key pc->dev");
    hkdf_str(d->s->k_tx, 32, prk, "cpb2 key dev->pc");
    hkdf_str(r + 50, 16, prk, "cpb2 confirm dev");
    hkdf_str(d->s->tag_pc, 16, prk, "cpb2 confirm pc");
    mw_memzero(isk, sizeof isk);
    mw_memzero(prk, sizeof prk);
    mw_memzero(th, sizeof th);
    const bool sent = tx_record(d, CPB1_R_HELLO_R, r, HELLO_R_FIX + nn);
    mw_memzero(r, sizeof r);
    if (!sent) { fail_transport(d, CPB1_E_FORMAT); return; }
    d->paired = true;
    snprintf(d->pair_name, sizeof d->pair_name, "%s", pc->name);
    mw_memzero(d->s->code, sizeof d->s->code);                   // nothing to type
    d->st = CPB1_S_HELLO;
    d->phase_ms = d->now;
}

// CONFIRM v2: the PC proves it used the code on the screen. Only here does
// the device accept the PC; a wrong code ends the attempt (ABORT 9).
static void on_confirm(cpb1_dev_t* d, const uint8_t* b) {
    if (!mw_ct_equal(b, d->s->tag_pc, CONFIRM_LEN)) {
        fail_abort(d, d->paired ? CPB1_E_PAIR : CPB1_E_CODE);
        return;
    }
    mw_memzero(d->s->tag_pc, sizeof d->s->tag_pc);
    mw_memzero(d->s->code, sizeof d->s->code);
    uint8_t in[3 + 16];
    const size_t k = strlen(d->id);
    in[0] = CPB1_IN_CONFIRMED;                       // CONFIRMED + the device ID
    in[1] = (uint8_t)k;
    memcpy(in + 2, d->id, k);
    in[2 + k] = (uint8_t)((d->pairing_on ? CPB1_FEAT_PAIR : 0) | (d->paired ? CPB1_FEAT_PAIRED : 0));
    d->st = CPB1_S_READY;
    d->confirmed = true;
    d->last_rx_ms = d->now;
    if (!seal_small(d, in, 3 + k)) fail_transport(d, CPB1_E_FORMAT);
}

static void pump_logs(cpb1_dev_t* d) {
    if (d->st != CPB1_S_READY || !d->port.log_pop) return;
    uint8_t lvl;
    char line[200];
    for (int budget = 0; budget < 8; ++budget) {
        if (tq_free(d) < 2048 || d->nbound + 2 >= NBOUND) return;
        if (!d->port.log_pop(&lvl, line, sizeof line)) return;
        if (lvl > 1) continue;                               // §9.6: levels 0 and 1 only
        const size_t n = strlen(line);
        uint8_t* p = tq_reserve(d, REC_HDR + 8 + 1 + MW_LINK_OVERHEAD + n + MW_AEAD_TAG_LEN);
        if (!p) return;
        size_t m = 0;
        p[13] = 0x02;
        if (mw_link_msg_build(MW_LINK_EVT_LOG, lvl, (const uint8_t*)line, (uint32_t)n,
                              p + 14, MW_LINK_OVERHEAD + n, &m) != MW_OK) return;
        seal_finish(d, p, 1 + m);
    }
}

static void on_link_msg(cpb1_dev_t* d, const uint8_t* msg, size_t n) {
    // The reply goes straight into the send queue, sealed in place.
    tq_compact(d);
    if (d->nbound >= NBOUND) { fail_transport(d, CPB1_E_FORMAT); return; }
    // 0.3.89: an answer above 256 KB. Without memory the handler says so.
    const size_t over = REC_HDR + 8 + 1 + MW_AEAD_TAG_LEN;
    if (d->tlen == 0) buf_shrink(d, &d->tbuf, &d->tcap, TX_BASE);
    (void)buf_grow(d, &d->tbuf, &d->tcap, d->tlen + over + mw_link_reply_room(msg, n), d->tlen);
    const size_t room = d->tcap - d->tlen;
    if (room < REC_HDR + 8 + 1 + MW_LINK_OVERHEAD + 64 + MW_AEAD_TAG_LEN) {
        fail_transport(d, CPB1_E_FORMAT);
        return;
    }
    uint8_t* p = d->tbuf + d->tlen;
    const size_t cap = room - (REC_HDR + 8 + 1 + MW_AEAD_TAG_LEN);
    const size_t r = d->port.handle ? d->port.handle(msg, n, p + 14, cap) : 0;
    if (r == 0) { fail_transport(d, CPB1_E_FORMAT); return; }
    p[13] = 0x02;
    const uint32_t start = d->tq_base + (uint32_t)d->tlen;
    seal_finish(d, p, 1 + r);
    // §7.2: progress of an answer of 1 KiB or more, counted by the PC's credit.
    if (r >= MW_LINK_OVERHEAD + CPB1_PROGRESS_MIN) {
        d->txp_on = true;
        d->txp_start = start;
        d->txp_len = (uint32_t)(REC_HDR + 8 + 1 + r + MW_AEAD_TAG_LEN);
        d->txp_Y = (uint32_t)(r - MW_LINK_OVERHEAD);
        d->rxp_on = false;
    }
}

static void on_sealed(cpb1_dev_t* d, uint8_t* b, uint32_t n) {
    const uint64_t ctr = get64(b);
    if (ctr != d->ctr_rx || ctr >= CTR_LIMIT) { fail_silent(d, CPB1_E_CRYPTO); return; }
    uint8_t nonce[12], aad[17];
    nonce_aad(d, ctr, nonce, aad);
    uint8_t* inner = b + 8;
    const size_t ilen = n - 8 - MW_AEAD_TAG_LEN;
    if (mw_aead_chacha_open(d->s->k_rx, nonce, aad, sizeof aad, b + 8, n - 8, inner) != 0) {
        fail_silent(d, CPB1_E_CRYPTO);
        return;
    }
    d->ctr_rx++;
    if (d->rxp_on) d->rxp_X = d->rxp_Y;                  // verified: exactly Y
    if (inner[0] == CPB1_IN_LINK) {
        on_link_msg(d, inner + 1, ilen - 1);
    } else if (inner[0] == CPB1_IN_PAIR_OFFER && d->pairing_on && !d->paired &&
               ilen >= OFFER_MIN && ilen == OFFER_MIN + (size_t)inner[33] && inner[33] <= MW_PAIR_NAME_MAX) {
        // §8.8: kept until the user ticks "Запомнить этот ПК" (or never)
        memcpy(d->offer_pub, inner + 1, 32);
        const size_t nl = inner[33];
        for (size_t i = 0; i < nl; ++i) {
            const uint8_t c = inner[OFFER_MIN + i];
            d->offer_name[i] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
        }
        d->offer_name[nl] = 0;
        d->offer = true;
    } else if (inner[0] == CPB1_IN_PAIR_OFFER) {
        // paired session, pairing off on this screen, bad length: ignored
    } else if (inner[0] == CPB1_IN_CLOSE) {
        end_session(d, ilen > 1 ? inner[1] : 0, true);
    } else {
        fail_transport(d, CPB1_E_FORMAT);
    }
    mw_memzero(inner, ilen);
    if (d->ctr_tx >= CTR_LIMIT - 1 && d->st == CPB1_S_READY) cpb1_dev_close(d, CPB1_E_CRYPTO);
}

// Header of a record is complete: type and length checked before any body
// byte is stored (§12.3).
static bool rec_header_ok(cpb1_dev_t* d) {
    const uint8_t t = d->rtype;
    const uint32_t n = d->rlen;
    if (n > CPB1_MAX_BODY) return false;
    switch (d->st) {
    case CPB1_S_CONNECTED:
        return (t == CPB1_R_HELLO && n >= 2 && n <= HELLO_P_MAX) ||  // v1 HELLO -> ABORT 3
               (t == CPB1_R_ABORT && n >= 1 && n <= ABORT_MAX);
    case CPB1_S_HELLO:
        return (t == CPB1_R_CONFIRM && n == CONFIRM_LEN) || (t == CPB1_R_ABORT && n >= 1 && n <= ABORT_MAX);
    case CPB1_S_READY:
        return t == CPB1_R_SEALED && n >= SEAL_OVER + 1;
    default:
        return false;
    }
}

static void rec_done(cpb1_dev_t* d) {
    d->last_rx_ms = d->now;
    d->credit_pending = true;                            // §6.3: after each whole record
    uint8_t* b = d->rbuf;
    const uint32_t n = d->rlen;
    switch (d->rtype) {
    case CPB1_R_HELLO:  on_hello(d, b, n); break;
    case CPB1_R_CONFIRM: on_confirm(d, b); break;
    case CPB1_R_ABORT:  end_session(d, b[0], true); break;
    case CPB1_R_SEALED: on_sealed(d, b, n); break;
    default:            fail_abort(d, CPB1_E_FORMAT); break;
    }
    if (d->rbuf && n) mw_memzero(d->rbuf, n);
    buf_shrink(d, &d->rbuf, &d->rcap, RX_BASE);
    pump_logs(d);
}

static void feed_stream(cpb1_dev_t* d, const uint8_t* p, size_t n) {
    while (n && d->st != CPB1_S_ENDED) {
        if (d->hlen < REC_HDR) {
            const size_t need = (size_t)(REC_HDR - d->hlen);
            const size_t k = need < n ? need : n;
            memcpy(d->hdr + d->hlen, p, k);
            d->hlen = (uint8_t)(d->hlen + k);
            p += k; n -= k;
            if (d->hlen < REC_HDR) return;
            d->rtype = d->hdr[0];
            d->rlen = get32(d->hdr + 1);
            d->rgot = 0;
            if (!rec_header_ok(d) || !buf_grow(d, &d->rbuf, &d->rcap, d->rlen, 0)) {
                // A second HELLO, SEALED before CONFIRMED, plain records after
                // it, unknown types, oversize: all "bad record" (§7.1, §8.4).
                if (d->st == CPB1_S_READY) fail_transport(d, CPB1_E_FORMAT);
                else fail_abort(d, CPB1_E_FORMAT);
                return;
            }
            if (d->rtype == CPB1_R_SEALED && d->rlen >= SEAL_OVER + 1 + MW_LINK_OVERHEAD + CPB1_PROGRESS_MIN) {
                d->rxp_on = true;
                d->rxp_Y = d->rlen - (SEAL_OVER + 1 + MW_LINK_OVERHEAD);
                d->rxp_X = 0;
                d->txp_on = false;
            }
            if (d->rlen == 0) { d->hlen = 0; rec_done(d); }
            continue;
        }
        const size_t want = d->rlen - d->rgot;
        const size_t k = want < n ? want : n;
        memcpy(d->rbuf + d->rgot, p, k);
        d->rgot += (uint32_t)k;
        p += k; n -= k;
        if (d->rxp_on) {
            // X = received * Y / (5 + body), at most Y - 1 before the tag is checked.
            uint64_t x = (uint64_t)(REC_HDR + d->rgot) * d->rxp_Y / (REC_HDR + d->rlen);
            if (x >= d->rxp_Y) x = d->rxp_Y - 1;
            if (x > d->rxp_X) d->rxp_X = (uint32_t)x;
        }
        if (d->rgot == d->rlen) { d->hlen = 0; rec_done(d); }
    }
}

// ------------------------------------------------------------------ frames
void cpb1_dev_on_frame(cpb1_dev_t* d, const uint8_t* f, size_t n, uint32_t now_ms) {
    if (!d || d->st == CPB1_S_IDLE || d->st == CPB1_S_ENDED) return;
    d->now = now_ms;
    if (n < 1) { fail_transport(d, CPB1_E_FORMAT); return; }
    switch (f[0]) {
    case CPB1_F_DATA: {
        if (n < 4) { fail_transport(d, CPB1_E_FORMAT); return; }
        if (get16(f + 1) != d->rx_seq) { fail_transport(d, CPB1_E_FORMAT); return; }
        d->rx_seq++;
        const size_t len = n - 3;
        if ((uint64_t)d->rx_stream + len > d->rx_limit) { fail_transport(d, CPB1_E_FORMAT); return; }
        d->rx_stream += (uint32_t)len;
        feed_stream(d, f + 3, len);
        // §6.3: counted per frame, as soon as the bytes are in the record buffer.
        d->consumed += (uint32_t)len;
        if (d->consumed - d->consumed_sent >= d->rx_window / 2) d->credit_pending = true;
        return;
    }
    case CPB1_F_CREDIT: {
        if (n < 9) { fail_transport(d, CPB1_E_FORMAT); return; }
        const uint32_t c = get32(f + 1), w = get32(f + 5);
        const uint64_t lim = (uint64_t)c + w;
        if (w < CPB1_W0 || c < d->peer_consumed || c > d->tx_stream || lim < d->peer_limit ||
            lim > 0xFFFFFFFFull) {
            fail_transport(d, CPB1_E_FORMAT);
            return;
        }
        d->peer_consumed = c;
        d->peer_limit = (uint32_t)lim;
        return;
    }
    case CPB1_F_CLOSE:
        if (n < 2) { fail_transport(d, CPB1_E_FORMAT); return; }
        tq_cut(d);
        end_session(d, f[1], true);
        return;
    default:
        fail_transport(d, CPB1_E_FORMAT);
        return;
    }
}

size_t cpb1_dev_next_frame(cpb1_dev_t* d, uint8_t* out, size_t cap) {
    if (!d || d->st == CPB1_S_IDLE || !d->subscribed) return 0;
    const size_t room = (size_t)d->mtu - 3 < cap ? (size_t)d->mtu - 3 : cap;
    if (d->credit_pending && room >= 9 && d->st != CPB1_S_ENDED) {
        out[0] = CPB1_F_CREDIT;
        put32(out + 1, d->consumed);
        put32(out + 5, d->rx_window);
        d->consumed_sent = d->consumed;
        d->rx_limit = d->consumed + d->rx_window;
        d->credit_pending = false;
        return 9;
    }
    const size_t avail = d->tlen - d->tsent;
    const uint32_t allowed = d->peer_limit > d->tx_stream ? d->peer_limit - d->tx_stream : 0;
    if (avail && allowed && room > 3) {
        size_t k = room - 3;
        if (k > avail) k = avail;
        if (k > allowed) k = allowed;
        out[0] = CPB1_F_DATA;
        put16(out + 1, d->tx_seq);
        memcpy(out + 3, d->tbuf + d->tsent, k);
        mw_memzero(d->tbuf + d->tsent, k);
        d->tx_seq++;
        d->tsent += k;
        d->tx_stream += (uint32_t)k;
        if (d->tsent == d->tlen) { d->tq_base += (uint32_t)d->tlen; d->tsent = d->tlen = 0; }
        while (d->nbound && d->bound[0] <= d->tx_stream) {
            d->sent_bound = d->bound[0];
            memmove(d->bound, d->bound + 1, (d->nbound - 1) * sizeof d->bound[0]);
            d->nbound--;
        }
        return 3 + k;
    }
    if (d->close_pending && !d->close_sent && room >= 2) {
        out[0] = CPB1_F_CLOSE;
        out[1] = d->close_reason;
        d->close_sent = true;
        return 2;
    }
    return 0;
}

bool cpb1_dev_drop_wanted(const cpb1_dev_t* d) {
    if (!d || !d->drop) return false;
    if (!d->subscribed) return true;
    const bool queue_done = (d->tlen == d->tsent) || d->peer_limit <= d->tx_stream;
    return queue_done && (!d->close_pending || d->close_sent);
}

// ------------------------------------------------------------------ control
void cpb1_dev_connect(cpb1_dev_t* d, uint16_t mtu, uint32_t now_ms) {
    if (!d) return;
    reset_conn(d);
    d->mtu = mtu < 23 ? 23 : mtu;
    d->st = CPB1_S_CONNECTED;
    d->now = d->conn_ms = d->phase_ms = d->last_rx_ms = now_ms;
    d->rx_limit = CPB1_W0;
    d->peer_limit = CPB1_W0;
    d->credit_pending = true;                    // the real window, once TX is on
    mw_pake_random_code(d->s->code, d->port.random); // a new code for every connection
}

void cpb1_dev_disconnect(cpb1_dev_t* d) {
    if (!d || d->st == CPB1_S_IDLE) return;
    if (d->st != CPB1_S_ENDED) {
        // The link went away under a live session: before the code it is a
        // failed attempt (§4.1), after it a plain end.
        d->end_reason = d->st == CPB1_S_READY ? 0 : CPB1_E_TIMEOUT;
        d->end_by_peer = true;
    }
    const uint8_t reason = d->end_reason;
    const bool by_peer = d->end_by_peer, conf = d->confirmed, paired = d->paired;
    char peer[sizeof d->peer];
    memcpy(peer, d->peer, sizeof peer);
    reset_conn(d);
    d->st = CPB1_S_IDLE;
    d->end_reason = reason;
    d->end_by_peer = by_peer;
    d->confirmed = conf;
    d->paired = paired;            // the screen tells an unknown PC from a failed proof

    memcpy(d->peer, peer, sizeof peer);
    mw_memzero(peer, sizeof peer);
}

void cpb1_dev_set_mtu(cpb1_dev_t* d, uint16_t mtu) {
    if (d && mtu >= 23) d->mtu = mtu;
}

void cpb1_dev_subscribe(cpb1_dev_t* d, bool on) {
    if (d) d->subscribed = on;
}

void cpb1_dev_tick(cpb1_dev_t* d, uint32_t now_ms) {
    if (!d || d->st == CPB1_S_IDLE || d->st == CPB1_S_ENDED) return;
    d->now = now_ms;
    switch (d->st) {
    case CPB1_S_CONNECTED:
        if (now_ms - d->conn_ms > CPB1_T_CODE_MS) fail_abort(d, CPB1_E_TIMEOUT);
        break;
    case CPB1_S_HELLO:
        if (now_ms - d->phase_ms > CPB1_T_CONFIRM_MS ||
            (!d->subscribed && now_ms - d->conn_ms > CPB1_T_CODE_MS))
            fail_abort(d, CPB1_E_TIMEOUT);
        break;
    case CPB1_S_READY:
        if (now_ms - d->last_rx_ms > CPB1_T_IDLE_MS) cpb1_dev_close(d, CPB1_E_TIMEOUT);
        else pump_logs(d);
        break;
    default:
        break;
    }
}

void cpb1_dev_set_pairs(cpb1_dev_t* d, const mw_pair_table_t* t) {
    if (!d || !d->pairs) return;
    if (t) *d->pairs = *t;
    else mw_memzero(d->pairs, sizeof *d->pairs);
    d->pairing_on = true;
}

bool cpb1_dev_pair_accept(cpb1_dev_t* d, const uint8_t dev_pub[32]) {
    if (!d || d->st != CPB1_S_READY || !d->offer || d->paired) return false;
    uint8_t in[33];
    in[0] = CPB1_IN_PAIRED;
    memcpy(in + 1, dev_pub, 32);
    if (!seal_small(d, in, sizeof in)) return false;
    d->offer_sent = true;
    return true;
}

bool cpb1_try_failed(const cpb1_status_t* st) {
    if (st->confirmed) return false;
    return st->end_by_peer || st->end_reason != CPB1_E_PAIR || st->paired;
}

void cpb1_dev_status(const cpb1_dev_t* d, cpb1_status_t* st) {
    memset(st, 0, sizeof *st);
    if (!d) return;
    st->state = d->st;
    st->subscribed = d->subscribed;
    st->confirmed = d->confirmed;
    st->end_reason = d->end_reason;
    st->end_by_peer = d->end_by_peer;
    st->last_rx_ms = d->last_rx_ms;
    if (d->st == CPB1_S_CONNECTED || d->st == CPB1_S_HELLO) memcpy(st->code, d->s->code, sizeof st->code);
    memcpy(st->peer_name, d->peer, sizeof st->peer_name);
    st->paired = d->paired;
    memcpy(st->pair_name, d->pair_name, sizeof st->pair_name);
    if (d->offer && d->st == CPB1_S_READY) {
        st->pair_offer = true;
        memcpy(st->pair_offer_pub, d->offer_pub, 32);
        memcpy(st->pair_offer_name, d->offer_name, sizeof st->pair_offer_name);
    }
    st->pair_sent = d->offer_sent;
    if (d->st == CPB1_S_READY) {
        if (d->rxp_on) { st->rx_prog = true; st->rx_total = d->rxp_Y; st->rx_done = d->rxp_X; }
        if (d->txp_on) {
            uint32_t got = d->peer_consumed > d->txp_start ? d->peer_consumed - d->txp_start : 0;
            if (got > d->txp_len) got = d->txp_len;
            st->tx_prog = true;
            st->tx_total = d->txp_Y;
            st->tx_done = (uint32_t)((uint64_t)got * d->txp_Y / d->txp_len);
        }
    }
}
