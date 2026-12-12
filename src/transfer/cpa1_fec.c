// CPA1 forward error correction and block framing (tools/docs/audio_link.md
// §5, §6). Bit exact with tools/audio_link/cpa1_ref.py; the Viterbi decoder
// is the one of cpa1_rx.py.
//
// SPDX-License-Identifier: MIT
#include "cpa1.h"

#include <string.h>

#include "../crypto/hash.h"

const cpa1_prof_t cpa1_data_prof[CPA1_N_DATA_PROF] = {
    {1, CPA1_R12, 4}, {1, CPA1_R12, 2}, {1, CPA1_R12, 1}, {2, CPA1_R12, 1},
    {2, CPA1_R34, 1}, {4, CPA1_R12, 1}, {4, CPA1_R23, 1}, {4, CPA1_R34, 1},
    {6, CPA1_R23, 1}, {6, CPA1_R34, 1},
};
const cpa1_prof_t cpa1_ctrl_prof[CPA1_N_CTRL_PROF] = {
    {1, CPA1_R12, 4}, {1, CPA1_R12, 2}, {2, CPA1_R12, 2},
};
const cpa1_prof_t cpa1_hdr_prof = {1, CPA1_R12, 4};

// ---------------------------------------------------------------- checksums
uint16_t cpa1_crc16(const uint8_t* b, size_t n) {
    uint16_t c = 0xFFFF;
    for (size_t i = 0; i < n; ++i) {
        c ^= (uint16_t)b[i] << 8;
        for (int k = 0; k < 8; ++k)
            c = (c & 0x8000) ? (uint16_t)((c << 1) ^ 0x1021) : (uint16_t)(c << 1);
    }
    return c;
}

uint32_t cpa1_crc32(const uint8_t* b, size_t n) { return mw_crc32(b, n); }

// ---------------------------------------------------------------- sequences
void cpa1_scrambler_bits(uint8_t seed, uint8_t* bits, size_t n) {
    unsigned s = seed & 0x7F;
    for (size_t i = 0; i < n; ++i) {
        unsigned fb = ((s >> 6) ^ (s >> 3)) & 1u;
        s = ((s << 1) | fb) & 0x7F;
        bits[i] = (uint8_t)fb;
    }
}

void cpa1_scramble(uint8_t* buf, size_t n, uint8_t seed) {
    unsigned s = seed & 0x7F;
    for (size_t i = 0; i < n; ++i) {
        uint8_t v = 0;
        for (int k = 0; k < 8; ++k) {
            unsigned fb = ((s >> 6) ^ (s >> 3)) & 1u;
            s = ((s << 1) | fb) & 0x7F;
            v = (uint8_t)((v << 1) | fb);        // MSB first
        }
        buf[i] ^= v;
    }
}

uint8_t cpa1_data_seed(unsigned pos) { return (uint8_t)((pos % 127) + 1); }

static uint8_t s_pn9[511];
static bool    s_tables;

static uint8_t s_exp[512], s_log[256];
static uint8_t s_gen16[17], s_gen32[33];
static int8_t  s_vs[4][64];   // Viterbi branch signs SA0 SB0 SA1 SB1 per new state

static uint8_t gmul(uint8_t a, uint8_t b) {
    return (a && b) ? s_exp[s_log[a] + s_log[b]] : 0;
}

static unsigned parity7(unsigned v) {
    v &= 0x7F;
    v ^= v >> 4; v ^= v >> 2; v ^= v >> 1;
    return v & 1u;
}

static void rs_gen(uint8_t* g, unsigned nsym) {
    // highest degree first, as rs_generator() in cpa1_ref.py
    uint8_t t[40];
    memset(g, 0, nsym + 1);
    g[0] = 1;
    unsigned len = 1;
    for (unsigned i = 0; i < nsym; ++i) {
        memset(t, 0, sizeof(t));
        for (unsigned j = 0; j < len; ++j) {
            t[j] ^= g[j];
            t[j + 1] ^= gmul(g[j], s_exp[i]);
        }
        len++;
        memcpy(g, t, len);
    }
}

static void tables(void) {
    if (s_tables) return;
    unsigned s = 0x1FF;
    for (int i = 0; i < 511; ++i) {
        unsigned fb = ((s >> 8) ^ (s >> 4)) & 1u;
        s = ((s << 1) | fb) & 0x1FF;
        s_pn9[i] = (uint8_t)fb;
    }
    unsigned x = 1;
    for (int i = 0; i < 255; ++i) {
        s_exp[i] = (uint8_t)x; s_log[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11D;
    }
    for (int i = 255; i < 512; ++i) s_exp[i] = s_exp[i - 255];
    rs_gen(s_gen16, 16);
    rs_gen(s_gen32, 32);
    for (unsigned ns = 0; ns < 64; ++ns) {
        unsigned b = ns >> 5, p0 = (ns & 31) << 1, p1 = p0 | 1;
        unsigned r0 = (b << 6) | p0, r1 = (b << 6) | p1;
        s_vs[0][ns] = (int8_t)(2 * (int)parity7(r0 & 0133) - 1);
        s_vs[1][ns] = (int8_t)(2 * (int)parity7(r0 & 0171) - 1);
        s_vs[2][ns] = (int8_t)(2 * (int)parity7(r1 & 0133) - 1);
        s_vs[3][ns] = (int8_t)(2 * (int)parity7(r1 & 0171) - 1);
    }
    s_tables = true;
}

uint8_t cpa1_pn9(unsigned i) { tables(); return s_pn9[i % 511]; }

float cpa1_pilot_value(unsigned sym, unsigned pilot) {
    return 1.0f - 2.0f * (float)cpa1_pn9(sym * CPA1_NPILOT + pilot);
}

// ---------------------------------------------------------------- Reed-Solomon
void cpa1_rs_encode(const uint8_t* msg, size_t k, unsigned nsym, uint8_t* parity) {
    tables();
    const uint8_t* g = nsym == 16 ? s_gen16 : s_gen32;
    uint8_t rem[32];
    memset(rem, 0, sizeof(rem));
    for (size_t i = 0; i < k; ++i) {
        uint8_t c = msg[i] ^ rem[0];
        memmove(rem, rem + 1, nsym - 1);
        rem[nsym - 1] = 0;
        if (c)
            for (unsigned j = 1; j <= nsym; ++j) rem[j - 1] ^= gmul(g[j], c);
    }
    memcpy(parity, rem, nsym);
}

static uint8_t poly_eval_low(const uint8_t* p, unsigned deg, uint8_t x) {
    // p lowest degree first
    uint8_t y = 0;
    for (int i = (int)deg; i >= 0; --i) y = gmul(y, x) ^ p[i];
    return y;
}

static bool rs_syndromes(const uint8_t* cw, size_t n, unsigned nsym, uint8_t* S) {
    bool any = false;
    for (unsigned j = 0; j < nsym; ++j) {
        uint8_t a = s_exp[j], s = 0;
        for (size_t i = 0; i < n; ++i) s = gmul(s, a) ^ cw[i];
        S[j] = s;
        any |= s != 0;
    }
    return any;
}

int cpa1_rs_decode(uint8_t* cw, size_t n, unsigned nsym) {
    tables();
    if (n > 255 || nsym > 32 || n <= nsym) return -1;
    uint8_t S[32];
    if (!rs_syndromes(cw, n, nsym, S)) return 0;
    // Berlekamp-Massey, polynomials lowest degree first.
    uint8_t C[33] = {1}, B[33] = {1}, T[33];
    unsigned L = 0, m = 1;
    uint8_t b = 1;
    for (unsigned r = 0; r < nsym; ++r) {
        uint8_t d = S[r];
        for (unsigned i = 1; i <= L; ++i) d ^= gmul(C[i], S[r - i]);
        if (d == 0) { m++; continue; }
        uint8_t coef = s_exp[(s_log[d] + 255 - s_log[b]) % 255];
        memcpy(T, C, sizeof(C));
        for (unsigned i = 0; i + m <= nsym; ++i) C[i + m] ^= gmul(coef, B[i]);
        if (2 * L <= r) {
            L = r + 1 - L;
            memcpy(B, T, sizeof(B));
            b = d;
            m = 1;
        } else {
            m++;
        }
    }
    if (L == 0 || 2 * L > nsym) return -1;
    // Omega = S * Lambda mod x^nsym
    uint8_t O[32];
    for (unsigned i = 0; i < nsym; ++i) {
        uint8_t v = 0;
        for (unsigned j = 0; j <= i && j <= L; ++j) v ^= gmul(C[j], S[i - j]);
        O[i] = v;
    }
    unsigned found = 0;
    uint8_t pos[16], mag[16];
    for (size_t i = 0; i < n; ++i) {
        unsigned deg = (unsigned)(n - 1 - i);
        uint8_t xinv = s_exp[(255 - deg) % 255];
        if (poly_eval_low(C, L, xinv) != 0) continue;
        if (found >= 16) return -1;
        // Lambda'(xinv): odd terms
        uint8_t dl = 0, xp = 1;   // xinv^(i-1) for odd i
        uint8_t x2 = gmul(xinv, xinv);
        for (unsigned k = 1; k <= L; k += 2) {
            dl ^= gmul(C[k], xp);
            xp = gmul(xp, x2);
        }
        if (dl == 0) return -1;
        uint8_t om = poly_eval_low(O, nsym - 1, xinv);
        uint8_t X = s_exp[deg % 255];
        uint8_t e = gmul(X, s_exp[(s_log[om ? om : 1] + 255 - s_log[dl]) % 255]);
        if (!om) e = 0;
        pos[found] = (uint8_t)i;
        mag[found] = e;
        found++;
    }
    if (found != L) return -1;
    for (unsigned k = 0; k < found; ++k) cw[pos[k]] ^= mag[k];
    if (rs_syndromes(cw, n, nsym, S)) {
        for (unsigned k = 0; k < found; ++k) cw[pos[k]] ^= mag[k];   // restore
        return -1;
    }
    return (int)found;
}

// ---------------------------------------------------------------- convolutional
static const uint8_t PUNCT[3][6] = {{1, 1}, {1, 1, 1, 0}, {1, 1, 1, 0, 0, 1}};
static const uint8_t PUNCT_LEN[3] = {2, 4, 6};

size_t cpa1_coded_len(size_t nbytes, unsigned rate) {
    size_t n = 2 * (nbytes * 8 + 6), plen = PUNCT_LEN[rate], ones = 0;
    for (size_t i = 0; i < plen; ++i) ones += PUNCT[rate][i];
    size_t full = n / plen, out = full * ones;
    for (size_t i = 0; i < n % plen; ++i) out += PUNCT[rate][i];
    return out;
}

size_t cpa1_conv_encode(const uint8_t* in, size_t nbytes, unsigned rate, uint8_t* bits) {
    unsigned reg = 0;
    size_t steps = nbytes * 8 + 6, k = 0, o = 0;
    const uint8_t* p = PUNCT[rate];
    unsigned plen = PUNCT_LEN[rate];
    for (size_t i = 0; i < steps; ++i) {
        unsigned b = i < nbytes * 8 ? (in[i >> 3] >> (7 - (i & 7))) & 1u : 0;
        reg = (reg >> 1) | (b << 6);
        unsigned A = parity7(reg & 0133), B = parity7(reg & 0171);
        if (p[k % plen]) bits[o++] = (uint8_t)A;
        k++;
        if (p[k % plen]) bits[o++] = (uint8_t)B;
        k++;
    }
    return o;
}

size_t cpa1_encode_section(const uint8_t* in, size_t nbytes, cpa1_prof_t pr, uint8_t* bits) {
    size_t L = cpa1_conv_encode(in, nbytes, pr.rate, bits);
    for (unsigned r = 1; r < pr.rep; ++r) memcpy(bits + r * L, bits, L);
    return L * pr.rep;
}

size_t cpa1_viterbi_work(size_t nbytes) {
    size_t steps = nbytes * 8 + 6;
    return steps * sizeof(uint64_t) + 2 * steps * sizeof(float);
}

static void viterbi(const float* llr_ab, size_t nbits, uint64_t* dec, uint8_t* out) {
    size_t steps = nbits + 6;
    float pm[64], np[64];
    for (int i = 0; i < 64; ++i) pm[i] = -1e30f;
    pm[0] = 0.0f;
    for (size_t t = 0; t < steps; ++t) {
        float la = llr_ab[2 * t], lb = llr_ab[2 * t + 1];
        uint64_t d = 0;
        for (unsigned ns = 0; ns < 64; ++ns) {
            unsigned p0 = (ns & 31) << 1;
            float m0 = pm[p0] + s_vs[0][ns] * la + s_vs[1][ns] * lb;
            float m1 = pm[p0 | 1] + s_vs[2][ns] * la + s_vs[3][ns] * lb;
            if (m1 > m0) { np[ns] = m1; d |= (uint64_t)1 << ns; }
            else np[ns] = m0;
        }
        dec[t] = d;
        memcpy(pm, np, sizeof(pm));
    }
    unsigned s = 0;
    memset(out, 0, (nbits + 7) / 8);
    for (size_t t = steps; t-- > 0;) {
        unsigned bit = s >> 5;
        if (t < nbits && bit) out[t >> 3] |= (uint8_t)(0x80u >> (t & 7));
        s = ((s & 31) << 1) | (unsigned)((dec[t] >> s) & 1u);
    }
}

void cpa1_decode_section(const float* llr, size_t nbytes, cpa1_prof_t pr,
                         uint8_t* out, void* work) {
    tables();
    size_t steps = nbytes * 8 + 6;
    uint64_t* dec = (uint64_t*)work;
    float* full = (float*)(dec + steps);
    size_t L = cpa1_coded_len(nbytes, pr.rate);
    const uint8_t* p = PUNCT[pr.rate];
    unsigned plen = PUNCT_LEN[pr.rate];
    size_t j = 0;
    for (size_t i = 0; i < 2 * steps; ++i) {
        float v = 0.0f;
        if (p[i % plen]) {
            for (unsigned r = 0; r < pr.rep; ++r) v += llr[r * L + j];
            j++;
        }
        full[i] = v;
    }
    viterbi(full, nbytes * 8, dec, out);
}

// ---------------------------------------------------------------- blocks
static void put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void cpa1_burst_header(uint8_t h[CPA1_HDR_LEN], uint8_t flags, uint8_t data_prof,
                       uint8_t ctrl_prof, uint8_t mask_id, uint16_t seq,
                       uint32_t link_id, uint8_t nblk, uint8_t atten) {
    h[0] = CPA1_HDR_MAGIC;
    h[1] = flags;
    h[2] = (uint8_t)((ctrl_prof << 4) | (data_prof & 15));
    h[3] = mask_id;
    put16(h + 4, seq);
    put32(h + 6, link_id);
    h[10] = nblk;
    h[11] = atten;
    h[12] = h[13] = 0;
    put16(h + 14, cpa1_crc16(h, 14));
}

bool cpa1_header_ok(const uint8_t h[CPA1_HDR_LEN]) {
    if (h[0] != CPA1_HDR_MAGIC) return false;
    if (cpa1_crc16(h, 14) != (uint16_t)(h[14] | (h[15] << 8))) return false;
    if ((h[2] & 15) >= CPA1_N_DATA_PROF || (h[2] >> 4) >= CPA1_N_CTRL_PROF) return false;
    return h[10] <= CPA1_MAX_BLOCKS;
}

void cpa1_ctrl_block(const uint8_t ack[CPA1_ACK_LEN], uint8_t out[CPA1_CTRL_CW]) {
    memcpy(out, ack, CPA1_ACK_LEN);
    put32(out + CPA1_ACK_LEN, cpa1_crc32(ack, CPA1_ACK_LEN));
    cpa1_scramble(out, CPA1_CTRL_INFO, CPA1_SEED_CTRL);
    cpa1_rs_encode(out, CPA1_CTRL_INFO, CPA1_CTRL_NSYM_RS, out + CPA1_CTRL_INFO);
}

void cpa1_data_block(uint16_t idx, const uint8_t* payload, size_t len, unsigned pos,
                     uint8_t flags, uint8_t out[CPA1_DATA_CW]) {
    if (len > CPA1_DATA_PAYLOAD) len = CPA1_DATA_PAYLOAD;
    memset(out, 0, CPA1_DATA_CW);
    put16(out, idx);
    out[2] = (uint8_t)len;
    out[3] = flags;
    if (len) memcpy(out + 4, payload, len);
    put32(out + 219, cpa1_crc32(out, 219));
    cpa1_scramble(out, CPA1_DATA_INFO, cpa1_data_seed(pos));
    cpa1_rs_encode(out, CPA1_DATA_INFO, CPA1_DATA_NSYM_RS, out + CPA1_DATA_INFO);
}

bool cpa1_ctrl_unpack(uint8_t cw[CPA1_CTRL_CW], uint8_t ack[CPA1_ACK_LEN]) {
    if (cpa1_rs_decode(cw, CPA1_CTRL_CW, CPA1_CTRL_NSYM_RS) < 0) return false;
    uint8_t info[CPA1_CTRL_INFO];
    memcpy(info, cw, CPA1_CTRL_INFO);
    cpa1_scramble(info, CPA1_CTRL_INFO, CPA1_SEED_CTRL);
    if (cpa1_crc32(info, CPA1_ACK_LEN) != get32(info + CPA1_ACK_LEN)) return false;
    memcpy(ack, info, CPA1_ACK_LEN);
    return true;
}

bool cpa1_data_unpack(uint8_t cw[CPA1_DATA_CW], unsigned pos, uint16_t* idx,
                      uint8_t* flags, uint8_t* payload, size_t* len) {
    if (cpa1_rs_decode(cw, CPA1_DATA_CW, CPA1_DATA_NSYM_RS) < 0) return false;
    uint8_t info[CPA1_DATA_INFO];
    memcpy(info, cw, CPA1_DATA_INFO);
    cpa1_scramble(info, CPA1_DATA_INFO, cpa1_data_seed(pos));
    if (cpa1_crc32(info, 219) != get32(info + 219)) return false;
    if (info[2] < 1 || info[2] > CPA1_DATA_PAYLOAD) return false;
    *idx = (uint16_t)(info[0] | (info[1] << 8));
    *len = info[2];
    *flags = info[3];
    memcpy(payload, info + 4, info[2]);
    return true;
}

size_t cpa1_mask_bins(const uint8_t* mask20, uint16_t* bins) {
    size_t n = 0;
    for (unsigned k = CPA1_BIN_LO; k <= CPA1_BIN_HI; ++k) {
        unsigned d = k - CPA1_BIN_LO;
        if (d % 8 == 0) continue;                      // pilot
        if (mask20 && !((mask20[d / 8] >> (d % 8)) & 1u)) continue;
        bins[n++] = (uint16_t)k;
    }
    return n;
}
