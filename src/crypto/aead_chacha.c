// ChaCha20-Poly1305 (RFC 8439) and HKDF-SHA256 (RFC 5869), see aead_chacha.h.
// Poly1305 is poly1305-donna-32 (public domain), 26-bit limbs, constant time.
#include "aead_chacha.h"
#include "hash.h"
#include "memzero.h"

#include <string.h>

static inline uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }
static inline uint32_t ld32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void st32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

#define QR(a, b, c, d)                       \
    a += b; d ^= a; d = rotl32(d, 16);       \
    c += d; b ^= c; b = rotl32(b, 12);       \
    a += b; d ^= a; d = rotl32(d, 8);        \
    c += d; b ^= c; b = rotl32(b, 7);

static void chacha_block(uint8_t out[64], const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t counter) {
    uint32_t s[16], x[16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (int i = 0; i < 8; ++i) s[4 + i] = ld32(key + 4 * i);
    s[12] = counter;
    s[13] = ld32(nonce); s[14] = ld32(nonce + 4); s[15] = ld32(nonce + 8);
    memcpy(x, s, sizeof x);
    for (int i = 0; i < 10; ++i) {
        QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13])
        QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15])
        QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12])
        QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14])
    }
    for (int i = 0; i < 16; ++i) st32(out + 4 * i, x[i] + s[i]);
    mw_memzero(s, sizeof s);
    mw_memzero(x, sizeof x);
}

void mw_chacha20_ietf(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                      const uint8_t* in, size_t len, uint8_t* out) {
    uint8_t ks[64];
    while (len) {
        chacha_block(ks, key, nonce, counter++);
        const size_t n = len < 64 ? len : 64;
        for (size_t i = 0; i < n; ++i) out[i] = (uint8_t)(in[i] ^ ks[i]);
        in += n; out += n; len -= n;
    }
    mw_memzero(ks, sizeof ks);
}

// ---------------------------------------------------------------- Poly1305
typedef struct {
    uint32_t r[5], h[5], pad[4];
    size_t   leftover;
    uint8_t  buffer[16];
    uint8_t  final;
} poly_t;

static void poly_init(poly_t* st, const uint8_t key[32]) {
    st->r[0] = (ld32(key + 0)) & 0x3ffffff;
    st->r[1] = (ld32(key + 3) >> 2) & 0x3ffff03;
    st->r[2] = (ld32(key + 6) >> 4) & 0x3ffc0ff;
    st->r[3] = (ld32(key + 9) >> 6) & 0x3f03fff;
    st->r[4] = (ld32(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 5; ++i) st->h[i] = 0;
    for (int i = 0; i < 4; ++i) st->pad[i] = ld32(key + 16 + 4 * i);
    st->leftover = 0;
    st->final = 0;
}

static void poly_blocks(poly_t* st, const uint8_t* m, size_t bytes) {
    const uint32_t hibit = st->final ? 0 : (1u << 24);
    const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    while (bytes >= 16) {
        h0 += (ld32(m + 0)) & 0x3ffffff;
        h1 += (ld32(m + 3) >> 2) & 0x3ffffff;
        h2 += (ld32(m + 6) >> 4) & 0x3ffffff;
        h3 += (ld32(m + 9) >> 6) & 0x3ffffff;
        h4 += (ld32(m + 12) >> 8) | hibit;
        const uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
                            (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
                      (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
                      (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
                      (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
                      (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        uint32_t c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;
        m += 16; bytes -= 16;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly_update(poly_t* st, const uint8_t* m, size_t bytes) {
    if (st->leftover) {
        size_t want = 16 - st->leftover;
        if (want > bytes) want = bytes;
        memcpy(st->buffer + st->leftover, m, want);
        bytes -= want; m += want; st->leftover += want;
        if (st->leftover < 16) return;
        poly_blocks(st, st->buffer, 16);
        st->leftover = 0;
    }
    if (bytes >= 16) {
        const size_t want = bytes & ~(size_t)15;
        poly_blocks(st, m, want);
        m += want; bytes -= want;
    }
    if (bytes) {
        memcpy(st->buffer + st->leftover, m, bytes);
        st->leftover += bytes;
    }
}

static void poly_finish(poly_t* st, uint8_t mac[16]) {
    if (st->leftover) {
        size_t i = st->leftover;
        st->buffer[i++] = 1;
        for (; i < 16; ++i) st->buffer[i] = 0;
        st->final = 1;
        poly_blocks(st, st->buffer, 16);
    }
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1u << 26);
    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);
    uint64_t f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;
    st32(mac + 0, h0); st32(mac + 4, h1); st32(mac + 8, h2); st32(mac + 12, h3);
    mw_memzero(st, sizeof(*st));
}

void mw_poly1305(uint8_t tag[16], const uint8_t* msg, size_t len, const uint8_t key[32]) {
    poly_t st;
    poly_init(&st, key);
    poly_update(&st, msg, len);
    poly_finish(&st, tag);
}

static void aead_tag(uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t* aad, size_t aad_len, const uint8_t* ct, size_t len) {
    uint8_t otk[64];
    static const uint8_t zero[16] = { 0 };
    chacha_block(otk, key, nonce, 0);
    poly_t st;
    poly_init(&st, otk);
    poly_update(&st, aad, aad_len);
    if (aad_len % 16) poly_update(&st, zero, 16 - aad_len % 16);
    poly_update(&st, ct, len);
    if (len % 16) poly_update(&st, zero, 16 - len % 16);
    uint8_t lens[16];
    const uint64_t a = aad_len, c = len;
    for (int i = 0; i < 8; ++i) { lens[i] = (uint8_t)(a >> (8 * i)); lens[8 + i] = (uint8_t)(c >> (8 * i)); }
    poly_update(&st, lens, 16);
    poly_finish(&st, tag);
    mw_memzero(otk, sizeof otk);
}

void mw_aead_chacha_seal(const uint8_t key[MW_AEAD_KEY_LEN],
                         const uint8_t nonce[MW_AEAD_NONCE_LEN],
                         const uint8_t* aad, size_t aad_len,
                         const uint8_t* pt, size_t len, uint8_t* ct) {
    mw_chacha20_ietf(key, nonce, 1, pt, len, ct);
    aead_tag(ct + len, key, nonce, aad, aad_len, ct, len);
}

int mw_aead_chacha_open(const uint8_t key[MW_AEAD_KEY_LEN],
                        const uint8_t nonce[MW_AEAD_NONCE_LEN],
                        const uint8_t* aad, size_t aad_len,
                        const uint8_t* ct, size_t ct_len, uint8_t* pt) {
    if (ct_len < MW_AEAD_TAG_LEN) return -1;
    const size_t len = ct_len - MW_AEAD_TAG_LEN;
    uint8_t tag[16];
    aead_tag(tag, key, nonce, aad, aad_len, ct, len);
    const int ok = mw_ct_equal(tag, ct + len, 16);
    mw_memzero(tag, sizeof tag);
    if (!ok) {
        if (pt != ct) memset(pt, 0, len);
        return -1;
    }
    mw_chacha20_ietf(key, nonce, 1, ct, len, pt);
    return 0;
}

// ---------------------------------------------------------------- HKDF
void mw_hkdf_extract(uint8_t prk[32], const uint8_t* salt, size_t salt_len,
                     const uint8_t* ikm, size_t ikm_len) {
    mw_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

void mw_hkdf_expand(uint8_t* out, size_t out_len, const uint8_t prk[32],
                    const uint8_t* info, size_t info_len) {
    uint8_t t[32], buf[32 + 64 + 1];
    size_t tlen = 0, done = 0;
    uint8_t i = 1;
    while (done < out_len && info_len <= 64) {
        memcpy(buf, t, tlen);
        memcpy(buf + tlen, info, info_len);
        buf[tlen + info_len] = i++;
        mw_hmac_sha256(prk, 32, buf, tlen + info_len + 1, t);
        tlen = 32;
        const size_t n = (out_len - done) < 32 ? (out_len - done) : 32;
        memcpy(out + done, t, n);
        done += n;
    }
    mw_memzero(t, sizeof t);
    mw_memzero(buf, sizeof buf);
}
