// X25519, RFC 7748 - see x25519.h. Field arithmetic in 16 limbs of 16 bits
// held in int64_t (TweetNaCl, public domain), constant time.
#include "x25519.h"
#include "memzero.h"

#include <string.h>

typedef int64_t gf[16];

static const gf k121665 = { 0xDB41, 1 };

static void car25519(gf o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (int64_t)1 << 16;
        const int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * ((int64_t)1 << 16);
    }
}

static void sel25519(gf p, gf q, int b) {
    const int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; ++i) {
        const int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t* o, const gf n) {
    gf m, t;
    memcpy(t, n, sizeof(gf));
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        const int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
    mw_memzero(m, sizeof m);
    mw_memzero(t, sizeof t);
}

static void unpack25519(gf o, const uint8_t* n) {
    for (int i = 0; i < 16; ++i) o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i]; }
static void Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i]; }

static void M(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; ++i) t[i] = 0;
    for (int i = 0; i < 16; ++i)
        for (int j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void S(gf o, const gf a) { M(o, a, a); }

static void inv25519(gf o, const gf i) {
    gf c;
    memcpy(c, i, sizeof(gf));
    for (int a = 253; a >= 0; --a) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);     // public exponent p-2: not secret
    }
    memcpy(o, c, sizeof(gf));
}

void mw_x25519(uint8_t out[MW_X25519_LEN], const uint8_t scalar[MW_X25519_LEN],
               const uint8_t point[MW_X25519_LEN]) {
    uint8_t z[32];
    int64_t x[80];
    gf a, b, c, d, e, f;
    memcpy(z, scalar, 32);
    z[31] = (uint8_t)((z[31] & 127) | 64);
    z[0] &= 248;
    unpack25519(x, point);
    for (int i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (int i = 254; i >= 0; --i) {
        const int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, k121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    for (int i = 0; i < 16; ++i) {
        x[i + 16] = a[i];
        x[i + 32] = c[i];
        x[i + 48] = b[i];
        x[i + 64] = d[i];
    }
    inv25519(x + 32, x + 32);
    M(x + 16, x + 16, x + 32);
    pack25519(out, x + 16);
    mw_memzero(z, sizeof z);
    mw_memzero(x, sizeof x);
    mw_memzero(a, sizeof a); mw_memzero(b, sizeof b); mw_memzero(c, sizeof c);
    mw_memzero(d, sizeof d); mw_memzero(e, sizeof e); mw_memzero(f, sizeof f);
}

void mw_x25519_base(uint8_t out[MW_X25519_LEN], const uint8_t scalar[MW_X25519_LEN]) {
    static const uint8_t nine[32] = { 9 };
    mw_x25519(out, scalar, nine);
}

// ---------------------------------------------------------------------------
// 0.3.40: Elligator 2 for Curve25519 (RFC 9380 section 6.7.1), u-coordinate
// only, constant time. r: 32 bytes little-endian, bit 255 ignored, any value
// mod p. out: the u-coordinate of a point of the curve (not of the twist):
//   x1 = -J / (1 + 2 r^2)                       (1 + 2 r^2 != 0: -1/2 is not a square)
//   u  = x1             if x1^3 + J x1^2 + x1 is a square
//        -x1 - J        otherwise
void mw_x25519_map(uint8_t out[MW_X25519_LEN], const uint8_t r[MW_X25519_LEN]) {
    static const gf one = { 1 };
    static const gf J = { 0x6D06, 0x0007 };            // 486662 = 0x76D06
    gf u, t, x1, x2, gx, c;
    uint8_t rb[32], cb[32];
    memcpy(rb, r, 32);
    rb[31] &= 0x7f;
    unpack25519(u, rb);
    S(t, u);
    A(t, t, t);
    A(t, t, one);                                      // t = 1 + 2 r^2
    inv25519(t, t);
    M(x1, J, t);
    for (int i = 0; i < 16; ++i) x1[i] = -x1[i];       // x1 = -J / t
    A(t, x1, J);
    M(t, t, x1);
    A(t, t, one);
    M(gx, t, x1);                                      // gx = x1 (x1 (x1 + J) + 1)
    // Legendre symbol: c = gx^((p-1)/2), (p-1)/2 = 2^254 - 10: every bit of
    // 253..0 set except bits 3 and 0 (public exponent).
    memcpy(c, gx, sizeof(gf));
    for (int a = 252; a >= 0; --a) {
        S(c, c);
        if (a != 3 && a != 0) M(c, c, gx);
    }
    pack25519(cb, c);
    uint8_t diff = (uint8_t)(cb[0] ^ 1);
    for (int i = 1; i < 32; ++i) diff |= cb[i];
    const int square = (int)(1 & ((diff - 1) >> 8));   // 1 when c == 1
    for (int i = 0; i < 16; ++i) x2[i] = -x1[i] - J[i];
    sel25519(x1, x2, 1 - square);                       // x1 := x2 when not a square
    pack25519(out, x1);
    mw_memzero(u, sizeof u); mw_memzero(t, sizeof t); mw_memzero(x1, sizeof x1);
    mw_memzero(x2, sizeof x2); mw_memzero(gx, sizeof gx); mw_memzero(c, sizeof c);
    mw_memzero(rb, sizeof rb); mw_memzero(cb, sizeof cb);
}
