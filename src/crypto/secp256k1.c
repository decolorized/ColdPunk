// Minimal secp256k1 for BIP-32 (see secp256k1.h).
//
// Field elements: 8 x 32-bit limbs, little-endian, always fully reduced
// (< p). p = 2^256 - c with c = 2^32 + 977, so 2^256 == c (mod p).
//
// Scalar multiplication k*G is a fixed 256-step double-and-add-always with a
// masked select, starting from G instead of the point at infinity:
//     R = G; for each bit of k (top first): R = 2R; T = R + G; R = bit ? T : R
// gives (2^256 + k)*G, and one more addition of -(2^256*G) leaves k*G. No
// branch and no memory access depends on the bits of k, and the point at
// infinity never appears (the intermediate multiples are never +-1 mod n
// except for a negligible set of k; the final result is checked).
#include "secp256k1.h"

#include <string.h>

#include "memzero.h"

typedef struct { uint32_t v[8]; } fe;
typedef struct { fe x, y, z; } jpt;    // Jacobian
typedef struct { fe x, y; } apt;       // affine

static const fe FE_P = {{ 0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                          0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu }};
static const uint32_t N_LE[8] = { 0xD0364141u, 0xBFD25E8Cu, 0xAF48A03Bu, 0xBAAEDCE6u,
                                  0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
static const apt G = {
    {{ 0x16F81798u, 0x59F2815Bu, 0x2DCE28D9u, 0x029BFCDBu,
       0xCE870B07u, 0x55A06295u, 0xF9DCBBACu, 0x79BE667Eu }},
    {{ 0xFB10D4B8u, 0x9C47D08Fu, 0xA6855419u, 0xFD17B448u,
       0x0E1108A8u, 0x5DA4FBFCu, 0x26A3C465u, 0x483ADA77u }}
};

// ------------------------------------------------------------ 256-bit helpers
static void be_to_le(uint32_t out[8], const uint8_t in[32]) {
    for (int i = 0; i < 8; i++) {
        const uint8_t* b = in + 28 - 4 * i;
        out[i] = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                 ((uint32_t)b[2] << 8) | (uint32_t)b[3];
    }
}

static void le_to_be(uint8_t out[32], const uint32_t in[8]) {
    for (int i = 0; i < 8; i++) {
        uint8_t* b = out + 28 - 4 * i;
        b[0] = (uint8_t)(in[i] >> 24); b[1] = (uint8_t)(in[i] >> 16);
        b[2] = (uint8_t)(in[i] >> 8);  b[3] = (uint8_t)in[i];
    }
}

// r = a - b, returns the borrow (0/1).
static uint32_t sub256(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t br = 0;
    for (int i = 0; i < 8; i++) {
        const uint64_t d = (uint64_t)a[i] - b[i] - br;
        r[i] = (uint32_t)d;
        br = (d >> 63) & 1u;
    }
    return (uint32_t)br;
}

// r = a + b, returns the carry (0/1).
static uint32_t add256(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (uint64_t)a[i] + b[i];
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}

// r = mask ? a : r, mask all-ones or zero.
static void cmov256(uint32_t r[8], const uint32_t a[8], uint32_t mask) {
    for (int i = 0; i < 8; i++) r[i] = (r[i] & ~mask) | (a[i] & mask);
}

static int is_zero256(const uint32_t a[8]) {
    uint32_t x = 0;
    for (int i = 0; i < 8; i++) x |= a[i];
    return x == 0;
}

// ------------------------------------------------------------------ field
// a in [0, 2^256) -> a mod p (one conditional subtraction suffices).
static void fe_norm(fe* a) {
    uint32_t t[8];
    const uint32_t br = sub256(t, a->v, FE_P.v);
    cmov256(a->v, t, br - 1u);          // no borrow -> a >= p -> take a - p
}

static void fe_add(fe* r, const fe* a, const fe* b) {
    const uint32_t carry = add256(r->v, a->v, b->v);
    // a + b < 2p < 2^257: on carry the true value is r + 2^256 == r + c.
    uint64_t c = (uint64_t)r->v[0] + (carry ? 977u : 0u);
    r->v[0] = (uint32_t)c; c >>= 32;
    c += (uint64_t)r->v[1] + carry;
    r->v[1] = (uint32_t)c; c >>= 32;
    for (int i = 2; i < 8; i++) { c += r->v[i]; r->v[i] = (uint32_t)c; c >>= 32; }
    fe_norm(r);
}

static void fe_sub(fe* r, const fe* a, const fe* b) {
    const uint32_t br = sub256(r->v, a->v, b->v);
    uint32_t t[8];
    (void)add256(t, r->v, FE_P.v);      // r + p (mod 2^256) when a < b
    cmov256(r->v, t, 0u - br);
}

static void fe_mul(fe* r, const fe* a, const fe* b) {
    uint32_t t[16];
    memset(t, 0, sizeof(t));
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 8; j++) {
            c += (uint64_t)a->v[i] * b->v[j] + t[i + j];
            t[i + j] = (uint32_t)c;
            c >>= 32;
        }
        t[i + 8] = (uint32_t)c;
    }
    // t = L + H*2^256 == L + H*977 + H*2^32 (mod p)
    uint32_t m[8];
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (uint64_t)t[i] + (uint64_t)t[8 + i] * 977u;
        if (i > 0) c += t[8 + i - 1];
        m[i] = (uint32_t)c;
        c >>= 32;
    }
    c += t[15];                         // the H*2^32 limb past the top
    const uint64_t hi = c;              // < 2^34
    c = (uint64_t)m[0] + hi * 977u;
    m[0] = (uint32_t)c; c >>= 32;
    c += (uint64_t)m[1] + hi;
    m[1] = (uint32_t)c; c >>= 32;
    for (int i = 2; i < 8; i++) { c += m[i]; m[i] = (uint32_t)c; c >>= 32; }
    if (c) {                            // one more 2^256 == c fold; m is tiny now
        uint64_t d = (uint64_t)m[0] + 977u;
        m[0] = (uint32_t)d; d >>= 32;
        d += (uint64_t)m[1] + 1u;
        m[1] = (uint32_t)d; d >>= 32;
        for (int i = 2; i < 8 && d; i++) { d += m[i]; m[i] = (uint32_t)d; d >>= 32; }
    }
    memcpy(r->v, m, sizeof(m));
    fe_norm(r);
    mw_memzero(t, sizeof(t));
    mw_memzero(m, sizeof(m));
}

static void fe_sqr(fe* r, const fe* a) { fe_mul(r, a, a); }

// a^(p-2). The exponent is public, so the plain square-and-multiply is fine.
static void fe_inv(fe* r, const fe* a) {
    uint32_t e[8];
    memcpy(e, FE_P.v, sizeof(e));
    e[0] -= 2u;                         // p's low limb is 0xFFFFFC2F, no borrow
    fe x;
    memset(&x, 0, sizeof(x));
    x.v[0] = 1;
    for (int i = 255; i >= 0; i--) {
        fe_sqr(&x, &x);
        if ((e[i >> 5] >> (i & 31)) & 1u) fe_mul(&x, &x, a);
    }
    *r = x;
    mw_memzero(&x, sizeof(x));
}

// ------------------------------------------------------------------ points
static void pt_dbl(jpt* r, const jpt* p) {
    fe A, B, C, D, E, F, t;
    fe_sqr(&A, &p->x);
    fe_sqr(&B, &p->y);
    fe_sqr(&C, &B);
    fe_add(&t, &p->x, &B);
    fe_sqr(&t, &t);
    fe_sub(&t, &t, &A);
    fe_sub(&t, &t, &C);
    fe_add(&D, &t, &t);                 // D = 2((X+B)^2 - A - C)
    fe_add(&E, &A, &A);
    fe_add(&E, &E, &A);                 // E = 3A
    fe_sqr(&F, &E);
    fe z3;
    fe_mul(&z3, &p->y, &p->z);
    fe_add(&z3, &z3, &z3);              // Z3 = 2YZ
    fe x3;
    fe_sub(&x3, &F, &D);
    fe_sub(&x3, &x3, &D);               // X3 = F - 2D
    fe y3;
    fe_sub(&t, &D, &x3);
    fe_mul(&y3, &E, &t);
    fe_add(&C, &C, &C);
    fe_add(&C, &C, &C);
    fe_add(&C, &C, &C);                 // 8C
    fe_sub(&y3, &y3, &C);
    r->x = x3; r->y = y3; r->z = z3;
    mw_memzero(&A, sizeof(A)); mw_memzero(&B, sizeof(B)); mw_memzero(&C, sizeof(C));
    mw_memzero(&D, sizeof(D)); mw_memzero(&E, sizeof(E)); mw_memzero(&F, sizeof(F));
    mw_memzero(&t, sizeof(t));
}

// r = p + q (q affine), madd-2007-bl. Undefined when p == +-q (H == 0).
static void pt_madd(jpt* r, const jpt* p, const apt* q) {
    fe z1z1, u2, s2, h, hh, i, j, rr, v, t;
    fe_sqr(&z1z1, &p->z);
    fe_mul(&u2, &q->x, &z1z1);
    fe_mul(&s2, &q->y, &p->z);
    fe_mul(&s2, &s2, &z1z1);
    fe_sub(&h, &u2, &p->x);
    fe_sqr(&hh, &h);
    fe_add(&i, &hh, &hh);
    fe_add(&i, &i, &i);                 // I = 4HH
    fe_mul(&j, &h, &i);
    fe_sub(&rr, &s2, &p->y);
    fe_add(&rr, &rr, &rr);              // r = 2(S2 - Y1)
    fe_mul(&v, &p->x, &i);
    fe x3, y3, z3;
    fe_sqr(&x3, &rr);
    fe_sub(&x3, &x3, &j);
    fe_sub(&x3, &x3, &v);
    fe_sub(&x3, &x3, &v);               // X3 = r^2 - J - 2V
    fe_sub(&t, &v, &x3);
    fe_mul(&y3, &rr, &t);
    fe_mul(&t, &p->y, &j);
    fe_add(&t, &t, &t);
    fe_sub(&y3, &y3, &t);               // Y3 = r(V - X3) - 2 Y1 J
    fe_add(&z3, &p->z, &h);
    fe_sqr(&z3, &z3);
    fe_sub(&z3, &z3, &z1z1);
    fe_sub(&z3, &z3, &hh);              // Z3 = (Z1 + H)^2 - Z1Z1 - HH
    r->x = x3; r->y = y3; r->z = z3;
    mw_memzero(&z1z1, sizeof(fe)); mw_memzero(&u2, sizeof(fe)); mw_memzero(&s2, sizeof(fe));
    mw_memzero(&h, sizeof(fe)); mw_memzero(&hh, sizeof(fe)); mw_memzero(&i, sizeof(fe));
    mw_memzero(&j, sizeof(fe)); mw_memzero(&rr, sizeof(fe)); mw_memzero(&v, sizeof(fe));
    mw_memzero(&t, sizeof(fe));
}

static int pt_to_affine(apt* r, const jpt* p) {
    if (is_zero256(p->z.v)) return -1;  // point at infinity
    fe zi, zi2, zi3;
    fe_inv(&zi, &p->z);
    fe_sqr(&zi2, &zi);
    fe_mul(&zi3, &zi2, &zi);
    fe_mul(&r->x, &p->x, &zi2);
    fe_mul(&r->y, &p->y, &zi3);
    mw_memzero(&zi, sizeof(fe)); mw_memzero(&zi2, sizeof(fe)); mw_memzero(&zi3, sizeof(fe));
    return 0;
}

// -(2^256 * G), computed once (public constant).
static int neg_g256(apt* out) {
    static apt cache;
    static int ready = 0;
    if (!ready) {
        jpt r;
        r.x = G.x; r.y = G.y;
        memset(&r.z, 0, sizeof(r.z));
        r.z.v[0] = 1;
        for (int i = 0; i < 256; i++) pt_dbl(&r, &r);
        apt a;
        if (pt_to_affine(&a, &r) != 0) return -1;
        fe zero;
        memset(&zero, 0, sizeof(zero));
        fe_sub(&a.y, &zero, &a.y);
        cache = a;
        ready = 1;
    }
    *out = cache;
    return 0;
}

// ------------------------------------------------------------------ API
int mw_secp256k1_seckey_ok(const uint8_t k[32]) {
    uint32_t a[8], t[8];
    be_to_le(a, k);
    const int below_n = sub256(t, a, N_LE) == 1u;
    const int nonzero = !is_zero256(a);
    mw_memzero(a, sizeof(a));
    mw_memzero(t, sizeof(t));
    return below_n && nonzero;
}

int mw_secp256k1_pubkey(const uint8_t k[32], uint8_t out[33]) {
    if (!mw_secp256k1_seckey_ok(k)) return -1;
    apt ng;
    if (neg_g256(&ng) != 0) return -1;

    uint32_t s[8];
    be_to_le(s, k);
    jpt r, t;
    r.x = G.x; r.y = G.y;
    memset(&r.z, 0, sizeof(r.z));
    r.z.v[0] = 1;
    for (int i = 255; i >= 0; i--) {
        pt_dbl(&r, &r);
        pt_madd(&t, &r, &G);
        const uint32_t mask = 0u - ((s[i >> 5] >> (i & 31)) & 1u);
        cmov256(r.x.v, t.x.v, mask);
        cmov256(r.y.v, t.y.v, mask);
        cmov256(r.z.v, t.z.v, mask);
    }
    pt_madd(&r, &r, &ng);               // (2^256 + k)G - 2^256 G
    apt a;
    const int rc = pt_to_affine(&a, &r);
    if (rc == 0) {
        out[0] = (uint8_t)(0x02u | (a.y.v[0] & 1u));
        le_to_be(out + 1, a.x.v);
    }
    mw_memzero(s, sizeof(s));
    mw_memzero(&r, sizeof(r));
    mw_memzero(&t, sizeof(t));
    mw_memzero(&a, sizeof(a));
    return rc;
}

int mw_secp256k1_seckey_tweak_add(uint8_t k[32], const uint8_t t[32]) {
    uint32_t a[8], b[8], s[8], d[8];
    int rc = -1;
    be_to_le(a, k);
    be_to_le(b, t);
    if (sub256(d, b, N_LE) == 1u) {     // t < n
        const uint32_t carry = add256(s, a, b);
        const uint32_t br = sub256(d, s, N_LE);
        // s >= n (or carried past 2^256) -> s - n
        cmov256(s, d, 0u - (uint32_t)(carry | (br ^ 1u)));
        if (!is_zero256(s)) {
            le_to_be(k, s);
            rc = 0;
        }
    }
    mw_memzero(a, sizeof(a)); mw_memzero(b, sizeof(b));
    mw_memzero(s, sizeof(s)); mw_memzero(d, sizeof(d));
    return rc;
}
