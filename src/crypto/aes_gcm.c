// Portable AES-256-GCM.  See aes_gcm.h for the design notes.
//
// References:
//   FIPS-197  (AES)
//   NIST SP 800-38D (GCM/GMAC)
//   McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)" - the source
//   of the classic test cases 13..18 used by the unit tests.

#include "aes_gcm.h"
#include "memzero.h"
#include "../hal/secure_mem.h"

#include <string.h>

// On the device the mbedTLS GCM of ESP-IDF is used: its AES runs on the
// ESP32-S3 AES peripheral, tens of times faster than the table-free AES
// below (the key image container, 64 KiB and up, is sealed and opened as a
// whole). It is compared with the portable code at its first use; if the
// two ever disagree, the portable code is used from then on.
#if defined(ARDUINO) && !defined(MW_HOST_BUILD) && !defined(MW_AES_GCM_PORTABLE_ONLY)
#  ifndef MW_AES_GCM_USE_MBEDTLS
#    define MW_AES_GCM_USE_MBEDTLS 1
#  endif
#endif
#if defined(MW_AES_GCM_USE_MBEDTLS)
#include "mbedtls/gcm.h"
#include "esp_heap_caps.h"
// 0.3.39: the AES peripheral moves the data by DMA through internal RAM. With
// Bluetooth on, internal RAM ran down to 16 KB free (8 KB largest block) and
// the hardware GCM failed while sealing the key image cache ("flash error",
// emergency mode). Below this much DMA-capable internal RAM the portable
// code is used; it gives the same bytes (checked at the first use).
#  ifndef MW_AES_HW_MIN_BLOCK
#    define MW_AES_HW_MIN_BLOCK (16u * 1024u)
#  endif
// 0.3.76: nor once Bluetooth was on (mw_aes_gcm_hw_pause(); 0.3.78: until the
// next start, not only while the radio runs), nor after a
// fault of the peripheral (until the next start). Seen on a board with
// Bluetooth on: an update that failed with 8 KB blocks free (2026-12-13), the
// key image container read back as garbage with 17 KB free (ki 1009), and a
// save of the paired PCs that never came back (2026-12-31). The driver waits
// for a short operation in a loop without a limit, and the GCM tag covers
// the ciphertext only, so neither shows up as an error. Why the peripheral
// does this is not known; without it there is nothing to go wrong.
static volatile int s_hw_paused, s_hw_fault, s_hw_used;
static int hw_room(void)
{
    return !s_hw_paused && !s_hw_fault && heap_caps_get_largest_free_block(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL) >=
           MW_AES_HW_MIN_BLOCK;
}
#endif

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic - branch-free, table-free
// ---------------------------------------------------------------------------

// Multiply in GF(2^8) modulo the AES polynomial x^8 + x^4 + x^3 + x + 1.
// Every step is a mask/shift; no data-dependent branch, no memory lookup.
static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t bit  = (uint8_t)(b & 1u);
        uint8_t bmsk = (uint8_t)(0u - (unsigned)bit);      // 0x00 or 0xff
        r ^= (uint8_t)(bmsk & a);

        uint8_t hi   = (uint8_t)((a >> 7) & 1u);
        uint8_t hmsk = (uint8_t)(0u - (unsigned)hi);
        a = (uint8_t)(a << 1);
        a ^= (uint8_t)(hmsk & 0x1bu);

        b = (uint8_t)(b >> 1);
    }
    return r;
}

// a^254 == a^-1 in GF(2^8) (and 0 -> 0, exactly what AES wants).
// Addition chain: 2,3,6,12,15,30,60,63,126,127,254.
static uint8_t gf_inv(uint8_t a)
{
    uint8_t x2   = gf_mul(a, a);
    uint8_t x3   = gf_mul(x2, a);
    uint8_t x6   = gf_mul(x3, x3);
    uint8_t x12  = gf_mul(x6, x6);
    uint8_t x15  = gf_mul(x12, x3);
    uint8_t x30  = gf_mul(x15, x15);
    uint8_t x60  = gf_mul(x30, x30);
    uint8_t x63  = gf_mul(x60, x3);
    uint8_t x126 = gf_mul(x63, x63);
    uint8_t x127 = gf_mul(x126, a);
    return gf_mul(x127, x127);   // x254
}

static uint8_t rotl8(uint8_t x, int n)
{
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

// The AES S-box: multiplicative inverse followed by the FIPS-197 affine map.
static uint8_t aes_sbox(uint8_t a)
{
    uint8_t b = gf_inv(a);
    return (uint8_t)(b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63u);
}

// ---------------------------------------------------------------------------
// AES-256 key schedule and block encryption
// ---------------------------------------------------------------------------

#define AES256_NK 8
#define AES256_NR 14
#define AES256_RK_WORDS (4 * (AES256_NR + 1))   // 60

typedef struct {
    uint8_t rk[AES256_RK_WORDS][4];
} aes256_ks_t;

// Rcon[i] for i = 1..7 (AES-256 only ever needs seven round constants).
static const uint8_t kRcon[8] = { 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40 };

static void aes256_key_expand(aes256_ks_t* ks, const uint8_t key[32])
{
    int i;
    for (i = 0; i < AES256_NK; i++) {
        ks->rk[i][0] = key[4 * i + 0];
        ks->rk[i][1] = key[4 * i + 1];
        ks->rk[i][2] = key[4 * i + 2];
        ks->rk[i][3] = key[4 * i + 3];
    }
    for (; i < AES256_RK_WORDS; i++) {
        uint8_t t[4];
        t[0] = ks->rk[i - 1][0];
        t[1] = ks->rk[i - 1][1];
        t[2] = ks->rk[i - 1][2];
        t[3] = ks->rk[i - 1][3];

        // The two branches below depend only on `i`, never on key material.
        if ((i % AES256_NK) == 0) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(aes_sbox(t[1]) ^ kRcon[i / AES256_NK]);
            t[1] = aes_sbox(t[2]);
            t[2] = aes_sbox(t[3]);
            t[3] = aes_sbox(tmp);
        } else if ((i % AES256_NK) == 4) {
            t[0] = aes_sbox(t[0]);
            t[1] = aes_sbox(t[1]);
            t[2] = aes_sbox(t[2]);
            t[3] = aes_sbox(t[3]);
        }
        ks->rk[i][0] = (uint8_t)(ks->rk[i - AES256_NK][0] ^ t[0]);
        ks->rk[i][1] = (uint8_t)(ks->rk[i - AES256_NK][1] ^ t[1]);
        ks->rk[i][2] = (uint8_t)(ks->rk[i - AES256_NK][2] ^ t[2]);
        ks->rk[i][3] = (uint8_t)(ks->rk[i - AES256_NK][3] ^ t[3]);
    }
}

// state[i] holds row (i % 4), column (i / 4) - the FIPS-197 column-major order.
static void add_round_key(uint8_t st[16], const aes256_ks_t* ks, int round)
{
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++)
            st[4 * c + r] ^= ks->rk[4 * round + c][r];
}

static void sub_bytes(uint8_t st[16])
{
    for (int i = 0; i < 16; i++) st[i] = aes_sbox(st[i]);
}

static void shift_rows(uint8_t st[16])
{
    uint8_t t[16];
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            t[4 * c + r] = st[4 * ((c + r) & 3) + r];
    memcpy(st, t, 16);
}

static void mix_columns(uint8_t st[16])
{
    for (int c = 0; c < 4; c++) {
        uint8_t a0 = st[4 * c + 0], a1 = st[4 * c + 1];
        uint8_t a2 = st[4 * c + 2], a3 = st[4 * c + 3];
        st[4 * c + 0] = (uint8_t)(gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3);
        st[4 * c + 1] = (uint8_t)(a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3);
        st[4 * c + 2] = (uint8_t)(a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3));
        st[4 * c + 3] = (uint8_t)(gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2));
    }
}

static void aes256_encrypt_ks(const aes256_ks_t* ks, const uint8_t in[16], uint8_t out[16])
{
    uint8_t st[16];
    memcpy(st, in, 16);
    add_round_key(st, ks, 0);
    for (int round = 1; round < AES256_NR; round++) {
        sub_bytes(st);
        shift_rows(st);
        mix_columns(st);
        add_round_key(st, ks, round);
    }
    sub_bytes(st);
    shift_rows(st);
    add_round_key(st, ks, AES256_NR);
    memcpy(out, st, 16);
    mw_memzero(st, sizeof st);
}

void mw_aes256_encrypt_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16])
{
    aes256_ks_t ks;
    aes256_key_expand(&ks, key);
    aes256_encrypt_ks(&ks, in, out);
    mw_memzero(&ks, sizeof ks);
}

// ---------------------------------------------------------------------------
// 0.3.76: bitsliced AES-256, two blocks at a time
// ---------------------------------------------------------------------------
// The byte-wise code above takes about 0.2 s per 4 KiB on the ESP32-S3; the
// key image container (64 KiB and up, read and written) is encrypted in
// software while Bluetooth is on. Bit slicing keeps it free of tables and of
// data-dependent branches: only AND, XOR and shifts. The S-box is the
// Boyar-Peralta circuit; the layout is that of "aes_ct" in BearSSL (MIT).
typedef struct {
    uint32_t sk[8 * (AES256_NR + 1)];
} aesbs_t;

static void bs_ortho(uint32_t* q)
{
#define BS_SWAP(cl, ch, s, x, y) do { \
        const uint32_t a_ = (x), b_ = (y); \
        (x) = (a_ & (uint32_t)(cl)) | ((b_ & (uint32_t)(cl)) << (s)); \
        (y) = ((a_ & (uint32_t)(ch)) >> (s)) | (b_ & (uint32_t)(ch)); \
    } while (0)
    for (int i = 0; i < 8; i += 2) BS_SWAP(0x55555555, 0xAAAAAAAA, 1, q[i], q[i + 1]);
    for (int i = 0; i < 8; i += 4) {
        BS_SWAP(0x33333333, 0xCCCCCCCC, 2, q[i], q[i + 2]);
        BS_SWAP(0x33333333, 0xCCCCCCCC, 2, q[i + 1], q[i + 3]);
    }
    for (int i = 0; i < 4; i++) BS_SWAP(0x0F0F0F0F, 0xF0F0F0F0, 4, q[i], q[i + 4]);
#undef BS_SWAP
}

static void bs_sbox(uint32_t* q)
{
    const uint32_t x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4];
    const uint32_t x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];
    // Top linear transformation.
    const uint32_t y14 = x3 ^ x5, y13 = x0 ^ x6, y9 = x0 ^ x3, y8 = x0 ^ x5;
    const uint32_t t0 = x1 ^ x2, y1 = t0 ^ x7, y4 = y1 ^ x3, y12 = y13 ^ y14;
    const uint32_t y2 = y1 ^ x0, y5 = y1 ^ x6, y3 = y5 ^ y8, t1 = x4 ^ y12;
    const uint32_t y15 = t1 ^ x5, y20 = t1 ^ x1, y6 = y15 ^ x7, y10 = y15 ^ t0;
    const uint32_t y11 = y20 ^ y9, y7 = x7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8;
    const uint32_t y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = x0 ^ y16;
    // Non-linear section.
    const uint32_t t2 = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2, t5 = y4 & x7;
    const uint32_t t6 = t5 ^ t2, t7 = y13 & y16, t8 = y5 & y1, t9 = t8 ^ t7;
    const uint32_t t10 = y2 & y7, t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17;
    const uint32_t t14 = t13 ^ t12, t15 = y8 & y10, t16 = t15 ^ t12, t17 = t4 ^ t14;
    const uint32_t t18 = t6 ^ t16, t19 = t9 ^ t14, t20 = t11 ^ t16, t21 = t17 ^ y20;
    const uint32_t t22 = t18 ^ y19, t23 = t19 ^ y21, t24 = t20 ^ y18;
    const uint32_t t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26, t28 = t25 & t27;
    const uint32_t t29 = t28 ^ t22, t30 = t23 ^ t24, t31 = t22 ^ t26, t32 = t31 & t30;
    const uint32_t t33 = t32 ^ t24, t34 = t23 ^ t33, t35 = t27 ^ t33, t36 = t24 & t35;
    const uint32_t t37 = t36 ^ t34, t38 = t27 ^ t36, t39 = t29 & t38, t40 = t25 ^ t39;
    const uint32_t t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40, t44 = t33 ^ t37;
    const uint32_t t45 = t42 ^ t41;
    const uint32_t z0 = t44 & y15, z1 = t37 & y6, z2 = t33 & x7, z3 = t43 & y16;
    const uint32_t z4 = t40 & y1, z5 = t29 & y7, z6 = t42 & y11, z7 = t45 & y17;
    const uint32_t z8 = t41 & y10, z9 = t44 & y12, z10 = t37 & y3, z11 = t33 & y4;
    const uint32_t z12 = t43 & y13, z13 = t40 & y5, z14 = t29 & y2, z15 = t42 & y9;
    const uint32_t z16 = t45 & y14, z17 = t41 & y8;
    // Bottom linear transformation.
    const uint32_t t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13, t49 = z9 ^ z10;
    const uint32_t t50 = z2 ^ z12, t51 = z2 ^ z5, t52 = z7 ^ z8, t53 = z0 ^ z3;
    const uint32_t t54 = z6 ^ z7, t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53;
    const uint32_t t58 = z4 ^ t46, t59 = z3 ^ t54, t60 = t46 ^ t57, t61 = z14 ^ t57;
    const uint32_t t62 = t52 ^ t58, t63 = t49 ^ t58, t64 = z4 ^ t59;
    const uint32_t t65 = t61 ^ t62, t66 = z1 ^ t63;
    const uint32_t s0 = t59 ^ t63, s6 = t56 ^ ~t62, s7 = t48 ^ ~t60;
    const uint32_t t67 = t64 ^ t65, s3 = t53 ^ t66, s4 = t51 ^ t66, s5 = t47 ^ t65;
    const uint32_t s1 = t64 ^ ~s3, s2 = t55 ^ ~t67;
    q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3;
    q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}

static void bs_shift_rows(uint32_t* q)
{
    for (int i = 0; i < 8; i++) {
        const uint32_t x = q[i];
        q[i] = (x & 0x000000FFu) | ((x & 0x0000FC00u) >> 2) | ((x & 0x00000300u) << 6) |
               ((x & 0x00F00000u) >> 4) | ((x & 0x000F0000u) << 4) |
               ((x & 0xC0000000u) >> 6) | ((x & 0x3F000000u) << 2);
    }
}

static uint32_t bs_rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void bs_mix_columns(uint32_t* q)
{
    uint32_t r[8], x[8];                       // x: q ^ (q rotated by one row)
    for (int i = 0; i < 8; i++) { r[i] = bs_rotr(q[i], 8); x[i] = q[i] ^ r[i]; }
    for (int i = 0; i < 8; i++) {
        uint32_t v = r[i] ^ bs_rotr(x[i], 16);
        if (i) v ^= x[i - 1];
        if (i == 0 || i == 1 || i == 3 || i == 4) v ^= x[7];
        q[i] = v;
    }
}

static uint32_t get_le32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_le32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void aesbs_set(aesbs_t* bs, const uint8_t key[32])
{
    aes256_ks_t ks;
    aes256_key_expand(&ks, key);
    for (int r = 0; r <= AES256_NR; r++) {
        uint32_t* q = bs->sk + 8 * r;
        for (int c = 0; c < 4; c++) q[2 * c] = q[2 * c + 1] = get_le32(ks.rk[4 * r + c]);
        bs_ortho(q);
    }
    mw_memzero(&ks, sizeof ks);
}

// Encrypts the 32 bytes of b (two blocks) in place.
static void aesbs_enc2(const aesbs_t* bs, uint8_t b[32])
{
    uint32_t q[8];
    const uint32_t* sk = bs->sk;
    for (int c = 0; c < 4; c++) {
        q[2 * c]     = get_le32(b + 4 * c);
        q[2 * c + 1] = get_le32(b + 16 + 4 * c);
    }
    bs_ortho(q);
    for (int i = 0; i < 8; i++) q[i] ^= sk[i];
    for (int r = 1; r <= AES256_NR; r++) {
        bs_sbox(q);
        bs_shift_rows(q);
        if (r != AES256_NR) bs_mix_columns(q);
        for (int i = 0; i < 8; i++) q[i] ^= sk[8 * r + i];
    }
    bs_ortho(q);
    for (int c = 0; c < 4; c++) {
        put_le32(b + 4 * c, q[2 * c]);
        put_le32(b + 16 + 4 * c, q[2 * c + 1]);
    }
    mw_memzero(q, sizeof q);
}

static void aesbs_enc1(const aesbs_t* bs, const uint8_t in[16], uint8_t out[16])
{
    uint8_t b[32];
    memcpy(b, in, 16);
    memset(b + 16, 0, 16);
    aesbs_enc2(bs, b);
    memcpy(out, b, 16);
    mw_memzero(b, sizeof b);
}

// ---------------------------------------------------------------------------
// GHASH - multiplication in GF(2^128) with integer multiplications whose
// operands have three empty bits between the used ones, so no carry reaches
// a used bit (0.3.76; as "ghash_ctmul" in BearSSL). No tables, no branches;
// MULL/MULUH of the Xtensa core take the same time for every operand.
// ---------------------------------------------------------------------------
static uint64_t clmul32(uint32_t x, uint32_t y)
{
    const uint32_t x0 = x & 0x11111111u, x1 = x & 0x22222222u;
    const uint32_t x2 = x & 0x44444444u, x3 = x & 0x88888888u;
    const uint32_t y0 = y & 0x11111111u, y1 = y & 0x22222222u;
    const uint32_t y2 = y & 0x44444444u, y3 = y & 0x88888888u;
#define M_(a, b) ((uint64_t)(a) * (b))
    const uint64_t z0 = M_(x0, y0) ^ M_(x1, y3) ^ M_(x2, y2) ^ M_(x3, y1);
    const uint64_t z1 = M_(x0, y1) ^ M_(x1, y0) ^ M_(x2, y3) ^ M_(x3, y2);
    const uint64_t z2 = M_(x0, y2) ^ M_(x1, y1) ^ M_(x2, y0) ^ M_(x3, y3);
    const uint64_t z3 = M_(x0, y3) ^ M_(x1, y2) ^ M_(x2, y1) ^ M_(x3, y0);
#undef M_
    return (z0 & 0x1111111111111111ULL) | (z1 & 0x2222222222222222ULL) |
           (z2 & 0x4444444444444444ULL) | (z3 & 0x8888888888888888ULL);
}

// r[4] = a[2] * b[2], least significant word first (Karatsuba).
static void clmul64(uint32_t r[4], const uint32_t a[2], const uint32_t b[2])
{
    const uint64_t lo = clmul32(a[0], b[0]), hi = clmul32(a[1], b[1]);
    const uint64_t mid = clmul32(a[0] ^ a[1], b[0] ^ b[1]) ^ lo ^ hi;
    r[0] = (uint32_t)lo;
    r[1] = (uint32_t)(lo >> 32) ^ (uint32_t)mid;
    r[2] = (uint32_t)hi ^ (uint32_t)(mid >> 32);
    r[3] = (uint32_t)(hi >> 32);
}

typedef struct {
    uint32_t h[4];     // hash subkey, least significant word first
    uint32_t y[4];     // running state, the same way
} ghash_ctx;

static uint32_t get_be32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void ghash_init(ghash_ctx* g, const uint8_t h[16])
{
    for (int i = 0; i < 4; i++) g->h[3 - i] = get_be32(h + 4 * i);
    memset(g->y, 0, sizeof g->y);
}

static void ghash_block(ghash_ctx* g, const uint8_t b[16])
{
    uint32_t lo[4], hi[4], mid[4], as[2], bs[2], z[8];
    for (int i = 0; i < 4; i++) g->y[3 - i] ^= get_be32(b + 4 * i);
    clmul64(lo, g->y, g->h);
    clmul64(hi, g->y + 2, g->h + 2);
    for (int i = 0; i < 2; i++) { as[i] = g->y[i] ^ g->y[i + 2]; bs[i] = g->h[i] ^ g->h[i + 2]; }
    clmul64(mid, as, bs);
    for (int i = 0; i < 4; i++) { z[i] = lo[i]; z[i + 4] = hi[i]; mid[i] ^= lo[i] ^ hi[i]; }
    for (int i = 0; i < 4; i++) z[i + 2] ^= mid[i];
    // GCM numbers the bits backwards: one shift left, then the reduction.
    for (int i = 7; i > 0; i--) z[i] = (z[i] << 1) | (z[i - 1] >> 31);
    z[0] <<= 1;
    for (int i = 0; i < 4; i++) {
        const uint32_t w = z[i];
        z[i + 4] ^= w ^ (w >> 1) ^ (w >> 2) ^ (w >> 7);
        z[i + 3] ^= (w << 31) ^ (w << 30) ^ (w << 25);
    }
    memcpy(g->y, z + 4, sizeof g->y);
}

// Absorbs `len` bytes, zero-padding the final partial block.
static void ghash_update(ghash_ctx* g, const uint8_t* data, size_t len)
{
    for (; len >= 16; data += 16, len -= 16) ghash_block(g, data);
    if (len) {
        uint8_t blk[16];
        memset(blk, 0, 16);
        memcpy(blk, data, len);
        ghash_block(g, blk);
        mw_memzero(blk, sizeof blk);
    }
}

static void put_be64(uint8_t out[8], uint64_t v)
{
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(v >> (56 - 8 * i));
}

static void ghash_lengths(ghash_ctx* g, uint64_t aad_len, uint64_t txt_len)
{
    uint8_t blk[16];
    put_be64(blk,     aad_len * 8u);
    put_be64(blk + 8, txt_len * 8u);
    ghash_block(g, blk);
}

static void ghash_out(const ghash_ctx* g, uint8_t out[16])
{
    for (int i = 0; i < 4; i++) {
        const uint32_t v = g->y[3 - i];
        out[4 * i] = (uint8_t)(v >> 24); out[4 * i + 1] = (uint8_t)(v >> 16);
        out[4 * i + 2] = (uint8_t)(v >> 8); out[4 * i + 3] = (uint8_t)v;
    }
}

static void inc32(uint8_t ctr[16])
{
    for (int i = 15; i >= 12; i--) {
        ctr[i] = (uint8_t)(ctr[i] + 1u);
        if (ctr[i] != 0) break;
    }
}

// ---------------------------------------------------------------------------
// GCM core
// ---------------------------------------------------------------------------

// J0, the counter block of the tag.
static void gcm_j0(const uint8_t h[16], const uint8_t* iv, size_t iv_len, uint8_t j0[16])
{
    if (iv_len == 12) {
        memcpy(j0, iv, 12);
        j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    } else {
        ghash_ctx gj;
        ghash_init(&gj, h);
        ghash_update(&gj, iv, iv_len);
        ghash_lengths(&gj, 0, iv_len);
        ghash_out(&gj, j0);
        mw_memzero(&gj, sizeof gj);
    }
}

// GCTR and GHASH over the payload. GHASH always consumes the CIPHERTEXT, so
// the absorb happens before the XOR when decrypting and after it when
// encrypting - that way `in` and `out` may safely alias each other.
static void gcm_payload(const aesbs_t* bs, ghash_ctx* gh, uint8_t ctr[16],
                        const uint8_t* in, size_t len, uint8_t* out, int decrypting)
{
    uint8_t kb[32];
    while (len) {
        const size_t n = len < 32 ? len : 32;
        inc32(ctr);
        memcpy(kb, ctr, 16);
        if (n > 16) inc32(ctr);                // one block: the second half goes unused
        memcpy(kb + 16, ctr, 16);
        aesbs_enc2(bs, kb);
        if (decrypting) ghash_update(gh, in, n);
        for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(in[i] ^ kb[i]);
        if (!decrypting) ghash_update(gh, out, n);
        in += n;
        out += n;
        len -= n;
    }
    mw_memzero(kb, sizeof kb);
}

// Shared by encrypt and decrypt.
static int gcm_core(const uint8_t key[32],
                    const uint8_t* iv, size_t iv_len,
                    const uint8_t* aad, size_t aad_len,
                    const uint8_t* in, size_t len, uint8_t* out,
                    int decrypting,
                    uint8_t tag[16])
{
    aesbs_t   bs;
    ghash_ctx gh;
    uint8_t   h[16], j0[16], ctr[16], ks_blk[16];

    aesbs_set(&bs, key);
    memset(h, 0, sizeof h);
    aesbs_enc1(&bs, h, h);                    // H = E_K(0^128)
    gcm_j0(h, iv, iv_len, j0);

    // S = GHASH_H(A || pad || C || pad || [len(A)]64 || [len(C)]64)
    ghash_init(&gh, h);
    ghash_update(&gh, aad, aad_len);
    memcpy(ctr, j0, 16);
    gcm_payload(&bs, &gh, ctr, in, len, out, decrypting);
    ghash_lengths(&gh, (uint64_t)aad_len, (uint64_t)len);

    // T = MSB_128(GCTR_K(J0, S))
    aesbs_enc1(&bs, j0, ks_blk);
    ghash_out(&gh, tag);
    for (int i = 0; i < 16; i++) tag[i] ^= ks_blk[i];

    mw_memzero(&bs, sizeof bs);
    mw_memzero(&gh, sizeof gh);
    mw_memzero(h, sizeof h);
    mw_memzero(j0, sizeof j0);
    mw_memzero(ctr, sizeof ctr);
    mw_memzero(ks_blk, sizeof ks_blk);
    return MW_AES_GCM_OK;
}

void mw_aes_gcm_hw_pause(int on)
{
#if defined(MW_AES_GCM_USE_MBEDTLS)
    s_hw_paused = on ? 1 : 0;
#else
    (void)on;
#endif
}

int mw_aes_gcm_hw_drop(void)
{
#if defined(MW_AES_GCM_USE_MBEDTLS)
    const int was = s_hw_used;
    s_hw_used = 0;
    if (was) s_hw_fault = 1;
    return was;
#else
    return 0;
#endif
}

static int gcm_args_ok(const uint8_t* key, const uint8_t* iv, size_t iv_len,
                       const uint8_t* aad, size_t aad_len,
                       const uint8_t* data, size_t len, const uint8_t* out)
{
    if (!key || !iv || iv_len == 0) return 0;
    if (aad_len > 0 && !aad) return 0;
    if (len > 0 && (!data || !out)) return 0;
    // GCM caps the plaintext at 2^39 - 256 bits; we are far below that but the
    // check keeps the length arithmetic honest on 64-bit hosts.
    if (len > (size_t)((1ULL << 36) - 32)) return 0;
    return 1;
}

static int portable_encrypt(const uint8_t key[32], const uint8_t* iv, size_t iv_len,
                            const uint8_t* aad, size_t aad_len,
                            const uint8_t* pt, size_t pt_len, uint8_t* ct, uint8_t tag[16])
{
    return gcm_core(key, iv, iv_len, aad, aad_len, pt, pt_len, ct, 0, tag);
}

static int portable_decrypt(const uint8_t key[32], const uint8_t* iv, size_t iv_len,
                            const uint8_t* aad, size_t aad_len,
                            const uint8_t* ct, size_t ct_len, const uint8_t tag[16],
                            uint8_t* pt)
{
    uint8_t computed[16];
    gcm_core(key, iv, iv_len, aad, aad_len, ct, ct_len, pt, 1, computed);
    const int ok = mw_ct_equal(computed, tag, MW_GCM_TAG_BYTES);
    mw_memzero(computed, sizeof computed);
    if (!ok) {
        if (ct_len) mw_memzero(pt, ct_len);
        return MW_AES_GCM_BAD_TAG;
    }
    return MW_AES_GCM_OK;
}

#if defined(MW_AES_GCM_USE_MBEDTLS)
static int hw_encrypt(const uint8_t key[32], const uint8_t* iv, size_t iv_len,
                      const uint8_t* aad, size_t aad_len,
                      const uint8_t* pt, size_t pt_len, uint8_t* ct, uint8_t tag[16])
{
    mbedtls_gcm_context c;
    int rc;
    s_hw_used = 1;
    mbedtls_gcm_init(&c);
    rc = mbedtls_gcm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0)
        rc = mbedtls_gcm_crypt_and_tag(&c, MBEDTLS_GCM_ENCRYPT, pt_len, iv, iv_len,
                                       aad, aad_len, pt, ct, MW_GCM_TAG_BYTES, tag);
    mbedtls_gcm_free(&c);
    if (rc != 0) s_hw_fault = 1;
    if (rc != 0)                                  // the peripheral failed: same result in software
        return portable_encrypt(key, iv, iv_len, aad, aad_len, pt, pt_len, ct, tag);
    return MW_AES_GCM_OK;
}

static int hw_decrypt(const uint8_t key[32], const uint8_t* iv, size_t iv_len,
                      const uint8_t* aad, size_t aad_len,
                      const uint8_t* ct, size_t ct_len, const uint8_t tag[16],
                      uint8_t* pt)
{
    mbedtls_gcm_context c;
    int rc;
    mbedtls_gcm_init(&c);
    rc = mbedtls_gcm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0)
        rc = mbedtls_gcm_auth_decrypt(&c, ct_len, iv, iv_len, aad, aad_len,
                                      tag, MW_GCM_TAG_BYTES, ct, pt);
    mbedtls_gcm_free(&c);
    if (rc == MBEDTLS_ERR_GCM_AUTH_FAILED) {
        if (ct_len) mw_memzero(pt, ct_len);
        return MW_AES_GCM_BAD_TAG;
    }
    if (rc != 0) {                                // the peripheral failed, not the tag
        s_hw_fault = 1;
        if (ct_len) mw_memzero(pt, ct_len);
        return portable_decrypt(key, iv, iv_len, aad, aad_len, ct, ct_len, tag, pt);
    }
    return MW_AES_GCM_OK;
}

// 1 when the mbedTLS path gives exactly what the portable one gives (one
// check, at the first use): sealing, opening, in place, a wrong tag refused.
static int hw_usable(void)
{
    static int s_state = -1;
    if (s_state >= 0) return s_state;
    uint8_t key[32], iv[16], aad[5], pt[61], a[61], b[61], ta[16], tb[16], back[61];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0x5a + 7 * i);
    for (int i = 0; i < 16; i++) iv[i] = (uint8_t)(0xa3 ^ (11 * i));
    for (int i = 0; i < 5; i++) aad[i] = (uint8_t)(3 * i + 1);
    for (int i = 0; i < 61; i++) pt[i] = (uint8_t)(i * 29 + 7);
    int ok = portable_encrypt(key, iv, 16, aad, 5, pt, 61, a, ta) == MW_AES_GCM_OK &&
             hw_encrypt(key, iv, 16, aad, 5, pt, 61, b, tb) == MW_AES_GCM_OK &&
             memcmp(a, b, 61) == 0 && memcmp(ta, tb, 16) == 0;
    if (ok) {
        memcpy(back, b, 61);
        ok = hw_decrypt(key, iv, 16, aad, 5, back, 61, tb, back) == MW_AES_GCM_OK &&
             memcmp(back, pt, 61) == 0;
    }
    if (ok) {
        tb[3] ^= 1;
        ok = hw_decrypt(key, iv, 16, aad, 5, b, 61, tb, back) == MW_AES_GCM_BAD_TAG;
    }
    mw_memzero(key, sizeof key);
    s_state = ok ? 1 : 0;
    return s_state;
}
#endif

int mw_aes256_gcm_encrypt(const uint8_t key[32],
                          const uint8_t* iv, size_t iv_len,
                          const uint8_t* aad, size_t aad_len,
                          const uint8_t* pt, size_t pt_len,
                          uint8_t* ct, uint8_t tag[16])
{
    if (!tag) return MW_AES_GCM_BAD_ARG;
    if (!gcm_args_ok(key, iv, iv_len, aad, aad_len, pt, pt_len, ct))
        return MW_AES_GCM_BAD_ARG;
#if defined(MW_AES_GCM_USE_MBEDTLS)
    if (hw_room() && hw_usable()) return hw_encrypt(key, iv, iv_len, aad, aad_len, pt, pt_len, ct, tag);
#endif
    return portable_encrypt(key, iv, iv_len, aad, aad_len, pt, pt_len, ct, tag);
}

int mw_aes256_gcm_decrypt(const uint8_t key[32],
                          const uint8_t* iv, size_t iv_len,
                          const uint8_t* aad, size_t aad_len,
                          const uint8_t* ct, size_t ct_len,
                          const uint8_t tag[16], uint8_t* pt)
{
    if (!tag) return MW_AES_GCM_BAD_ARG;
    if (!gcm_args_ok(key, iv, iv_len, aad, aad_len, ct, ct_len, pt))
        return MW_AES_GCM_BAD_ARG;
#if defined(MW_AES_GCM_USE_MBEDTLS)
    if (hw_room() && hw_usable()) return hw_decrypt(key, iv, iv_len, aad, aad_len, ct, ct_len, tag, pt);
#endif
    return portable_decrypt(key, iv, iv_len, aad, aad_len, ct, ct_len, tag, pt);
}

// ---------------------------------------------------------------------------
// GCM in parts (2026-11, aes_gcm.h)
// ---------------------------------------------------------------------------
#include <stdlib.h>
#if defined(MW_AES_GCM_USE_MBEDTLS)
#include "mbedtls/version.h"
#endif

struct mw_gcm_stream {
    int         decrypting;
    int         hw;          // the mbedTLS context below is in use
    int         tail;        // an update of a length that is not a multiple of 16 came
    int         done;
    uint64_t    len;
    aesbs_t     bs;
    ghash_ctx   gh;
    uint8_t     j0[16];
    uint8_t     ctr[16];
#if defined(MW_AES_GCM_USE_MBEDTLS)
    mbedtls_gcm_context mc;
#endif
};

static void stream_wipe_free(mw_gcm_stream_t* s)
{
#if defined(MW_AES_GCM_USE_MBEDTLS)
    if (s->hw) mbedtls_gcm_free(&s->mc);
#endif
    mw_secure_free(s, sizeof *s);         // 0.3.44: key schedule, internal RAM
}

#if defined(MW_AES_GCM_USE_MBEDTLS)
static int hw_stream_start(mw_gcm_stream_t* s, const uint8_t key[32],
                           const uint8_t* iv, size_t iv_len)
{
    const int mode = s->decrypting ? MBEDTLS_GCM_DECRYPT : MBEDTLS_GCM_ENCRYPT;
    s_hw_used = 1;
    mbedtls_gcm_init(&s->mc);
    int rc = mbedtls_gcm_setkey(&s->mc, MBEDTLS_CIPHER_ID_AES, key, 256);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    if (rc == 0) rc = mbedtls_gcm_starts(&s->mc, mode, iv, iv_len);
    if (rc == 0) rc = mbedtls_gcm_update_ad(&s->mc, NULL, 0);     // no AAD, said explicitly
#else
    if (rc == 0) rc = mbedtls_gcm_starts(&s->mc, mode, iv, iv_len, NULL, 0);
#endif
    if (rc != 0) mbedtls_gcm_free(&s->mc);
    return rc == 0;
}

static int hw_stream_update(mw_gcm_stream_t* s, const uint8_t* in, size_t len, uint8_t* out)
{
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    size_t olen = 0;
    const int rc = mbedtls_gcm_update(&s->mc, in, len, out, len, &olen);
    return rc == 0 && olen == len;
#else
    return mbedtls_gcm_update(&s->mc, len, in, out) == 0;
#endif
}

static int hw_stream_tag(mw_gcm_stream_t* s, uint8_t tag[16])
{
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    size_t olen = 0;
    return mbedtls_gcm_finish(&s->mc, NULL, 0, &olen, tag, 16) == 0 && olen == 0;
#else
    return mbedtls_gcm_finish(&s->mc, tag, 16) == 0;
#endif
}

static mw_gcm_stream_t* stream_new(const uint8_t key[32], const uint8_t* iv, size_t iv_len,
                                   int decrypting, int allow_hw);

// 1 when the mbedTLS stream gives what the portable one-shot code gives, in
// parts of 32 and 29 bytes, both ways, and refuses a wrong tag (one check).
static int hw_stream_usable(void)
{
    static int s_state = -1;
    if (s_state >= 0) return s_state;
    s_state = 0;
    uint8_t key[32], iv[16], pt[61], a[61], b[61], ta[16], tb[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0x3c + 5 * i);
    for (int i = 0; i < 16; i++) iv[i] = (uint8_t)(0x71 ^ (13 * i));
    for (int i = 0; i < 61; i++) pt[i] = (uint8_t)(i * 31 + 3);
    int ok = portable_encrypt(key, iv, 16, NULL, 0, pt, 61, a, ta) == MW_AES_GCM_OK;
    mw_gcm_stream_t* s = ok ? stream_new(key, iv, 16, 0, 1) : NULL;
    ok = ok && s && s->hw &&
         mw_gcm_stream_update(s, pt, 32, b) == MW_AES_GCM_OK &&
         mw_gcm_stream_update(s, pt + 32, 29, b + 32) == MW_AES_GCM_OK &&
         mw_gcm_stream_finish(s, tb) == MW_AES_GCM_OK &&
         memcmp(a, b, 61) == 0 && memcmp(ta, tb, 16) == 0;
    if (s) { stream_wipe_free(s); s = NULL; }
    for (int pass = 0; ok && pass < 2; pass++) {
        if (pass) ta[0] ^= 1;
        s = stream_new(key, iv, 16, 1, 1);
        ok = s && s->hw &&
             mw_gcm_stream_update(s, a, 32, b) == MW_AES_GCM_OK &&
             mw_gcm_stream_update(s, a + 32, 29, b + 32) == MW_AES_GCM_OK &&
             memcmp(b, pt, 61) == 0 &&
             mw_gcm_stream_verify(s, ta) == (pass ? MW_AES_GCM_BAD_TAG : MW_AES_GCM_OK);
        if (s) { stream_wipe_free(s); s = NULL; }
    }
    mw_memzero(key, sizeof key);
    s_state = ok ? 1 : 0;
    return s_state;
}
#endif

static mw_gcm_stream_t* stream_new(const uint8_t key[32], const uint8_t* iv, size_t iv_len,
                                   int decrypting, int allow_hw)
{
    if (!key || !iv || iv_len == 0) return NULL;
    // 0.3.44: the stream holds the AES key schedule and the GHASH key:
    // internal RAM only (secure_mem.h), never PSRAM.
    mw_gcm_stream_t* s = (mw_gcm_stream_t*)mw_secure_alloc(sizeof *s);
    if (!s) return NULL;
    s->decrypting = decrypting ? 1 : 0;
#if defined(MW_AES_GCM_USE_MBEDTLS)
    if (allow_hw && hw_stream_start(s, key, iv, iv_len)) {
        s->hw = 1;
        return s;
    }
#else
    (void)allow_hw;
#endif
    uint8_t h[16];
    memset(h, 0, sizeof h);
    aesbs_set(&s->bs, key);
    aesbs_enc1(&s->bs, h, h);
    gcm_j0(h, iv, iv_len, s->j0);
    ghash_init(&s->gh, h);
    memcpy(s->ctr, s->j0, 16);
    mw_memzero(h, sizeof h);
    return s;
}

mw_gcm_stream_t* mw_gcm_stream_new(const uint8_t key[32], const uint8_t* iv, size_t iv_len,
                                   int decrypting)
{
    int hw = 0;
#if defined(MW_AES_GCM_USE_MBEDTLS)
    hw = hw_room() && hw_stream_usable();
#endif
    return stream_new(key, iv, iv_len, decrypting, hw);
}

int mw_gcm_stream_update(mw_gcm_stream_t* s, const uint8_t* in, size_t len, uint8_t* out)
{
    if (!s || s->done || s->tail) return MW_AES_GCM_BAD_ARG;
    if (len == 0) return MW_AES_GCM_OK;
    if (!in || !out) return MW_AES_GCM_BAD_ARG;
    if (s->len + len > (uint64_t)((1ULL << 36) - 32)) return MW_AES_GCM_BAD_ARG;
    if (len % 16) s->tail = 1;
    s->len += len;
#if defined(MW_AES_GCM_USE_MBEDTLS)
    if (s->hw) {
        if (!hw_stream_update(s, in, len, out)) {
            s_hw_fault = 1;
            s->done = 1;
            return MW_AES_GCM_BAD_ARG;
        }
        return MW_AES_GCM_OK;
    }
#endif
    gcm_payload(&s->bs, &s->gh, s->ctr, in, len, out, s->decrypting);
    return MW_AES_GCM_OK;
}

static int stream_tag(mw_gcm_stream_t* s, uint8_t tag[16])
{
    if (!s || s->done) return MW_AES_GCM_BAD_ARG;
    s->done = 1;
#if defined(MW_AES_GCM_USE_MBEDTLS)
    if (s->hw) return hw_stream_tag(s, tag) ? MW_AES_GCM_OK : MW_AES_GCM_BAD_ARG;
#endif
    uint8_t ks_blk[16];
    ghash_lengths(&s->gh, 0, s->len);
    aesbs_enc1(&s->bs, s->j0, ks_blk);
    ghash_out(&s->gh, tag);
    for (int i = 0; i < 16; i++) tag[i] ^= ks_blk[i];
    mw_memzero(ks_blk, sizeof ks_blk);
    return MW_AES_GCM_OK;
}

int mw_gcm_stream_finish(mw_gcm_stream_t* s, uint8_t tag[16])
{
    if (!s || !tag || s->decrypting) return MW_AES_GCM_BAD_ARG;
    return stream_tag(s, tag);
}

int mw_gcm_stream_verify(mw_gcm_stream_t* s, const uint8_t tag[16])
{
    uint8_t computed[16];
    if (!s || !tag || !s->decrypting) return MW_AES_GCM_BAD_ARG;
    int rc = stream_tag(s, computed);
    if (rc == MW_AES_GCM_OK && !mw_ct_equal(computed, tag, MW_GCM_TAG_BYTES))
        rc = MW_AES_GCM_BAD_TAG;
    mw_memzero(computed, sizeof computed);
    return rc;
}

void mw_gcm_stream_free(mw_gcm_stream_t* s)
{
    if (s) stream_wipe_free(s);
}
