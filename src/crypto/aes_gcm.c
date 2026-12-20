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
static int hw_room(void)
{
    return heap_caps_get_largest_free_block(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL) >=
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
// GHASH - multiplication in GF(2^128), bitwise and branch-free
// ---------------------------------------------------------------------------

// z = x * y in GF(2^128) with the GCM bit ordering (R = 0xe1 || 0^120).
static void gf128_mul(uint8_t z[16], const uint8_t x[16], const uint8_t y[16])
{
    uint8_t v[16], acc[16];
    memcpy(v, y, 16);
    memset(acc, 0, 16);

    for (int i = 0; i < 128; i++) {
        uint8_t bit  = (uint8_t)((x[i >> 3] >> (7 - (i & 7))) & 1u);
        uint8_t bmsk = (uint8_t)(0u - (unsigned)bit);
        for (int j = 0; j < 16; j++) acc[j] ^= (uint8_t)(bmsk & v[j]);

        uint8_t lsb  = (uint8_t)(v[15] & 1u);
        uint8_t lmsk = (uint8_t)(0u - (unsigned)lsb);
        for (int j = 15; j > 0; j--)
            v[j] = (uint8_t)((v[j] >> 1) | (uint8_t)(v[j - 1] << 7));
        v[0] = (uint8_t)(v[0] >> 1);
        v[0] ^= (uint8_t)(lmsk & 0xe1u);
    }
    memcpy(z, acc, 16);
    mw_memzero(v, sizeof v);
    mw_memzero(acc, sizeof acc);
}

typedef struct {
    uint8_t h[16];     // hash subkey
    uint8_t y[16];     // running state
} ghash_ctx;

static void ghash_init(ghash_ctx* g, const uint8_t h[16])
{
    memcpy(g->h, h, 16);
    memset(g->y, 0, 16);
}

// Absorbs `len` bytes, zero-padding the final partial block.
static void ghash_update(ghash_ctx* g, const uint8_t* data, size_t len)
{
    uint8_t blk[16];
    while (len > 0) {
        size_t n = (len < 16) ? len : 16;
        memset(blk, 0, 16);
        memcpy(blk, data, n);
        for (int i = 0; i < 16; i++) g->y[i] ^= blk[i];
        gf128_mul(g->y, g->y, g->h);
        data += n;
        len  -= n;
    }
    mw_memzero(blk, sizeof blk);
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
    for (int i = 0; i < 16; i++) g->y[i] ^= blk[i];
    gf128_mul(g->y, g->y, g->h);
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

// Shared by encrypt and decrypt.  GHASH always consumes the CIPHERTEXT, so the
// absorb happens before the XOR when decrypting and after it when encrypting -
// that way `in` and `out` may safely alias each other.
static int gcm_core(const uint8_t key[32],
                    const uint8_t* iv, size_t iv_len,
                    const uint8_t* aad, size_t aad_len,
                    const uint8_t* in, size_t len, uint8_t* out,
                    int decrypting,
                    uint8_t tag[16])
{
    aes256_ks_t ks;
    ghash_ctx   gh;
    uint8_t     h[16], j0[16], ctr[16], ks_blk[16], zero[16];
    size_t      off;

    memset(zero, 0, sizeof zero);
    aes256_key_expand(&ks, key);
    aes256_encrypt_ks(&ks, zero, h);          // H = E_K(0^128)

    if (iv_len == 12) {
        memcpy(j0, iv, 12);
        j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    } else {
        ghash_ctx gj;
        ghash_init(&gj, h);
        ghash_update(&gj, iv, iv_len);
        ghash_lengths(&gj, 0, iv_len);
        memcpy(j0, gj.y, 16);
        mw_memzero(&gj, sizeof gj);
    }

    // S = GHASH_H(A || pad || C || pad || [len(A)]64 || [len(C)]64)
    ghash_init(&gh, h);
    ghash_update(&gh, aad, aad_len);

    // GCTR over the payload, starting at inc32(J0).
    memcpy(ctr, j0, 16);
    for (off = 0; off < len; off += 16) {
        size_t n = (len - off < 16) ? (len - off) : 16;
        if (decrypting) ghash_update(&gh, in + off, n);
        inc32(ctr);
        aes256_encrypt_ks(&ks, ctr, ks_blk);
        for (size_t i = 0; i < n; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks_blk[i]);
        if (!decrypting) ghash_update(&gh, out + off, n);
    }

    ghash_lengths(&gh, (uint64_t)aad_len, (uint64_t)len);

    // T = MSB_128(GCTR_K(J0, S))
    aes256_encrypt_ks(&ks, j0, ks_blk);
    for (int i = 0; i < 16; i++) tag[i] = (uint8_t)(gh.y[i] ^ ks_blk[i]);

    mw_memzero(&ks, sizeof ks);
    mw_memzero(&gh, sizeof gh);
    mw_memzero(h, sizeof h);
    mw_memzero(j0, sizeof j0);
    mw_memzero(ctr, sizeof ctr);
    mw_memzero(ks_blk, sizeof ks_blk);
    return MW_AES_GCM_OK;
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
    mbedtls_gcm_init(&c);
    rc = mbedtls_gcm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0)
        rc = mbedtls_gcm_crypt_and_tag(&c, MBEDTLS_GCM_ENCRYPT, pt_len, iv, iv_len,
                                       aad, aad_len, pt, ct, MW_GCM_TAG_BYTES, tag);
    mbedtls_gcm_free(&c);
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
    aes256_ks_t ks;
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
    uint8_t h[16], zero[16];
    memset(zero, 0, sizeof zero);
    aes256_key_expand(&s->ks, key);
    aes256_encrypt_ks(&s->ks, zero, h);
    if (iv_len == 12) {
        memcpy(s->j0, iv, 12);
        s->j0[12] = 0; s->j0[13] = 0; s->j0[14] = 0; s->j0[15] = 1;
    } else {
        ghash_ctx gj;
        ghash_init(&gj, h);
        ghash_update(&gj, iv, iv_len);
        ghash_lengths(&gj, 0, iv_len);
        memcpy(s->j0, gj.y, 16);
        mw_memzero(&gj, sizeof gj);
    }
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
        if (!hw_stream_update(s, in, len, out)) { s->done = 1; return MW_AES_GCM_BAD_ARG; }
        return MW_AES_GCM_OK;
    }
#endif
    uint8_t ks_blk[16];
    for (size_t off = 0; off < len; off += 16) {
        const size_t n = (len - off < 16) ? (len - off) : 16;
        if (s->decrypting) ghash_update(&s->gh, in + off, n);
        inc32(s->ctr);
        aes256_encrypt_ks(&s->ks, s->ctr, ks_blk);
        for (size_t i = 0; i < n; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks_blk[i]);
        if (!s->decrypting) ghash_update(&s->gh, out + off, n);
    }
    mw_memzero(ks_blk, sizeof ks_blk);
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
    aes256_encrypt_ks(&s->ks, s->j0, ks_blk);
    for (int i = 0; i < 16; i++) tag[i] = (uint8_t)(s->gh.y[i] ^ ks_blk[i]);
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
