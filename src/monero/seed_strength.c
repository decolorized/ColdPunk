// See seed_strength.h. Thresholds (false alarm on a random seed):
//   word repeats      >= 6 of 24 (legacy) / >= 5 of 15 (polyseed)   < 5e-9
//   word progression  5 indices with equal steps (mod list size)     < 5e-9
//   distinct bytes    <= 18 of 32 / <= 10 of 19                      < 6e-9
//   periodic          period 1..8 over the whole secret              ~2^-88
//   bit bias          |ones - n/2| > 3.125 * sqrt(n)  (6.25 sigma)   < 1e-9
//   bit run           >= 36 equal bits in a row                      < 4e-9
//   small             the upper half of the bytes is zero            2^-128
//
// SPDX-License-Identifier: MIT
#include "seed_strength.h"

#include <string.h>

uint32_t mw_seed_check_words(const uint16_t* idx, size_t n, unsigned list_size)
{
    uint32_t f = 0;
    if (idx == NULL || n < 2 || list_size == 0) return 0;

    // Repeats: collisions = n - distinct, and the most frequent word.
    size_t distinct = 0;
    unsigned max_same = 0;
    for (size_t i = 0; i < n; ++i) {
        int seen = 0;
        unsigned same = 0;
        for (size_t j = 0; j < n; ++j) {
            if (idx[j] == idx[i]) {
                if (j < i) seen = 1;
                same++;
            }
        }
        if (!seen) distinct++;
        if (same > max_same) max_same = same;
    }
    const size_t coll_limit = (n >= 20) ? 6 : 5;
    if (n - distinct >= coll_limit || max_same >= 5) f |= MW_SEEDW_WORD_REPEATS;

    // Progressions: 4 equal consecutive steps modulo the list size.
    unsigned run = 0;
    unsigned prev_step = 0;
    for (size_t i = 1; i < n; ++i) {
        const unsigned step = (unsigned)((idx[i] + list_size - (idx[i - 1] % list_size))
                                         % list_size);
        if (i > 1 && step == prev_step) {
            if (++run >= 3) { f |= MW_SEEDW_WORD_PATTERN; break; }   // 4 equal steps
        } else {
            run = 0;
        }
        prev_step = step;
    }
    return f;
}

static int bit_at(const uint8_t* s, size_t i) { return (s[i >> 3] >> (i & 7)) & 1; }

static unsigned isqrt(unsigned v)
{
    unsigned r = 0;
    while ((r + 1) * (r + 1) <= v) r++;
    return r;
}

// l = 2^252 + 27742317777372353535851937790883648493, little-endian.
static const uint8_t L_BYTES[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2,
    0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static int upper_half_zero(const uint8_t* s, size_t len)
{
    for (size_t i = len / 2; i < len; ++i) if (s[i]) return 0;
    return 1;
}

uint32_t mw_seed_check_secret(const uint8_t* s, size_t len, size_t nbits,
                              int is_scalar)
{
    uint32_t f = 0;
    if (s == NULL || len == 0) return 0;
    if (nbits == 0 || nbits > len * 8) nbits = len * 8;

    // Distinct byte values (only meaningful for whole random bytes).
    {
        uint8_t seen[32];
        memset(seen, 0, sizeof seen);
        unsigned distinct = 0;
        for (size_t i = 0; i < len; ++i) {
            const uint8_t b = s[i];
            if (!(seen[b >> 3] & (1u << (b & 7)))) {
                seen[b >> 3] |= (uint8_t)(1u << (b & 7));
                distinct++;
            }
        }
        const unsigned limit = (len >= 32) ? 18u : (unsigned)(len * 10u / 19u);
        if (len >= 16 && distinct <= limit) f |= MW_SEEDW_BYTE_DIVERSITY;
        memset(seen, 0, sizeof seen);
    }

    // A short repeating pattern (period 1..8 bytes) over the whole secret.
    for (size_t p = 1; p <= 8 && p < len; ++p) {
        size_t i = 0;
        // Compare whole bytes except the last one when it is partly masked.
        const size_t full = nbits / 8;
        while (i + p < full && s[i] == s[i + p]) i++;
        if (full > p + 8 && i + p >= full) { f |= MW_SEEDW_PERIODIC; break; }
    }

    // Monobit and the longest run of equal bits.
    {
        unsigned ones = 0, run = 1, max_run = 1;
        for (size_t i = 0; i < nbits; ++i) {
            const int b = bit_at(s, i);
            ones += (unsigned)b;
            if (i > 0) {
                if (b == bit_at(s, i - 1)) { if (++run > max_run) max_run = run; }
                else run = 1;
            }
        }
        const unsigned half = (unsigned)(nbits / 2);
        const unsigned dev  = ones > half ? ones - half : half - ones;
        if (dev * 8u > 25u * isqrt((unsigned)nbits) + 25u) f |= MW_SEEDW_BIT_BIAS;
        if (max_run >= 36) f |= MW_SEEDW_BIT_RUN;
    }

    // Small value: the upper half of the bytes zero, or for a scalar l - s.
    if (upper_half_zero(s, len)) {
        f |= MW_SEEDW_SMALL;
    } else if (is_scalar && len == 32) {
        uint8_t d[32];
        int borrow = 0;
        for (int i = 0; i < 32; ++i) {
            int v = (int)L_BYTES[i] - (int)s[i] - borrow;
            borrow = v < 0;
            d[i] = (uint8_t)(v + (borrow ? 256 : 0));
        }
        if (!borrow && upper_half_zero(d, 32)) f |= MW_SEEDW_SMALL;
        memset(d, 0, sizeof d);
    }
    return f;
}
