// LZ4 block decoder and encoder (format: lz4_Block_format.md of the LZ4
// project). The LZ4 sticker (logo_select.h) and the device logo
// (wallet/dev_logo.c, every build since 0.3.21); about 1 KB of code.
#include "lz4_block.h"

#include <stdlib.h>

// Adds the 255-run extension bytes of a length to *len.
static int more_len(const uint8_t** p, const uint8_t* end, size_t* len) {
    uint8_t b;
    do {
        if (*p >= end) return -1;
        b = *(*p)++;
        *len += b;
    } while (b == 255);
    return 0;
}

long mw_lz4_block_decode(const uint8_t* src, size_t n, uint8_t* dst, size_t cap) {
    if (!src || !dst) return -1;
    const uint8_t* p   = src;
    const uint8_t* end = src + n;
    size_t o = 0;
    while (p < end) {
        const uint8_t token = *p++;
        size_t lit = token >> 4;
        if (lit == 15 && more_len(&p, end, &lit)) return -1;
        if (lit > (size_t)(end - p) || lit > cap - o) return -1;
        for (size_t i = 0; i < lit; ++i) dst[o + i] = p[i];
        p += lit;
        o += lit;
        if (p == end) break;                       // the last sequence: literals only
        if (end - p < 2) return -1;
        const size_t off = (size_t)p[0] | ((size_t)p[1] << 8);
        p += 2;
        if (off == 0 || off > o) return -1;
        size_t len = (size_t)(token & 15);
        if (len == 15 && more_len(&p, end, &len)) return -1;
        len += 4;
        if (len > cap - o) return -1;
        // Byte by byte: the copy may overlap itself (off < len repeats).
        for (size_t i = 0; i < len; ++i) dst[o + i] = dst[o + i - off];
        o += len;
    }
    return (long)o;
}

// ---- encoder -----------------------------------------------------------
// Greedy: a hash of the next 4 bytes finds the last place they were seen;
// a match there is taken as long as it goes. The format's end rules: the
// last 5 bytes are literals and no match starts in the last 12.
#define LZ4E_HBITS 12
#define LZ4E_MINMATCH 4

static uint32_t rd32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

// Writes a length's 255-run extension; -1 when it does not fit.
static int put_len(uint8_t* dst, size_t cap, size_t* o, size_t len) {
    while (len >= 255) {
        if (*o >= cap) return -1;
        dst[(*o)++] = 255;
        len -= 255;
    }
    if (*o >= cap) return -1;
    dst[(*o)++] = (uint8_t)len;
    return 0;
}

// One sequence: `lit` literals from src, then (when ml != 0) a match of ml
// bytes `off` back.
static int put_seq(uint8_t* dst, size_t cap, size_t* o, const uint8_t* lits, size_t lit,
                   size_t off, size_t ml) {
    if (*o >= cap) return -1;
    const size_t mcode = ml ? ml - LZ4E_MINMATCH : 0;
    dst[(*o)++] = (uint8_t)(((lit >= 15 ? 15 : lit) << 4) | (mcode >= 15 ? 15 : mcode));
    if (lit >= 15 && put_len(dst, cap, o, lit - 15)) return -1;
    if (lit > cap - *o) return -1;
    for (size_t i = 0; i < lit; ++i) dst[*o + i] = lits[i];
    *o += lit;
    if (!ml) return 0;
    if (cap - *o < 2) return -1;
    dst[(*o)++] = (uint8_t)(off & 0xFF);
    dst[(*o)++] = (uint8_t)(off >> 8);
    if (mcode >= 15 && put_len(dst, cap, o, mcode - 15)) return -1;
    return 0;
}

long mw_lz4_block_encode(const uint8_t* src, size_t n, uint8_t* dst, size_t cap) {
    if ((!src && n) || !dst) return -1;
    size_t o = 0, ip = 0, anchor = 0;
    if (n > 12) {
        uint32_t* tab = (uint32_t*)calloc((size_t)1 << LZ4E_HBITS, sizeof(uint32_t));
        if (!tab) return -1;
        const size_t mflimit = n - 12, mlimit = n - 5;
        while (ip < mflimit) {
            const uint32_t seq = rd32(src + ip);
            const uint32_t hsh = (seq * 2654435761u) >> (32 - LZ4E_HBITS);
            const size_t ref = tab[hsh];            // position + 1; 0: none
            tab[hsh] = (uint32_t)(ip + 1);
            if (!ref || ip - (ref - 1) > 65535u || rd32(src + ref - 1) != seq) {
                ++ip;
                continue;
            }
            const size_t r = ref - 1;
            size_t ml = LZ4E_MINMATCH;
            while (ip + ml < mlimit && src[r + ml] == src[ip + ml]) ++ml;
            if (put_seq(dst, cap, &o, src + anchor, ip - anchor, ip - r, ml)) {
                free(tab);
                return -1;
            }
            ip += ml;
            anchor = ip;
        }
        free(tab);
    }
    if (put_seq(dst, cap, &o, src + anchor, n - anchor, 0, 0)) return -1;
    return (long)o;
}
