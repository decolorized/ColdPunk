// LZ4 block decoder (format: lz4_Block_format.md of the LZ4 project).
// Used by the LZ4 logo (logo_select.h): compiled only in LOGO=lz4 builds
// and the host tests, ~400 bytes.
#include "logo_select.h"
#if MW_LOGO_KIND == MW_LOGO_LZ4 || defined(MW_HOST_BUILD)

#include "lz4_block.h"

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

#endif
