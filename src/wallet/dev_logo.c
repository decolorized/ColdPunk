// The device's own logo: BMP decoder and the sealed file (see dev_logo.h).
#include "dev_logo.h"
#include "file_store.h"
#include "ki_cache.h"
#include "secure_storage.h"
#include "../crypto/aes_gcm.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"
#include "../ui/lz4_block.h"

#include <stdlib.h>
#include <string.h>

#if defined(__has_include)
#  if __has_include(<esp_heap_caps.h>)
#    include <esp_heap_caps.h>
#    define MW_DL_ESP_HEAP 1
#  endif
#endif

// Scratch that holds nothing secret (a picture, its packed form): PSRAM
// when there is.
static void* big_alloc(size_t n)
{
#if defined(MW_DL_ESP_HEAP)
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (p) return p;
#endif
    return malloc(n);
}

static uint16_t get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t get32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static void put16(uint8_t* p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

// ===========================================================================
//  BMP
// ===========================================================================
typedef struct {
    mw_bmp_read_fn rd;
    void*          ctx;
    uint32_t       pos;
} bsrc_t;

static mw_err_t bget(bsrc_t* s, uint8_t* b, size_t n)
{
    if (!n) return MW_OK;
    s->pos += (uint32_t)n;
    return s->rd(s->ctx, b, n);
}

static mw_err_t bskip(bsrc_t* s, uint32_t n)
{
    uint8_t t[64];
    while (n) {
        const uint32_t k = n < sizeof t ? n : (uint32_t)sizeof t;
        mw_err_t e = bget(s, t, k);
        if (e != MW_OK) return e;
        n -= k;
    }
    return MW_OK;
}

// One channel of a BITFIELDS mask: where it sits and how to scale it to 8 bits.
typedef struct { uint32_t mask; int shift; uint32_t max; } chan_t;

static void chan_of(chan_t* c, uint32_t mask)
{
    c->mask = mask;
    c->shift = 0;
    c->max = 0;
    if (!mask) return;
    while (!((mask >> c->shift) & 1u)) c->shift++;
    uint32_t m = mask >> c->shift;
    c->max = m;                     // a contiguous run of ones: 2^bits - 1
}

static uint32_t chan_get(const chan_t* c, uint32_t px)
{
    if (!c->max) return 0;
    const uint32_t v = (px & c->mask) >> c->shift;
    return (v * 255u + c->max / 2u) / c->max;
}

typedef struct {
    uint64_t r, g, b;    // sums of colour * weight (alpha, at least 1)
    uint32_t wt, a, n;   // sum of weights, sum of alpha, pixel count
} acc_t;

mw_err_t mw_bmp_fit(mw_bmp_read_fn rd, void* ctx, int side,
                    uint8_t* out, int* w_out, int* h_out, bool* alpha_out)
{
    if (!rd || !out || !w_out || !h_out || side < 1) return MW_ERR_INVALID_ARG;
    bsrc_t s = { rd, ctx, 0 };
    uint8_t fh[14], dh[124];
    mw_err_t e;

    if ((e = bget(&s, fh, sizeof fh)) != MW_OK) return e;
    if (fh[0] != 'B' || fh[1] != 'M') return MW_ERR_MAGIC;
    const uint32_t off_bits = get32(fh + 10);
    if ((e = bget(&s, dh, 4)) != MW_OK) return e;
    const uint32_t dsize = get32(dh);
    if (dsize != 12 && dsize < 40) return MW_ERR_FORMAT;
    const uint32_t keep = dsize < sizeof dh ? dsize : (uint32_t)sizeof dh;
    if ((e = bget(&s, dh + 4, keep - 4)) != MW_OK) return e;
    if (dsize > keep && (e = bskip(&s, dsize - keep)) != MW_OK) return e;

    int32_t W, H;
    uint32_t bpp, comp = 0, ncol = 0;
    if (dsize == 12) {                                  // BITMAPCOREHEADER
        W = (int32_t)get16(dh + 4);
        H = (int32_t)(int16_t)get16(dh + 6);
        bpp = get16(dh + 10);
    } else {
        W = (int32_t)get32(dh + 4);
        H = (int32_t)get32(dh + 8);
        bpp = get16(dh + 14);
        comp = get32(dh + 16);
        ncol = get32(dh + 32);
    }
    const bool top_down = H < 0;
    if (H == INT32_MIN || W == INT32_MIN) return MW_ERR_RANGE;   // -H would overflow
    if (top_down) H = -H;
    if (W <= 0 || H <= 0) return MW_ERR_RANGE;
    if (W > MW_BMP_MAX_SIDE || H > MW_BMP_MAX_SIDE) return MW_ERR_RANGE;
    if (comp != 0 && comp != 3 && comp != 6) return MW_ERR_NOT_SUPPORTED;   // RLE, JPEG, PNG
    if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32)
        return MW_ERR_NOT_SUPPORTED;
    if (comp != 0 && bpp != 16 && bpp != 32) return MW_ERR_NOT_SUPPORTED;

    // Masks: in the header (52+ bytes), right after a 40-byte one, or the
    // BI_RGB defaults (no alpha).
    chan_t cr, cg, cb, ca;
    if (comp == 3 || comp == 6) {
        uint8_t m[16];
        if (dsize >= 52) {
            memcpy(m, dh + 40, 12);
            if (dsize >= 56) memcpy(m + 12, dh + 52, 4); else memset(m + 12, 0, 4);
        } else {
            const size_t mn = comp == 6 ? 16 : 12;
            memset(m, 0, sizeof m);
            if ((e = bget(&s, m, mn)) != MW_OK) return e;
        }
        chan_of(&cr, get32(m));
        chan_of(&cg, get32(m + 4));
        chan_of(&cb, get32(m + 8));
        chan_of(&ca, get32(m + 12));
        if (!cr.mask && !cg.mask && !cb.mask) return MW_ERR_FORMAT;
    } else if (bpp == 16) {
        chan_of(&cr, 0x7C00u); chan_of(&cg, 0x03E0u); chan_of(&cb, 0x001Fu); chan_of(&ca, 0);
    } else {
        // 32-bit BI_RGB: the fourth byte is alpha for some writers and 0 for
        // others; taken as alpha, and a picture where it is 0 everywhere is
        // opaque (see the end).
        chan_of(&cr, 0xFF0000u); chan_of(&cg, 0x00FF00u); chan_of(&cb, 0x0000FFu);
        chan_of(&ca, bpp == 32 ? 0xFF000000u : 0u);
    }

    // Palette (BGR0, BGR for the core header).
    uint8_t pal[256][3];
    memset(pal, 0, sizeof pal);
    if (bpp <= 8) {
        uint32_t n = ncol ? ncol : (1u << bpp);
        if (n > 256) return MW_ERR_FORMAT;
        const uint32_t esz = dsize == 12 ? 3u : 4u;
        for (uint32_t i = 0; i < n; i++) {
            uint8_t q[4];
            if ((e = bget(&s, q, esz)) != MW_OK) return e;
            pal[i][0] = q[2]; pal[i][1] = q[1]; pal[i][2] = q[0];
        }
    }
    if (off_bits < s.pos) return MW_ERR_FORMAT;
    if ((e = bskip(&s, off_bits - s.pos)) != MW_OK) return e;

    // The size it gets: the longer side to `side` (never larger than it is).
    int w, h;
    if (W >= H) {
        w = W < side ? W : side;
        h = (int)(((int64_t)H * w + W / 2) / W);
    } else {
        h = H < side ? H : side;
        w = (int)(((int64_t)W * h + H / 2) / H);
    }
    if (w < 1) w = 1;
    if (h < 1) h = 1;

    const size_t stride = (((size_t)bpp * (size_t)W + 31u) / 32u) * 4u;
    uint8_t* row = (uint8_t*)big_alloc(stride);
    acc_t*   acc = (acc_t*)big_alloc(sizeof(acc_t) * (size_t)w);
    if (!row || !acc) {
        free(row);
        free(acc);
        return MW_ERR_MEMORY;
    }
    memset(out, 0, (size_t)w * (size_t)h * 3u);
    memset(acc, 0, sizeof(acc_t) * (size_t)w);
    uint8_t* colour = out;
    uint8_t* alpha  = out + (size_t)w * (size_t)h * 2u;
    bool any_alpha = false, seen_alpha = false;
    int cur = -1;

    for (int32_t i = 0; i <= H; i++) {
        const int32_t sy = i == H ? -1 : (top_down ? i : H - 1 - i);
        const int dy = sy < 0 ? -1 : (int)((int64_t)sy * h / H);
        if (dy != cur && cur >= 0) {
            // Row `cur` is complete.
            for (int x = 0; x < w; x++) {
                acc_t* q = &acc[x];
                uint32_t r = 0, g = 0, b = 0, a = 0;
                if (q->n) a = (q->a + q->n / 2u) / q->n;
                if (q->wt) {
                    r = (uint32_t)((q->r + q->wt / 2u) / q->wt);
                    g = (uint32_t)((q->g + q->wt / 2u) / q->wt);
                    b = (uint32_t)((q->b + q->wt / 2u) / q->wt);
                }
                if (a < 255u) any_alpha = true;
                const uint16_t v = (uint16_t)(((r & 0xF8u) << 8) | ((g & 0xFCu) << 3) | (b >> 3));
                const size_t k = (size_t)cur * (size_t)w + (size_t)x;
                colour[2 * k]     = (uint8_t)(v & 0xFF);
                colour[2 * k + 1] = (uint8_t)(v >> 8);
                alpha[k] = (uint8_t)a;
            }
            memset(acc, 0, sizeof(acc_t) * (size_t)w);
        }
        if (sy < 0) break;
        cur = dy;
        if ((e = bget(&s, row, stride)) != MW_OK) break;
        for (int32_t x = 0; x < W; x++) {
            uint32_t r, g, b, a = 255;
            switch (bpp) {
            case 1: case 4: case 8: {
                const uint32_t bit = (uint32_t)x * bpp;
                const uint32_t idx = (row[bit >> 3] >> (8u - bpp - (bit & 7u))) & ((1u << bpp) - 1u);
                r = pal[idx][0]; g = pal[idx][1]; b = pal[idx][2];
                break;
            }
            case 24:
                b = row[3 * x]; g = row[3 * x + 1]; r = row[3 * x + 2];
                break;
            default: {
                const uint32_t px = bpp == 16 ? get16(row + 2 * x) : get32(row + 4 * x);
                r = chan_get(&cr, px); g = chan_get(&cg, px); b = chan_get(&cb, px);
                if (ca.mask) a = chan_get(&ca, px);
                break;
            }
            }
            // A transparent pixel still weighs a little, so that a picture
            // whose alpha turns out to be all zero keeps its colours.
            const uint32_t wt = a ? a : 1u;
            if (a) seen_alpha = true;
            acc_t* q = &acc[(int64_t)x * w / W];
            q->r += (uint64_t)r * wt;
            q->g += (uint64_t)g * wt;
            q->b += (uint64_t)b * wt;
            q->wt += wt;
            q->a += a;
            q->n++;
        }
    }
    free(row);
    free(acc);
    if (e != MW_OK) return e;
    if (!seen_alpha) {
        // No pixel with any alpha: the writer left that byte 0, not a
        // picture of nothing.
        memset(alpha, 0xFF, (size_t)w * (size_t)h);
        any_alpha = false;
    }
    *w_out = w;
    *h_out = h;
    if (alpha_out) *alpha_out = any_alpha;
    return MW_OK;
}

// ===========================================================================
//  The sealed file
// ===========================================================================
#define DL_IV    12
#define DL_TAG   16
#define DL_HDR   16
#define DL_AAD   "mw.devlogo.v1"

static mw_err_t dl_key(uint8_t key[32])
{
    bool bound = false;
    return mw_secure_hw_hmac((const uint8_t*)"mw.devlogo.key.v1", 17, key, &bound);
}

bool mw_devlogo_present(void)
{
    size_t len = 0;
    return mw_fstore_size(MW_DEVLOGO_NAME, &len) == MW_OK && len > 0;
}

size_t mw_devlogo_room(void)
{
    size_t avail = 0;
    if (mw_fstore_free_bytes(&avail) != MW_OK) return 0;
    // The new file is written to a temporary name while the old one is still
    // there, and the containers keep their reserve; 8 KiB of LittleFS
    // overhead on top.
    const size_t keep = mw_ki_store_reserve() + 8u * 1024u;
    if (avail <= keep) return 0;
    size_t room = avail - keep;
    if (room > MW_DEVLOGO_FILE_MAX) room = MW_DEVLOGO_FILE_MAX;
    if (room < 2048u) return 0;
    return room;
}

mw_err_t mw_devlogo_save(const uint8_t* px, int w, int h, bool alpha, size_t cap)
{
    if (!px || w < 1 || h < 1 || w > 0xFFFF || h > 0xFFFF) return MW_ERR_INVALID_ARG;
    if (cap > MW_DEVLOGO_FILE_MAX) cap = MW_DEVLOGO_FILE_MAX;
    const size_t npx = (size_t)w * (size_t)h;
    const size_t raw = npx * (alpha ? 3u : 2u);
    if (cap <= DL_IV + DL_TAG + DL_HDR) return MW_ERR_RANGE;
    const size_t room = cap - (DL_IV + DL_TAG + DL_HDR);

    // The picture as stored: colour plane, then alpha when kept (the input
    // has the same layout, so it is a prefix of it).
    // Packed only when that is smaller than the plain planes.
    const size_t enc_cap = raw < room ? raw : room;
    uint8_t* pt = (uint8_t*)big_alloc(DL_HDR + enc_cap);
    uint8_t* f  = NULL;
    if (!pt) return MW_ERR_MEMORY;
    uint8_t flags = alpha ? MW_DEVLOGO_F_ALPHA : 0;
    size_t dlen;
    long z = mw_lz4_block_encode(px, raw, pt + DL_HDR, enc_cap);
    if (z > 0 && (size_t)z < raw) {
        flags |= MW_DEVLOGO_F_LZ4;
        dlen = (size_t)z;
    } else if (raw <= room) {
        memcpy(pt + DL_HDR, px, raw);
        dlen = raw;
    } else {
        free(pt);
        return MW_ERR_RANGE;
    }
    memcpy(pt, "MWLG", 4);
    pt[4] = 1;
    pt[5] = flags;
    put16(pt + 6, (uint32_t)w);
    put16(pt + 8, (uint32_t)h);
    put32(pt + 10, (uint32_t)dlen);
    pt[14] = pt[15] = 0;

    const size_t plen = DL_HDR + dlen, flen = DL_IV + DL_TAG + plen;
    uint8_t key[32];
    mw_err_t e = dl_key(key);
    if (e == MW_OK) {
        f = (uint8_t*)big_alloc(flen);
        if (!f) e = MW_ERR_MEMORY;
    }
    if (e == MW_OK) {
        mw_random_bytes(f, DL_IV);
        if (mw_aes256_gcm_encrypt(key, f, DL_IV, (const uint8_t*)DL_AAD, sizeof DL_AAD - 1,
                                  pt, plen, f + DL_IV + DL_TAG, f + DL_IV) != MW_AES_GCM_OK)
            e = MW_ERR_FORMAT;
    }
    if (e == MW_OK) e = mw_fstore_write(MW_DEVLOGO_NAME, f, flen);
    mw_memzero(key, sizeof key);
    free(pt);
    free(f);
    return e;
}

mw_err_t mw_devlogo_open(mw_devlogo_alloc_fn alloc, uint8_t** blob_out, size_t* len_out)
{
    if (!alloc || !blob_out || !len_out) return MW_ERR_INVALID_ARG;
    *blob_out = NULL;
    *len_out = 0;
    size_t flen = 0, got = 0;
    if (mw_fstore_size(MW_DEVLOGO_NAME, &flen) != MW_OK) return MW_ERR_IO;
    if (flen <= DL_IV + DL_TAG + DL_HDR || flen > MW_DEVLOGO_FILE_MAX) return MW_ERR_FORMAT;
    const size_t plen = flen - DL_IV - DL_TAG;
    uint8_t* f  = (uint8_t*)big_alloc(flen);
    uint8_t* pt = (uint8_t*)alloc(plen);
    uint8_t key[32];
    mw_err_t e = (f && pt) ? MW_OK : MW_ERR_MEMORY;
    if (e == MW_OK) {
        e = mw_fstore_read(MW_DEVLOGO_NAME, f, flen, &got);
        if (e == MW_OK && got != flen) e = MW_ERR_FORMAT;
    }
    if (e == MW_OK) e = dl_key(key);
    if (e == MW_OK &&
        mw_aes256_gcm_decrypt(key, f, DL_IV, (const uint8_t*)DL_AAD, sizeof DL_AAD - 1,
                              f + DL_IV + DL_TAG, plen, f + DL_IV, pt) != MW_AES_GCM_OK)
        e = MW_ERR_DECRYPT;
    mw_memzero(key, sizeof key);
    int w, h;
    if (e == MW_OK) e = mw_devlogo_info(pt, plen, &w, &h);
    free(f);
    if (e != MW_OK) {
        free(pt);
        return e;
    }
    *blob_out = pt;
    *len_out = plen;
    return MW_OK;
}

mw_err_t mw_devlogo_info(const uint8_t* blob, size_t len, int* w_out, int* h_out)
{
    if (!blob || !w_out || !h_out) return MW_ERR_INVALID_ARG;
    if (len <= DL_HDR) return MW_ERR_FORMAT;
    if (memcmp(blob, "MWLG", 4) != 0) return MW_ERR_MAGIC;
    if (blob[4] != 1) return MW_ERR_VERSION;
    const int w = get16(blob + 6), h = get16(blob + 8);
    if (w < 1 || h < 1 || w > MW_BMP_MAX_SIDE || h > MW_BMP_MAX_SIDE ||
        get32(blob + 10) != len - DL_HDR)
        return MW_ERR_FORMAT;
    *w_out = w;
    *h_out = h;
    return MW_OK;
}

mw_err_t mw_devlogo_unpack(const uint8_t* blob, size_t len, uint8_t* px)
{
    int w, h;
    mw_err_t e = mw_devlogo_info(blob, len, &w, &h);
    if (e != MW_OK) return e;
    if (!px) return MW_ERR_INVALID_ARG;
    const uint8_t flags = blob[5];
    const size_t dlen = len - DL_HDR;
    const size_t npx = (size_t)w * (size_t)h;
    const size_t raw = npx * ((flags & MW_DEVLOGO_F_ALPHA) ? 3u : 2u);
    if (flags & MW_DEVLOGO_F_LZ4) {
        if (mw_lz4_block_decode(blob + DL_HDR, dlen, px, raw) != (long)raw) return MW_ERR_FORMAT;
    } else {
        if (dlen != raw) return MW_ERR_FORMAT;
        memcpy(px, blob + DL_HDR, raw);
    }
    if (!(flags & MW_DEVLOGO_F_ALPHA)) memset(px + npx * 2u, 0xFF, npx);
    return MW_OK;
}

mw_err_t mw_devlogo_load(mw_devlogo_alloc_fn alloc, uint8_t** px_out, int* w_out, int* h_out)
{
    if (!alloc || !px_out || !w_out || !h_out) return MW_ERR_INVALID_ARG;
    *px_out = NULL;
    uint8_t* blob = NULL;
    size_t len = 0;
    int w = 0, h = 0;
    mw_err_t e = mw_devlogo_open(big_alloc, &blob, &len);
    if (e == MW_OK) e = mw_devlogo_info(blob, len, &w, &h);
    uint8_t* px = NULL;
    if (e == MW_OK) {
        px = (uint8_t*)alloc((size_t)w * (size_t)h * 3u);
        if (!px) e = MW_ERR_MEMORY;
    }
    if (e == MW_OK) e = mw_devlogo_unpack(blob, len, px);
    free(blob);
    if (e != MW_OK) {
        free(px);
        return e;
    }
    *px_out = px;
    *w_out = w;
    *h_out = h;
    return MW_OK;
}

mw_err_t mw_devlogo_remove(void)
{
    if (!mw_devlogo_present()) return MW_OK;
    return mw_fstore_remove(MW_DEVLOGO_NAME);
}
