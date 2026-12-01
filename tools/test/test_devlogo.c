// The device's own logo (src/wallet/dev_logo.c): the BMP decoder, the LZ4
// block encoder (src/ui/lz4_block.c) and the sealed "logo" file.
//
// SPDX-License-Identifier: MIT

#include "test_framework.h"
#include "wallet/dev_logo.h"
#include "wallet/file_store.h"
#include "ui/lz4_block.h"

#include <stdlib.h>
#include <string.h>

void mw_host_store_set_dir(const char* dir);
void mw_host_fstore_set_free(size_t n);
#define STORE_DIR "./.mw_test_devlogo_store"

// ---- an in-memory BMP ------------------------------------------------------
typedef struct { const uint8_t* p; size_t n, o; } mem_t;

static mw_err_t mem_read(void* ctx, uint8_t* buf, size_t len)
{
    mem_t* m = (mem_t*)ctx;
    if (len > m->n - m->o) return MW_ERR_IO;
    memcpy(buf, m->p + m->o, len);
    m->o += len;
    return MW_OK;
}

static void p16(uint8_t* p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void p32(uint8_t* p, uint32_t v) { p16(p, v); p16(p + 2, v >> 16); }

// The test picture: left half red, right half blue, a green bottom quarter
// (in picture rows, top = 0); alpha (32-bit) 0 in the top quarter.
static void colour_at(int x, int y, int W, int H, uint8_t* r, uint8_t* g, uint8_t* b, uint8_t* a)
{
    *a = (y < H / 4) ? 0 : 255;
    if (y >= H * 3 / 4) { *r = 0; *g = 255; *b = 0; return; }
    if (x < W / 2)      { *r = 255; *g = 0; *b = 0; }
    else                { *r = 0; *g = 0; *b = 255; }
}

// bpp 24, 32 (V4 header with an alpha mask), 16 (565 BITFIELDS, 40-byte
// header + masks), 8 (palette of 3 + black), 1 (palette: black / white,
// white where the picture is not red). top_down: negative height.
static uint8_t* make_bmp(int W, int H, int bpp, bool top_down, size_t* len)
{
    const uint32_t dib = bpp == 32 ? 108u : 40u;
    const uint32_t masks = bpp == 16 ? 12u : 0u;
    const uint32_t pal = bpp == 8 ? 4u * 4u : bpp == 1 ? 2u * 4u : 0u;
    const uint32_t off = 14u + dib + masks + pal;
    const size_t stride = (((size_t)bpp * W + 31) / 32) * 4;
    *len = off + stride * H;
    uint8_t* f = (uint8_t*)calloc(1, *len);
    f[0] = 'B'; f[1] = 'M';
    p32(f + 2, (uint32_t)*len);
    p32(f + 10, off);
    uint8_t* d = f + 14;
    p32(d, dib);
    p32(d + 4, (uint32_t)W);
    p32(d + 8, (uint32_t)(top_down ? -H : H));
    p16(d + 12, 1);
    p16(d + 14, (uint32_t)bpp);
    p32(d + 16, (bpp == 16 || bpp == 32) ? 3u : 0u);
    if (bpp == 8) p32(d + 32, 4);
    if (bpp == 32) {
        p32(d + 40, 0x00FF0000u); p32(d + 44, 0x0000FF00u);
        p32(d + 48, 0x000000FFu); p32(d + 52, 0xFF000000u);
    }
    if (bpp == 16) {
        p32(f + 14 + dib, 0xF800u); p32(f + 18 + dib, 0x07E0u); p32(f + 22 + dib, 0x001Fu);
    }
    uint8_t* pp = f + 14 + dib + masks;
    if (bpp == 8) {      // BGR0: red, blue, green, black
        pp[2] = 255; pp[4] = 255; pp[9] = 255;
    }
    if (bpp == 1) { pp[4] = pp[5] = pp[6] = 255; }
    for (int fy = 0; fy < H; fy++) {
        const int y = top_down ? fy : H - 1 - fy;
        uint8_t* row = f + off + stride * (size_t)fy;
        for (int x = 0; x < W; x++) {
            uint8_t r, g, b, a;
            colour_at(x, y, W, H, &r, &g, &b, &a);
            switch (bpp) {
            case 24: row[3 * x] = b; row[3 * x + 1] = g; row[3 * x + 2] = r; break;
            case 32: p32(row + 4 * x, ((uint32_t)a << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | b); break;
            case 16: p16(row + 2 * x, ((uint32_t)(r >> 3) << 11) | ((uint32_t)(g >> 2) << 5) | (b >> 3)); break;
            case 8:  row[x] = r ? 0 : b ? 1 : 2; break;
            case 1:  if (!r) row[x >> 3] |= (uint8_t)(0x80 >> (x & 7)); break;
            }
        }
    }
    return f;
}

static uint16_t px565(const uint8_t* o, int w, int x, int y)
{
    const size_t k = (size_t)y * w + x;
    return (uint16_t)(o[2 * k] | (o[2 * k + 1] << 8));
}
static uint8_t pxa(const uint8_t* o, int w, int h, int x, int y)
{
    return o[(size_t)w * h * 2 + (size_t)y * w + x];
}

#define RED565   0xF800
#define BLUE565  0x001F
#define GREEN565 0x07E0
#define WHITE565 0xFFFF

static int fit(const uint8_t* bmp, size_t n, int side, uint8_t* out, int* w, int* h, bool* al)
{
    mem_t m = { bmp, n, 0 };
    return mw_bmp_fit(mem_read, &m, side, out, w, h, al);
}

// The colours land where they belong, at full size and reduced.
static void check_picture(int bpp, bool top_down, int W, int H, int side)
{
    size_t n = 0;
    uint8_t* bmp = make_bmp(W, H, bpp, top_down, &n);
    uint8_t* out = (uint8_t*)malloc((size_t)side * side * 3);
    int w = 0, h = 0;
    bool al = false;
    CHECK_EQ_INT(fit(bmp, n, side, out, &w, &h, &al), MW_OK);
    const int big = W > H ? W : H;
    const int want = big < side ? big : side;
    CHECK_EQ_INT(W >= H ? w : h, want);
    // Points well inside each region.
    const int ym = h * 5 / 8, yb = h * 7 / 8, yt = h / 8;
    const uint16_t left = bpp == 1 ? 0x0000 : RED565;
    const uint16_t right = bpp == 1 ? WHITE565 : BLUE565;
    const uint16_t bottom = bpp == 1 ? WHITE565 : GREEN565;
    CHECK_EQ_INT(px565(out, w, w / 4, ym), left);
    CHECK_EQ_INT(px565(out, w, w * 3 / 4, ym), right);
    CHECK_EQ_INT(px565(out, w, w / 2, yb), bottom);
    CHECK_EQ_INT(pxa(out, w, h, w / 4, ym), 255);
    if (bpp == 32) {
        CHECK(al);
        CHECK_EQ_INT(pxa(out, w, h, w / 4, yt), 0);
    } else {
        CHECK(!al);
        CHECK_EQ_INT(pxa(out, w, h, w / 4, yt), 255);
        CHECK_EQ_INT(px565(out, w, w / 4, yt), left);
    }
    free(out);
    free(bmp);
}

MW_TEST(test_bmp_depths)
{
    const int bpps[] = { 24, 32, 16, 8, 1 };
    for (size_t i = 0; i < sizeof bpps / sizeof bpps[0]; i++) {
        check_picture(bpps[i], false, 64, 48, 160);      // kept as it is
        check_picture(bpps[i], true, 64, 48, 160);
        check_picture(bpps[i], false, 403, 301, 96);     // reduced, odd sizes
        check_picture(bpps[i], true, 120, 333, 64);      // taller than wide
    }
}

// 32-bit BI_RGB: the fourth byte is alpha when some pixel has it.
MW_TEST(test_bmp_rgb32_alpha)
{
    size_t n = 0;
    uint8_t* bmp = make_bmp(64, 64, 32, false, &n);
    uint8_t* out = (uint8_t*)malloc(64 * 64 * 3);
    int w, h;
    bool al = false;
    // make_bmp wrote a V4 header with masks; turn it into BI_RGB.
    p32(bmp + 14 + 16, 0);
    CHECK_EQ_INT(fit(bmp, n, 64, out, &w, &h, &al), MW_OK);
    CHECK(al);
    CHECK_EQ_INT(pxa(out, w, h, 10, 2), 0);
    CHECK_EQ_INT(pxa(out, w, h, 10, 40), 255);
    // Alpha 0 everywhere: opaque, colours kept.
    const uint32_t off = 14u + 108u;
    for (size_t i = off + 3; i < n; i += 4) bmp[i] = 0;
    CHECK_EQ_INT(fit(bmp, n, 64, out, &w, &h, &al), MW_OK);
    CHECK(!al);
    CHECK_EQ_INT(pxa(out, w, h, 10, 2), 255);
    CHECK_EQ_INT(px565(out, w, 10, 2), RED565);
    free(out);
    free(bmp);
}

MW_TEST(test_bmp_refused)
{
    size_t n = 0;
    uint8_t* bmp = make_bmp(40, 30, 24, false, &n);
    uint8_t* out = (uint8_t*)malloc(160 * 160 * 3);
    int w, h;
    bool al;
    uint8_t* c = (uint8_t*)malloc(n);

    memcpy(c, bmp, n); c[0] = 'P';
    CHECK_EQ_INT(fit(c, n, 160, out, &w, &h, &al), MW_ERR_MAGIC);
    memcpy(c, bmp, n); p32(c + 14 + 16, 1);                 // RLE8
    CHECK_EQ_INT(fit(c, n, 160, out, &w, &h, &al), MW_ERR_NOT_SUPPORTED);
    memcpy(c, bmp, n); p16(c + 14 + 14, 12);                // 12 bits
    CHECK_EQ_INT(fit(c, n, 160, out, &w, &h, &al), MW_ERR_NOT_SUPPORTED);
    memcpy(c, bmp, n); p32(c + 14 + 4, 5000);               // too wide
    CHECK_EQ_INT(fit(c, n, 160, out, &w, &h, &al), MW_ERR_RANGE);
    memcpy(c, bmp, n); p32(c + 14 + 4, 0);
    CHECK_EQ_INT(fit(c, n, 160, out, &w, &h, &al), MW_ERR_RANGE);
    memcpy(c, bmp, n); p32(c + 10, 20);                     // pixels inside the header
    CHECK_EQ_INT(fit(c, n, 160, out, &w, &h, &al), MW_ERR_FORMAT);
    CHECK_EQ_INT(fit(bmp, n - 7, 160, out, &w, &h, &al), MW_ERR_IO);   // cut short
    CHECK_EQ_INT(fit(bmp, 20, 160, out, &w, &h, &al), MW_ERR_IO);
    free(c);
    free(out);
    free(bmp);
}

MW_TEST(test_lz4_encode)
{
    const size_t sizes[] = { 0, 1, 5, 12, 13, 100, 70000, 196608 };
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; k++) {
        const size_t n = sizes[k];
        for (int kind = 0; kind < 3; kind++) {
            uint8_t* src = (uint8_t*)malloc(n + 1);
            for (size_t i = 0; i < n; i++) {
                src[i] = kind == 0 ? (uint8_t)(rand() & 0xFF)          // noise
                       : kind == 1 ? (uint8_t)((i / 300) & 3)          // long runs
                                   : (uint8_t)(i % 7 == 0 ? (size_t)rand() : i % 13);
            }
            const size_t cap = n + n / 255 + 16;
            uint8_t* z = (uint8_t*)malloc(cap);
            uint8_t* back = (uint8_t*)malloc(n + 1);
            const long zn = mw_lz4_block_encode(src, n, z, cap);
            CHECK(zn > 0);
            CHECK_EQ_INT(mw_lz4_block_decode(z, (size_t)zn, back, n), (long)n);
            CHECK(memcmp(src, back, n) == 0);
            if (kind == 1 && n > 1000) CHECK((size_t)zn < n / 20);
            if (n > 100) CHECK_EQ_INT(mw_lz4_block_encode(src, n, z, 10), -1);   // too small
            free(src); free(z); free(back);
        }
    }
}

MW_TEST(test_devlogo_file)
{
    mw_host_store_set_dir(STORE_DIR);
    CHECK_EQ_INT(mw_fstore_init(), MW_OK);
    (void)mw_devlogo_remove();
    CHECK(!mw_devlogo_present());
    uint8_t* px = NULL;
    int w = 0, h = 0;
    CHECK_EQ_INT(mw_devlogo_load(malloc, &px, &w, &h), MW_ERR_IO);
    CHECK_EQ_INT((long)mw_devlogo_room(), (long)MW_DEVLOGO_FILE_MAX);

    // A picture that packs well, with alpha, at 256 px.
    size_t n = 0;
    uint8_t* bmp = make_bmp(512, 512, 32, false, &n);
    uint8_t* pic = (uint8_t*)malloc(256 * 256 * 3);
    bool al = false;
    CHECK_EQ_INT(fit(bmp, n, 256, pic, &w, &h, &al), MW_OK);
    CHECK(al);
    CHECK_EQ_INT(mw_devlogo_save(pic, w, h, al, MW_DEVLOGO_FILE_MAX), MW_OK);
    CHECK(mw_devlogo_present());
    size_t flen = 0;
    CHECK_EQ_INT(mw_fstore_size(MW_DEVLOGO_NAME, &flen), MW_OK);
    CHECK(flen < 8192);                                    // packed
    CHECK_EQ_INT(mw_devlogo_load(malloc, &px, &w, &h), MW_OK);
    CHECK_EQ_INT(w, 256);
    CHECK_EQ_INT(h, 256);
    CHECK(px && memcmp(px, pic, 256 * 256 * 3) == 0);
    free(px);
    // The file says nothing in the clear.
    uint8_t* f = (uint8_t*)malloc(flen);
    size_t got = 0;
    CHECK_EQ_INT(mw_fstore_read(MW_DEVLOGO_NAME, f, flen, &got), MW_OK);
    bool clear = false;
    for (size_t i = 0; i + 4 <= flen; i++) clear = clear || memcmp(f + i, "MWLG", 4) == 0;
    CHECK(!clear);
    // A changed byte: does not open.
    f[flen / 2] ^= 1;
    CHECK_EQ_INT(mw_fstore_write(MW_DEVLOGO_NAME, f, flen), MW_OK);
    CHECK_EQ_INT(mw_devlogo_load(malloc, &px, &w, &h), MW_ERR_DECRYPT);
    free(f);

    // Noise without alpha: stored plain (2 bytes a pixel), refused when the
    // file may not be that large.
    for (size_t i = 0; i < 100u * 100u * 2u; i++) pic[i] = (uint8_t)rand();
    CHECK_EQ_INT(mw_devlogo_save(pic, 100, 100, false, 10000), MW_ERR_RANGE);
    CHECK_EQ_INT(mw_devlogo_save(pic, 100, 100, false, MW_DEVLOGO_FILE_MAX), MW_OK);
    CHECK_EQ_INT(mw_devlogo_load(malloc, &px, &w, &h), MW_OK);
    CHECK_EQ_INT(w, 100);
    CHECK(px && memcmp(px, pic, 100 * 100 * 2) == 0);
    bool opaque = px != NULL;
    for (size_t i = 0; px && i < 100u * 100u; i++) opaque = opaque && px[20000 + i] == 255;
    CHECK(opaque);
    free(px);

    // Little room: none at all below 2 KiB after the reserve.
    mw_host_fstore_set_free(1024);
    CHECK_EQ_INT((long)mw_devlogo_room(), 0);
    mw_host_fstore_set_free((size_t)64 * 1024 * 1024);

    CHECK_EQ_INT(mw_devlogo_remove(), MW_OK);
    CHECK(!mw_devlogo_present());
    CHECK_EQ_INT(mw_devlogo_remove(), MW_OK);
    free(pic);
    free(bmp);
}

int main(void)
{
    RUN_TEST(test_bmp_depths);
    RUN_TEST(test_bmp_rgb32_alpha);
    RUN_TEST(test_bmp_refused);
    RUN_TEST(test_lz4_encode);
    RUN_TEST(test_devlogo_file);
    return mw_test_summary();
}
