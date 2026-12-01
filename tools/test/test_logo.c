// Monero logos: the round symbol's rasteriser (src/ui/logo_raster.c,
// polygons from tools/svg2logo.py in src/ui/img_monero.c), the vector heart
// (src/ui/heart_raster.c, tools/svgheart2c.py -> src/ui/img_heart.c), the
// punk (heart_raster.c, tools/svgpunk2c.py -> src/ui/img_punk.c) and the
// LZ4 block decoder of the sticker logo (src/ui/lz4_block.c).
//
// SPDX-License-Identifier: MIT

#include "test_framework.h"
#include "ui/logo_raster.h"
#include "ui/img_monero.h"
#include "ui/lz4_block.h"
#include "ui/heart_raster.h"

#include <stdlib.h>
#include <string.h>

static uint8_t* draw(int n)
{
    uint8_t* b = (uint8_t*)malloc(mw_logo_raster_bytes(n));
    CHECK(b != NULL);
    if (b) memset(b, 0xA5, mw_logo_raster_bytes(n));      // garbage in
    CHECK_EQ_INT(mw_logo_raster(b, n), 0);
    return b;
}

static uint16_t px(const uint8_t* b, int n, int x, int y)
{
    const size_t i = (size_t)y * n + x;
    return (uint16_t)(b[2 * i] | (b[2 * i + 1] << 8));
}

static uint8_t al(const uint8_t* b, int n, int x, int y)
{
    return b[(size_t)n * n * 2 + (size_t)y * n + x];
}

// The colours of the old res/monero.png logo (svg2logo.py --fill/--edge).
#define ORANGE 0xF344      // #F16822 in RGB565
#define GREY   0x4A69      // #4D4D4D
#define RIM    0xB263      // #B54E1A, the orange part's darker inner rim

MW_TEST(test_sizes)
{
    CHECK_EQ_INT(mw_logo_pixel_bytes(96), 96 * 96 * 3);
    CHECK_EQ_INT(mw_logo_raster_bytes(96), 96 * 96 * 3 + 96 * 2 * MW_LOGO_SHAPES);
    // 0.3.20: the scratch rows start 4-byte aligned for an odd size too.
    CHECK_EQ_INT(mw_logo_raster_bytes(97), ((97 * 97 * 3 + 3) & ~3) + 97 * 2 * MW_LOGO_SHAPES);
    CHECK_EQ_INT(mw_logo_raster(NULL, 96), -1);
    uint8_t one[16];
    CHECK_EQ_INT(mw_logo_raster(one, 4), -1);
    CHECK_EQ_INT(mw_logo_raster(one, MW_LOGO_MAX_PX + 1), -1);
}

MW_TEST(test_shape_at_every_size)
{
    static const int sizes[] = { 48, 96, 160, 200, 256, 320, MW_LOGO_MAX_PX };
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
        const int n = sizes[k];
        uint8_t* b = draw(n);
        if (!b) continue;
        // Corners lie outside the circle: fully transparent, colour cleared.
        CHECK_EQ_INT(al(b, n, 0, 0), 0);
        CHECK_EQ_INT(px(b, n, 0, 0), 0);
        CHECK_EQ_INT(al(b, n, n - 1, n - 1), 0);
        // Top of the disc: solid orange.
        CHECK_EQ_INT(al(b, n, n / 2, n / 10), 255);
        CHECK_EQ_INT(px(b, n, n / 2, n / 10), ORANGE);
        // Bottom band: solid grey.
        CHECK_EQ_INT(al(b, n, n / 2, n * 9 / 10), 255);
        CHECK_EQ_INT(px(b, n, n / 2, n * 9 / 10), GREY);
        // Inside the left stroke of the "M" (x 45..72 of 256): see-through,
        // as in the old PNG logo.
        CHECK_EQ_INT(al(b, n, n * 58 / 256, n * 150 / 256), 0);
        // The disc edge is anti-aliased: some partial alpha on row n/2.
        int partial = 0;
        for (int x = 0; x < n / 8; ++x) {
            const uint8_t a = al(b, n, x, n / 2);
            if (a > 0 && a < 255) partial++;
        }
        CHECK(partial >= 1);
        // The outer edge of row n/3 (orange part) is the dark rim: pure rim
        // colour, only its alpha varies (nothing lighter shows through).
        for (int x = 0; x < n / 2; ++x) {
            const uint8_t a = al(b, n, x, n / 3);
            if (a == 0) continue;
            CHECK_EQ_INT(px(b, n, x, n / 3), RIM);
            if (a == 255) break;
        }
        free(b);
    }
}

MW_TEST(test_left_right_symmetry)
{
    const int n = 160;
    uint8_t* b = draw(n);
    if (!b) return;
    int worst = 0;
    for (int y = 0; y < n; ++y) {
        for (int x = 0; x < n / 2; ++x) {
            int d = (int)al(b, n, x, y) - (int)al(b, n, n - 1 - x, y);
            if (d < 0) d = -d;
            if (d > worst) worst = d;
        }
    }
    CHECK(worst <= 48);    // the SVG itself is symmetric to ~0.003 units
    free(b);
}

// ---- the vector heart ------------------------------------------------------
static uint8_t* draw_heart(int n)
{
    uint8_t* b = (uint8_t*)malloc(mw_heart_raster_bytes(n));
    CHECK(b != NULL);
    if (b) memset(b, 0xA5, mw_heart_raster_bytes(n));
    CHECK_EQ_INT(mw_heart_raster(b, n), 0);
    return b;
}

MW_TEST(test_heart_sizes)
{
    CHECK_EQ_INT(mw_heart_raster(NULL, 96), -1);
    uint8_t one[16];
    CHECK_EQ_INT(mw_heart_raster(one, 4), -1);
    CHECK_EQ_INT(mw_heart_raster(one, MW_HEART_MAX_PX + 1), -1);
    CHECK(mw_heart_raster_bytes(97) >= (size_t)97 * 97 * 3 + 97 * 10);
}

MW_TEST(test_heart_at_every_size)
{
    static const int sizes[] = { 64, 96, 97, 160, 256, 320, MW_HEART_MAX_PX };
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
        const int n = sizes[k];
        uint8_t* b = draw_heart(n);
        if (!b) continue;
        // Outside the heart (corners, top centre notch, the sides): clear.
        CHECK_EQ_INT(al(b, n, 0, 0), 0);
        CHECK_EQ_INT(px(b, n, 0, 0), 0);
        CHECK_EQ_INT(al(b, n, n / 2, n / 20), 0);
        CHECK_EQ_INT(al(b, n, n / 50, n / 2), 0);
        // The white M (left stroke) and its bar: opaque white.
        CHECK_EQ_INT(al(b, n, n * 3 / 10, n * 42 / 100), 255);
        CHECK_EQ_INT(px(b, n, n * 3 / 10, n * 42 / 100), 0xFFFF);
        CHECK_EQ_INT(px(b, n, n / 2, n * 6 / 10), 0xFFFF);
        // Upper right lobe: the theme accent (orange: lots of red, some
        // green, little blue), opaque.
        {
            const uint16_t v = px(b, n, n * 3 / 4, n / 4);
            CHECK_EQ_INT(al(b, n, n * 3 / 4, n / 4), 255);
            CHECK((v >> 11) >= 28);
            CHECK(((v >> 5) & 63) >= 25 && ((v >> 5) & 63) <= 48);
            CHECK((v & 31) <= 18);
        }
        // Lower part: dark theme grey, opaque.
        {
            const uint16_t v = px(b, n, n / 2, n * 85 / 100);
            CHECK_EQ_INT(al(b, n, n / 2, n * 85 / 100), 255);
            CHECK((v >> 11) <= 8);
        }
        // The rim is anti-aliased: some partial alpha on row n/2.
        int partial = 0;
        for (int x = 0; x < n / 6; ++x) {
            const uint8_t a = al(b, n, x, n / 2);
            if (a > 0 && a < 255) partial++;
        }
        CHECK(partial >= 1);
        free(b);
    }
}

// ---- the punk (res/CryptoPunks.svg) -----------------------------------------
MW_TEST(test_punk_at_every_size)
{
    CHECK_EQ_INT(mw_punk_raster(NULL, 96), -1);
    uint8_t one[16];
    CHECK_EQ_INT(mw_punk_raster(one, 4), -1);
    CHECK_EQ_INT(mw_punk_raster(one, MW_HEART_MAX_PX + 1), -1);
    // RGB565 of the three colours of tools/svgpunk2c.py PALETTE.
    const uint16_t accent = (uint16_t)(((0xFF & 0xF8) << 8) | ((0x7A & 0xFC) << 3) | (0x1A >> 3));
    const uint16_t light  = (uint16_t)(((0xBD & 0xF8) << 8) | ((0xBD & 0xFC) << 3) | (0xC8 >> 3));
    const uint16_t dark   = (uint16_t)(((0x42 & 0xF8) << 8) | ((0x42 & 0xFC) << 3) | (0x4D >> 3));
    static const int sizes[] = { 64, 96, 97, 160, 256, 320, MW_HEART_MAX_PX };
    for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
        const int n = sizes[k];
        uint8_t* b = (uint8_t*)malloc(mw_heart_raster_bytes(n));
        CHECK(b != NULL);
        if (!b) continue;
        memset(b, 0xA5, mw_heart_raster_bytes(n));
        CHECK_EQ_INT(mw_punk_raster(b, n), 0);
        // No background: the corners and the edges are clear.
        CHECK_EQ_INT(al(b, n, 0, 0), 0);
        CHECK_EQ_INT(al(b, n, n - 1, n - 1), 0);
        CHECK_EQ_INT(al(b, n, 0, n / 2), 0);
        CHECK_EQ_INT(al(b, n, n / 2, 0), 0);
        // Every opaque pixel is one of the three colours, each of them there.
        int na = 0, nl = 0, nd = 0, other = 0, partial = 0;
        for (int y = 0; y < n; ++y)
            for (int x = 0; x < n; ++x) {
                const uint8_t a = al(b, n, x, y);
                if (a > 0 && a < 255) partial++;
                if (a != 255) continue;
                const uint16_t v = px(b, n, x, y);
                if (v == accent) na++;
                else if (v == light) nl++;
                else if (v == dark) nd++;
                else other++;
            }
        CHECK_EQ_INT(other, 0);
        CHECK(na > n * n / 100);
        CHECK(nl > n * n / 100);
        CHECK(nd > n * n / 100);
        CHECK(partial >= 1);
        free(b);
    }
}

// One LZ4 block (python: lz4.block.compress(data, store_size=False)) of
// "ColdPunk " * 6 + bytes 0..19 + 300 zero bytes: literals, an overlapping
// match and a long match with 255-run length bytes.
static const uint8_t LZ4_IN[] = { 0x9f,0x43,0x6f,0x6c,0x64,0x50,0x75,0x6e,0x6b,0x20,0x09,0x00,0x1a,0xff,0x06,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x00,0x01,0x00,0xff,0x14,0x50,0x00,0x00,0x00,0x00,0x00 };

MW_TEST(test_lz4_block)
{
    uint8_t want[374], got[374];
    size_t k = 0;
    for (int i = 0; i < 6; ++i) { memcpy(want + k, "ColdPunk ", 9); k += 9; }
    for (int i = 0; i < 20; ++i) want[k++] = (uint8_t)i;
    memset(want + k, 0, 300); k += 300;
    CHECK_EQ_INT(k, sizeof want);
    CHECK_EQ_INT(mw_lz4_block_decode(LZ4_IN, sizeof LZ4_IN, got, sizeof got), (long)sizeof want);
    CHECK_EQ_MEM(got, want, sizeof want);
    // One byte short of room, a cut block, a bad offset: refused.
    CHECK_EQ_INT(mw_lz4_block_decode(LZ4_IN, sizeof LZ4_IN, got, sizeof got - 1), -1);
    CHECK_EQ_INT(mw_lz4_block_decode(LZ4_IN, sizeof LZ4_IN - 3, got, sizeof got), -1);
    uint8_t bad[sizeof LZ4_IN];
    memcpy(bad, LZ4_IN, sizeof bad);
    for (size_t i = 0; i < sizeof bad; ++i) {            // never past the buffers
        bad[i] ^= 0x5A;
        (void)mw_lz4_block_decode(bad, sizeof bad, got, sizeof got);
        bad[i] ^= 0x5A;
    }
    CHECK_EQ_INT(mw_lz4_block_decode(LZ4_IN, 0, got, sizeof got), 0);
}

int main(void)
{
    RUN_TEST(test_sizes);
    RUN_TEST(test_shape_at_every_size);
    RUN_TEST(test_left_right_symmetry);
    RUN_TEST(test_heart_sizes);
    RUN_TEST(test_heart_at_every_size);
    RUN_TEST(test_punk_at_every_size);
    RUN_TEST(test_lz4_block);
    return mw_test_summary();
}
