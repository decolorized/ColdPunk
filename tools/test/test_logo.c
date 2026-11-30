// Monero logo rasteriser (src/ui/logo_raster.c, polygons from
// tools/svg2logo.py in src/ui/img_monero.c).
//
// SPDX-License-Identifier: MIT

#include "test_framework.h"
#include "ui/logo_raster.h"
#include "ui/img_monero.h"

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

#define ORANGE 0xFB20      // #FF6600 in RGB565
#define GREY   0x4A69      // #4C4C4C in RGB565
#define WHITE  0xFFFF

MW_TEST(test_sizes)
{
    CHECK_EQ_INT(mw_logo_pixel_bytes(96), 96 * 96 * 3);
    CHECK_EQ_INT(mw_logo_raster_bytes(96), 96 * 96 * 3 + 96 * 2 * MW_LOGO_SHAPES);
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
        // Inside the left stroke of the "M" (x 45..72 of 256): white
        // (svg2logo.py --backdrop FFFFFF), as in the official symbol.
        CHECK_EQ_INT(al(b, n, n * 58 / 256, n * 150 / 256), 255);
        CHECK_EQ_INT(px(b, n, n * 58 / 256, n * 150 / 256), WHITE);
        // The disc edge is anti-aliased: some partial alpha on row n/2.
        int partial = 0;
        for (int x = 0; x < n / 8; ++x) {
            const uint8_t a = al(b, n, x, n / 2);
            if (a > 0 && a < 255) partial++;
        }
        CHECK(partial >= 1);
        // No visible light halo from the white disc at the rim: rim pixels
        // of row n/3 (orange part) are pure orange, only their alpha varies.
        for (int x = 0; x < n / 8; ++x) {
            if (al(b, n, x, n / 3) == 0) continue;
            const uint16_t v = px(b, n, x, n / 3);
            CHECK_EQ_INT(v, ORANGE);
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

int main(void)
{
    RUN_TEST(test_sizes);
    RUN_TEST(test_shape_at_every_size);
    RUN_TEST(test_left_right_symmetry);
    return mw_test_summary();
}
