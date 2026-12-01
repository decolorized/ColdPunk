// Scanline rasteriser for the Monero logo polygons (see logo_raster.h).
//
// Per pixel row: every shape gets its own coverage row: 4 sub-scanlines cross
// the polygon edges and even-odd spans add their exact horizontal coverage
// (1/256 px; full pixel = 4 * 64 = 256). The shapes are then mixed top-down,
// each one taking only the coverage the shapes above it have not claimed.
// That keeps a shape underneath from showing through an edge it shares with
// a shape above (the white backdrop disc at the orange rim): plain "over"
// compositing would leave a light seam there. It assumes the shapes above
// one another do not meet inside one pixel, which holds for this logo (the
// orange and grey parts are 26/256 of the size apart).
// Coordinates are fixed point 24.8 px.
#include "logo_select.h"
#if MW_LOGO_HAS_VECTOR

#include "logo_raster.h"
#include "img_monero.h"

#include <string.h>

#define SUB      4                    // sub-scanlines per pixel row
#define MAX_X    (MW_LOGO_POINTS + 2) // crossings per sub-scanline (<= edges)

size_t mw_logo_pixel_bytes(int n) {
    return (n > 0) ? (size_t)n * (size_t)n * 3u : 0;
}

// Scratch rows after the pixels, 4-byte aligned (n*n*3 is odd for an odd n;
// unaligned uint16_t access before 0.3.20).
static size_t scratch_at(int n) { return (mw_logo_pixel_bytes(n) + 3u) & ~(size_t)3u; }

size_t mw_logo_raster_bytes(int n) {
    return (n > 0) ? scratch_at(n) + (size_t)n * 2u * MW_LOGO_SHAPES : 0;
}

// Point k scaled to an n px square, 1/256 px units.
static inline int32_t fx(int k, int n) { return (int32_t)mw_logo_points[k][0] * n * 256 / MW_LOGO_UNITS; }
static inline int32_t fy(int k, int n) { return (int32_t)mw_logo_points[k][1] * n * 256 / MW_LOGO_UNITS; }

// Adds the coverage of [a, b) (1/256 px) on one sub-scanline: 64 per full pixel.
static void span(uint16_t* cov, int n, int32_t a, int32_t b) {
    if (a < 0) a = 0;
    if (b > n * 256) b = n * 256;
    if (b <= a) return;
    int ia = a >> 8, ib = b >> 8;
    if (ia == ib) { cov[ia] += (uint16_t)((b - a) >> 2); return; }
    cov[ia] += (uint16_t)((256 - (a & 255)) >> 2);
    for (int i = ia + 1; i < ib; ++i) cov[i] += 64;
    if (ib < n) cov[ib] += (uint16_t)((b & 255) >> 2);
}

static void shape_row(const mw_logo_shape_t* s, int n, int row, uint16_t* cov) {
    int32_t xs[MAX_X];
    for (int j = 0; j < SUB; ++j) {
        const int32_t ys = row * 256 + j * (256 / SUB) + (256 / SUB) / 2;
        int nx = 0;
        for (int e = 0; e < s->count; ++e) {
            const int k0 = s->first + e;
            const int k1 = s->first + ((e + 1 == s->count) ? 0 : e + 1);
            const int32_t y0 = fy(k0, n), y1 = fy(k1, n);
            if (!((y0 <= ys && ys < y1) || (y1 <= ys && ys < y0))) continue;
            const int32_t x0 = fx(k0, n), x1 = fx(k1, n);
            const int32_t x = x0 + (int32_t)((int64_t)(ys - y0) * (x1 - x0) / (y1 - y0));
            if (nx < MAX_X) {                        // insertion sort
                int i = nx++;
                while (i > 0 && xs[i - 1] > x) { xs[i] = xs[i - 1]; --i; }
                xs[i] = x;
            }
        }
        for (int i = 0; i + 1 < nx; i += 2) span(cov, n, xs[i], xs[i + 1]);
    }
}

int mw_logo_raster(uint8_t* buf, int n) {
    if (!buf || n < 8 || n > MW_LOGO_MAX_PX) return -1;
    uint8_t*  colour = buf;                                   // n*n*2
    uint8_t*  alpha  = buf + (size_t)n * n * 2u;              // n*n
    uint16_t* cov    = (uint16_t*)(void*)(buf + scratch_at(n));   // SHAPES rows
    memset(buf, 0, mw_logo_pixel_bytes(n));

    for (int row = 0; row < n; ++row) {
        memset(cov, 0, (size_t)n * 2u * MW_LOGO_SHAPES);
        for (int si = 0; si < MW_LOGO_SHAPES; ++si) {
            shape_row(&mw_logo_shapes[si], n, row, cov + (size_t)si * n);
        }
        uint8_t* crow = colour + (size_t)row * n * 2u;
        uint8_t* arow = alpha + (size_t)row * n;
        for (int x = 0; x < n; ++x) {
            uint32_t used = 0, r = 0, g = 0, b = 0;           // weights of 256
            for (int si = MW_LOGO_SHAPES - 1; si >= 0 && used < 256; --si) {
                uint32_t c = cov[(size_t)si * n + x];
                if (c > 256) c = 256;
                if (c <= used) continue;
                uint32_t w = c - used;
                if (w > 256 - used) w = 256 - used;
                const uint32_t rgb = mw_logo_shapes[si].rgb;
                r += ((rgb >> 16) & 0xFF) * w;
                g += ((rgb >> 8) & 0xFF) * w;
                b += (rgb & 0xFF) * w;
                used += w;
            }
            if (!used) continue;
            r /= used; g /= used; b /= used;
            const uint16_t v = (uint16_t)(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
            crow[2 * x]     = (uint8_t)(v & 0xFF);
            crow[2 * x + 1] = (uint8_t)(v >> 8);
            arow[x] = (uint8_t)(used >= 256 ? 255 : used);
        }
    }
    return 0;
}

#endif  // MW_LOGO_HAS_VECTOR
