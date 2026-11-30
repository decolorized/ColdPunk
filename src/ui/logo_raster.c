// Scanline rasteriser for the Monero logo polygons (see logo_raster.h).
//
// Per pixel row: for each shape, 4 sub-scanlines cross the polygon edges;
// even-odd spans add their exact horizontal coverage (1/256 px) to a scratch
// row (full pixel = 4 * 64 = 256). The shape is then composited "over" what
// earlier shapes left in that row. Coordinates are fixed point 24.8 px.
#include "logo_raster.h"
#include "img_monero.h"

#include <string.h>

#define SUB      4                    // sub-scanlines per pixel row
#define MAX_X    (MW_LOGO_POINTS + 2) // crossings per sub-scanline (<= edges)

size_t mw_logo_pixel_bytes(int n) {
    return (n > 0) ? (size_t)n * (size_t)n * 3u : 0;
}

size_t mw_logo_raster_bytes(int n) {
    return (n > 0) ? mw_logo_pixel_bytes(n) + (size_t)n * 2u : 0;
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
    uint16_t* cov    = (uint16_t*)(void*)(buf + mw_logo_pixel_bytes(n));
    memset(buf, 0, mw_logo_pixel_bytes(n));

    for (int row = 0; row < n; ++row) {
        uint8_t* crow = colour + (size_t)row * n * 2u;
        uint8_t* arow = alpha + (size_t)row * n;
        for (int si = 0; si < MW_LOGO_SHAPES; ++si) {
            const mw_logo_shape_t* s = &mw_logo_shapes[si];
            memset(cov, 0, (size_t)n * 2u);
            shape_row(s, n, row, cov);
            const uint32_t sr = (s->rgb >> 16) & 0xFF, sg = (s->rgb >> 8) & 0xFF, sb = s->rgb & 0xFF;
            for (int x = 0; x < n; ++x) {
                uint32_t a = cov[x] >= 256 ? 255u : cov[x];
                if (!a) continue;
                uint32_t r = sr, g = sg, b = sb;
                const uint32_t da = arow[x];
                uint32_t oa = a;
                if (da && a < 255) {                 // "over" an earlier shape's edge
                    const uint16_t v = (uint16_t)(crow[2 * x] | (crow[2 * x + 1] << 8));
                    const uint32_t dr = ((v >> 11) & 0x1F) * 255 / 31;
                    const uint32_t dg = ((v >> 5) & 0x3F) * 255 / 63;
                    const uint32_t db = (v & 0x1F) * 255 / 31;
                    const uint32_t dw = da * (255 - a) / 255;
                    oa = a + dw;
                    r = (sr * a + dr * dw) / oa;
                    g = (sg * a + dg * dw) / oa;
                    b = (sb * a + db * dw) / oa;
                }
                const uint16_t v = (uint16_t)(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
                crow[2 * x]     = (uint8_t)(v & 0xFF);
                crow[2 * x + 1] = (uint8_t)(v >> 8);
                arow[x] = (uint8_t)(oa > 255 ? 255 : oa);
            }
        }
    }
    return 0;
}
