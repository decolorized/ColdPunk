// Scanline rasteriser for the vector heart and the punk (see heart_raster.h).
//
// Per pixel row and shape: 4 sub-scanlines cross the shape's ring edges and
// the even-odd spans add their exact horizontal coverage (1/256 px, a full
// pixel = 256). The shape's paint is one colour per row: a flat colour, or
// a gradient that runs straight down, taken at the row's centre (all the
// gradients of sticker.svg are vertical; tools/svgheart2c.py refuses
// others). Shapes are composited "over" in order into a premultiplied row,
// which then becomes RGB565 + alpha. Clipping was done by the generator.
// Coordinates are fixed point 24.8 px.
#include "logo_select.h"
#if MW_LOGO_HAS_VECTOR

#include "heart_raster.h"
#include "img_heart.h"
#include "img_punk.h"

#include <string.h>

#define SUB 4                                 // sub-scanlines per pixel row

// One picture's data (img_heart.c, img_punk.c: the same format).
typedef struct {
    const mw_heart_shape_t* shapes;
    const mw_heart_ring_t*  rings;
    const mw_heart_stop_t*  stops;
    const int16_t         (*points)[2];
    int                     nshapes;
} vec_img_t;

#define MAX_EDGES (MW_HEART_MAX_EDGES > MW_PUNK_MAX_EDGES ? MW_HEART_MAX_EDGES \
                                                          : MW_PUNK_MAX_EDGES)
typedef char mw_vec_units_check[(MW_HEART_UNITS == 4096 && MW_PUNK_UNITS == 4096) ? 1 : -1];

static const vec_img_t s_heart = { mw_heart_shapes, mw_heart_rings, mw_heart_stops,
                                   mw_heart_points, MW_HEART_SHAPES };
static const vec_img_t s_punk  = { mw_punk_shapes, mw_punk_rings, mw_punk_stops,
                                   mw_punk_points, MW_PUNK_SHAPES };

static size_t pixel_bytes(int n) { return (size_t)n * (size_t)n * 3u; }
// Scratch after the pixels, 4-byte aligned (n*n*3 is odd for an odd n).
static size_t scratch_at(int n)  { return (pixel_bytes(n) + 3u) & ~(size_t)3u; }

size_t mw_heart_raster_bytes(int n) {
    if (n <= 0) return 0;
    // cov: n uint16; acc: n * 4 uint16 (premultiplied r, g, b and alpha).
    return scratch_at(n) + (size_t)n * 2u + (size_t)n * 8u;
}

static inline int32_t px(int16_t v, int n) {
    return (int32_t)v * n * 256 / MW_HEART_UNITS;
}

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

// Coverage of one shape on pixel row `row`; returns 0 if it misses the row.
static int shape_row(const vec_img_t* im, const mw_heart_shape_t* s, int n, int row,
                     uint16_t* cov) {
    int32_t xs[MAX_EDGES + 2];
    int hit = 0;
    for (int j = 0; j < SUB; ++j) {
        const int32_t ys = row * 256 + j * (256 / SUB) + (256 / SUB) / 2;
        int nx = 0;
        for (int r = 0; r < s->ring_count; ++r) {
            const mw_heart_ring_t* rg = &im->rings[s->ring_first + r];
            for (int e = 0; e < rg->count; ++e) {
                const int k0 = rg->first + e;
                const int k1 = rg->first + ((e + 1 == rg->count) ? 0 : e + 1);
                const int32_t y0 = px(im->points[k0][1], n);
                const int32_t y1 = px(im->points[k1][1], n);
                if (!((y0 <= ys && ys < y1) || (y1 <= ys && ys < y0))) continue;
                const int32_t x0 = px(im->points[k0][0], n);
                const int32_t x1 = px(im->points[k1][0], n);
                const int32_t x = x0 + (int32_t)((int64_t)(ys - y0) * (x1 - x0) / (y1 - y0));
                if (nx < MAX_EDGES + 2) {    // insertion sort
                    int i = nx++;
                    while (i > 0 && xs[i - 1] > x) { xs[i] = xs[i - 1]; --i; }
                    xs[i] = x;
                }
            }
        }
        for (int i = 0; i + 1 < nx; i += 2) { span(cov, n, xs[i], xs[i + 1]); hit = 1; }
    }
    return hit;
}

// The shape's colour on the row whose centre is yc (1/256 px).
static void paint(const vec_img_t* im, const mw_heart_shape_t* s, int n, int32_t yc,
                  uint32_t* r, uint32_t* g, uint32_t* b, uint32_t* a) {
    const mw_heart_stop_t* st = &im->stops[s->stop_first];
    int32_t t = 0;                                         // 0..255
    if (s->stop_count > 1) {
        const int32_t y0 = px(s->y0, n), y1 = px(s->y1, n);
        if (y1 != y0) t = (int32_t)((int64_t)(yc - y0) * 255 / (y1 - y0));
        if (t < 0) t = 0;
        if (t > 255) t = 255;
    }
    int k = 0;
    while (k + 1 < s->stop_count && st[k + 1].pos <= t) ++k;
    if (k + 1 >= s->stop_count || t <= st[k].pos) {
        *r = st[k].r; *g = st[k].g; *b = st[k].b; *a = st[k].a;
        return;
    }
    const int32_t span_ = st[k + 1].pos - st[k].pos;
    const int32_t f = span_ ? (t - st[k].pos) * 256 / span_ : 0;   // 0..256
    *r = (uint32_t)(st[k].r + ((st[k + 1].r - st[k].r) * f) / 256);
    *g = (uint32_t)(st[k].g + ((st[k + 1].g - st[k].g) * f) / 256);
    *b = (uint32_t)(st[k].b + ((st[k + 1].b - st[k].b) * f) / 256);
    *a = (uint32_t)(st[k].a + ((st[k + 1].a - st[k].a) * f) / 256);
}

static int vec_raster(const vec_img_t* im, uint8_t* buf, int n) {
    if (!buf || n < 8 || n > MW_HEART_MAX_PX) return -1;
    uint8_t*  colour = buf;                                       // n*n*2
    uint8_t*  alpha  = buf + (size_t)n * n * 2u;                  // n*n
    uint16_t* cov    = (uint16_t*)(void*)(buf + scratch_at(n));   // n
    uint16_t* acc    = cov + n;                                   // n*4
    memset(buf, 0, pixel_bytes(n));

    for (int row = 0; row < n; ++row) {
        memset(acc, 0, (size_t)n * 8u);
        const int32_t yc = row * 256 + 128;
        for (int si = 0; si < im->nshapes; ++si) {
            const mw_heart_shape_t* s = &im->shapes[si];
            if (yc < px(s->ymin, n) - 256 || yc > px(s->ymax, n) + 256) continue;
            memset(cov, 0, (size_t)n * 2u);
            if (!shape_row(im, s, n, row, cov)) continue;
            uint32_t r, g, b, a;
            paint(im, s, n, yc, &r, &g, &b, &a);
            if (!a) continue;
            for (int x = 0; x < n; ++x) {
                uint32_t c = cov[x];
                if (!c) continue;
                if (c > 256) c = 256;
                // Source alpha 0..65535; over: dst = src + dst * (1 - sa).
                const uint32_t sa = (a * 257u * c) >> 8;
                uint16_t* d = acc + 4 * x;
                const uint32_t keep = 65535u - sa;
                d[0] = (uint16_t)((r * 257u * sa) / 65535u + (d[0] * keep) / 65535u);
                d[1] = (uint16_t)((g * 257u * sa) / 65535u + (d[1] * keep) / 65535u);
                d[2] = (uint16_t)((b * 257u * sa) / 65535u + (d[2] * keep) / 65535u);
                d[3] = (uint16_t)(sa + (d[3] * keep) / 65535u);
            }
        }
        uint8_t* crow = colour + (size_t)row * n * 2u;
        uint8_t* arow = alpha + (size_t)row * n;
        for (int x = 0; x < n; ++x) {
            const uint16_t* d = acc + 4 * x;
            if (!d[3]) continue;
            uint32_t r = (uint32_t)d[0] * 255u / d[3];
            uint32_t g = (uint32_t)d[1] * 255u / d[3];
            uint32_t b = (uint32_t)d[2] * 255u / d[3];
            if (r > 255) r = 255;
            if (g > 255) g = 255;
            if (b > 255) b = 255;
            const uint16_t v = (uint16_t)(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
            crow[2 * x]     = (uint8_t)(v & 0xFF);
            crow[2 * x + 1] = (uint8_t)(v >> 8);
            arow[x] = (uint8_t)(d[3] >> 8);
        }
    }
    return 0;
}

int mw_heart_raster(uint8_t* buf, int n) { return vec_raster(&s_heart, buf, n); }
int mw_punk_raster(uint8_t* buf, int n)  { return vec_raster(&s_punk, buf, n); }

#endif  // MW_LOGO_HAS_VECTOR
