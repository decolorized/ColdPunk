// Monero logo drawn at any size from its SVG outline (img_monero.c, made by
// tools/svg2logo.py). Plain C, no LVGL: the result is an LVGL RGB565A8 pixel
// block (n*n RGB565 little-endian, then n*n alpha bytes, stride n*2).
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Largest side mw_logo_raster() draws; larger requests are refused.
#define MW_LOGO_MAX_PX 512

// Bytes the caller must provide for an n x n logo: the RGB565A8 pixels
// (n*n*3, what LVGL reads) plus scratch rows (n*2 bytes per shape) after them.
size_t mw_logo_raster_bytes(int n);

// Size of the pixel data alone (lv_image_dsc_t.data_size).
size_t mw_logo_pixel_bytes(int n);

// Draws the logo, anti-aliased (4 sub-scanlines, exact horizontal coverage),
// into buf of mw_logo_raster_bytes(n) bytes. Returns 0, or -1 if n is out of
// range (8..MW_LOGO_MAX_PX) or buf is NULL.
int mw_logo_raster(uint8_t* buf, int n);

#ifdef __cplusplus
}
#endif
