// The vector heart (res/sticker.svg -> img_heart.c by tools/svgheart2c.py)
// drawn at any size. Plain C, no LVGL: the result is an LVGL RGB565A8 pixel
// block (n*n RGB565 little-endian, then n*n alpha bytes, stride n*2), the
// heart centred in the n x n square.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Largest side mw_heart_raster() draws.
#define MW_HEART_MAX_PX 512

// Bytes the caller must provide for an n x n heart: the pixels (n*n*3, what
// LVGL reads) plus scratch rows after them (about n*10 bytes).
size_t mw_heart_raster_bytes(int n);

// Draws the heart, anti-aliased (4 sub-scanlines, exact horizontal
// coverage, shapes composited "over" in order), into buf of
// mw_heart_raster_bytes(n) bytes. Returns 0, or -1 if n is out of range
// (8..MW_HEART_MAX_PX) or buf is NULL.
int mw_heart_raster(uint8_t* buf, int n);

// 0.3.25: the punk of res/CryptoPunks.svg (img_punk.c), drawn the same way
// into a buffer of mw_heart_raster_bytes(n); same limits.
int mw_punk_raster(uint8_t* buf, int n);

#ifdef __cplusplus
}
#endif
