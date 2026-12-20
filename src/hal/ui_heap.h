// Heap for LVGL with secrets in mind (0.3.45).
//
// 0.3.48 (owner: "В обычной памяти хранить только ключи шифрования. Все
// остальное не представляет интереса. ... Вообще затирать память после того
// как она не нужна"): blocks now go to PSRAM first (MW_LVGL_HEAP_PSRAM 1,
// app_config.h); what stays is the wipe of every block at lv_free /
// lv_realloc. The internal-RAM rule below is kept behind
// mw_ui_heap_set_prefer_psram(false).
//
// Owner (2026-12-20): "Доделай отсутствие ключей в psram". Up to 0.3.44 LVGL
// had one 48 KB pool; in builds with Bluetooth it sat in PSRAM because the
// radio needs the internal RAM, and freed blocks were wiped only by a sweep
// 120 ms after a page closed.
//
// lv_conf.h now says LV_USE_STDLIB_MALLOC = LV_STDLIB_CUSTOM and LVGL's
// lv_malloc/lv_realloc/lv_free land here (lvgl_port.cpp). Every block is
// its own heap block with an 8-byte header that remembers its size:
//
//   - it is taken from internal RAM while at least MW_LVGL_INTERNAL_RESERVE
//     bytes of internal RAM stay free after it (app_config.h; in Bluetooth
//     builds that is the radio's start threshold, so the radio can always
//     start), else from PSRAM, and only when PSRAM has nothing either from
//     internal RAM below the reserve;
//   - a block that grows (lv_realloc) stays in internal RAM if it was there
//     (the text of a password field grows one key at a time);
//   - every lv_free and every move of lv_realloc wipes the old block at once.
//
// So a seed word, a typed password or the view key in a label leaves no copy
// behind, whatever memory it was in, and it is in PSRAM only when internal
// RAM is really short (Bluetooth on). mw_ui_heap_stats() counts that.
//
// SPDX-License-Identifier: MIT
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t live_int;     // bytes now in internal RAM (with headers)
    uint32_t live_ps;      // bytes now in PSRAM
    uint32_t peak;         // most bytes at once
    uint32_t blocks;       // live blocks
    uint32_t to_psram;     // blocks ever placed in PSRAM
    uint32_t failed;       // allocations that found no memory at all
    uint32_t bad_free;     // frees of a block without our header (left alone)
} mw_ui_heap_stats_t;

void* mw_ui_heap_alloc(size_t n);
void* mw_ui_heap_realloc(void* p, size_t n);   // p NULL: alloc
void  mw_ui_heap_free(void* p);                // NULL: nothing
void  mw_ui_heap_stats(mw_ui_heap_stats_t* out);
bool  mw_ui_heap_is_internal(const void* p);   // block from mw_ui_heap_* in internal RAM
// 0.3.48: true (default, MW_LVGL_HEAP_PSRAM) = PSRAM first, internal RAM only
// when PSRAM is full; false = the internal-RAM-with-reserve rule below.
void  mw_ui_heap_set_prefer_psram(bool on);

// Host tests: pretend internal RAM has this many bytes free (0 = real
// behaviour, i.e. everything "internal" on the host).
void     mw_ui_heap_test_set_internal_free(size_t bytes);
uint32_t mw_ui_heap_test_wiped(void);         // host: frees that found the block zeroed

#ifdef __cplusplus
}
#endif
