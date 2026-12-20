// Heap for LVGL with secrets in mind (0.3.45). See ui_heap.h.
//
// SPDX-License-Identifier: MIT
#include "ui_heap.h"

#include <stdlib.h>
#include <string.h>

#include "../config/app_config.h"
#include "../crypto/memzero.h"

#if defined(ESP_PLATFORM) && !defined(MW_HOST_BUILD)
#include "esp_heap_caps.h"
#define UH_ESP 1
#else
#define UH_ESP 0
#endif

#ifndef MW_LVGL_INTERNAL_RESERVE
#define MW_LVGL_INTERNAL_RESERVE (32u * 1024u)
#endif

#ifndef MW_LVGL_HEAP_PSRAM
#define MW_LVGL_HEAP_PSRAM 1
#endif

#define UH_MAGIC   0xC9A7u
#define UH_INT     1u
#define UH_PS      2u

// 8 bytes, so the block keeps the heap's alignment.
typedef struct {
    uint32_t size;         // bytes the caller asked for
    uint16_t magic;
    uint8_t  where;        // UH_INT / UH_PS
    uint8_t  pad;
} uh_hdr_t;

static mw_ui_heap_stats_t s_st;
// 0.3.48 (owner: "В обычной памяти хранить только ключи шифрования. Все
// остальное не представляет интереса"): PSRAM first; internal RAM only when
// PSRAM has no room. Every block is still wiped when freed.
static bool s_prefer_ps = MW_LVGL_HEAP_PSRAM;
static size_t s_test_free;    // host tests only

static inline void st_add(uint32_t* v, uint32_t d) { __atomic_fetch_add(v, d, __ATOMIC_RELAXED); }
static inline void st_sub(uint32_t* v, uint32_t d) { __atomic_fetch_sub(v, d, __ATOMIC_RELAXED); }

static size_t internal_free(void) {
#if UH_ESP
    return heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    return s_test_free ? s_test_free : (size_t)-1 / 2;
#endif
}

static void* raw_int(size_t total) {
#if UH_ESP
    return heap_caps_malloc(total, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    if (s_test_free) {
        if (total > s_test_free) return NULL;
        s_test_free -= total;
    }
    return malloc(total);
#endif
}

static void* raw_ps(size_t total) {
#if UH_ESP
    return heap_caps_malloc(total, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#else
    return malloc(total);
#endif
}

static uint32_t s_test_wiped;  // host tests: frees that found the block zeroed

static void raw_free(void* p, uint8_t where, size_t total) {
#if !UH_ESP
    if (s_test_free && where == UH_INT) s_test_free += total;
    const uint8_t* b = (const uint8_t*)p;
    size_t z = 0;
    while (z < total && b[z] == 0) ++z;
    if (z == total) s_test_wiped++;
#else
    (void)where; (void)total;
#endif
    free(p);
}

// keep_internal: a block that was in internal RAM and grows.
static void* place(size_t n, bool keep_internal) {
    if (n > (size_t)UINT32_MAX - sizeof(uh_hdr_t)) return NULL;
    const size_t total = n + sizeof(uh_hdr_t);
    uh_hdr_t* h = NULL;
    uint8_t where = UH_INT;

    const size_t fr = internal_free();
    if (s_prefer_ps) keep_internal = false;
    if (!s_prefer_ps &&
        (keep_internal || (fr > total && fr - total >= (size_t)MW_LVGL_INTERNAL_RESERVE)))
        h = (uh_hdr_t*)raw_int(total);
    if (!h) {
        h = (uh_hdr_t*)raw_ps(total);
        where = UH_PS;
#if !UH_ESP
        if (h && !s_test_free) where = UH_INT;   // host: one kind of memory
#endif
    }
    if (!h) {
        h = (uh_hdr_t*)raw_int(total);           // below the reserve: better than nothing
        where = UH_INT;
    }
    if (!h) { st_add(&s_st.failed, 1); return NULL; }

    h->size  = (uint32_t)n;
    h->magic = UH_MAGIC;
    h->where = where;
    h->pad   = 0;
    if (where == UH_INT) st_add(&s_st.live_int, (uint32_t)total);
    else { st_add(&s_st.live_ps, (uint32_t)total); st_add(&s_st.to_psram, 1); }
    st_add(&s_st.blocks, 1);
    const uint32_t now = s_st.live_int + s_st.live_ps;
    if (now > s_st.peak) s_st.peak = now;
    return h + 1;
}

static uh_hdr_t* header_of(void* p) {
    uh_hdr_t* h = (uh_hdr_t*)p - 1;
    if (h->magic != UH_MAGIC || (h->where != UH_INT && h->where != UH_PS)) return NULL;
    return h;
}

void* mw_ui_heap_alloc(size_t n) {
    return place(n ? n : 1, false);
}

void mw_ui_heap_free(void* p) {
    if (!p) return;
    uh_hdr_t* h = header_of(p);
    if (!h) { st_add(&s_st.bad_free, 1); return; }   // not ours: never touch it
    const size_t total = (size_t)h->size + sizeof(uh_hdr_t);
    const uint8_t where = h->where;
    if (where == UH_INT) st_sub(&s_st.live_int, (uint32_t)total);
    else                 st_sub(&s_st.live_ps, (uint32_t)total);
    st_sub(&s_st.blocks, 1);
    mw_memzero(h, total);                             // contents and header
    raw_free(h, where, total);
}

void* mw_ui_heap_realloc(void* p, size_t n) {
    if (!p) return mw_ui_heap_alloc(n);
    uh_hdr_t* h = header_of(p);
    if (!h) { st_add(&s_st.bad_free, 1); return NULL; }
    if (n == 0) n = 1;
    if (n <= h->size && h->size - n < 64u) {          // shrinking a little: keep it,
        mw_memzero((uint8_t*)p + n, h->size - n);     // the cut tail wiped now (the
        return p;                                     // header keeps the full size)
    }
    // A small internal block that grows stays internal even below the
    // reserve (typed text); a big one follows the normal rule.
    void* q = place(n, h->where == UH_INT && n <= 4096u);
    if (!q) return NULL;                              // the old block stays valid
    memcpy(q, p, n < h->size ? n : h->size);
    mw_ui_heap_free(p);                               // wiped
    return q;
}

void mw_ui_heap_stats(mw_ui_heap_stats_t* out) {
    if (out) *out = s_st;
}

bool mw_ui_heap_is_internal(const void* p) {
    if (!p) return false;
    const uh_hdr_t* h = (const uh_hdr_t*)p - 1;
    return h->magic == UH_MAGIC && h->where == UH_INT;
}

void mw_ui_heap_set_prefer_psram(bool on) {
    s_prefer_ps = on;
}

void mw_ui_heap_test_set_internal_free(size_t bytes) {
    s_test_free = bytes;
}

uint32_t mw_ui_heap_test_wiped(void) {
    return s_test_wiped;
}
