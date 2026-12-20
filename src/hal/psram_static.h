// Buffers that used to be static arrays in internal DRAM (.bss), moved to
// PSRAM (0.3.39: Bluetooth needs the internal RAM). A function-local
//
//     MW_PSRAM_STATIC(char, msg, [2600]);
//
// declares `msg` as a REFERENCE to a char[2600] that is allocated once, on
// the first call, zero-filled, from PSRAM (internal RAM when the board has
// none) and never freed - the same lifetime and the same `sizeof msg` as the
// old `static char msg[2600];`. Use it only for buffers the CPU touches from
// task code (not from ISRs, not handed to DMA).
//
// 0.3.44: NEVER for secrets (keys, seed words, passwords, PINs, session
// keys, anything derived from them): PSRAM sits on an external bus. Those go
// to the stack, to a plain static (.bss is internal RAM) or to
// mw_secure_alloc() (secure_mem.h).
//
// SPDX-License-Identifier: MIT
#pragma once

#include <stddef.h>
#include <stdlib.h>
#if defined(ESP_PLATFORM)
#include "esp_heap_caps.h"
#endif

static inline void* mw_psram_static(size_t n) {
#if defined(ESP_PLATFORM)
    void* p = heap_caps_calloc(1, n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (p) return p;
#endif
    void* q = calloc(1, n);
    if (!q) abort();                   // cannot run on without it; same as a failed boot
    return q;
}

#ifdef __cplusplus
// type: element type; dims: "[N]" or "[N][M]".
#define MW_PSRAM_STATIC(type, name, dims) \
    static type (&name) dims = *reinterpret_cast<type (*) dims>(mw_psram_static(sizeof(type dims)))
// A single object (a struct of plain data).
#define MW_PSRAM_STATIC_OBJ(type, name) \
    static type& name = *static_cast<type*>(mw_psram_static(sizeof(type)))
#endif
