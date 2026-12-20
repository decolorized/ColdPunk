// Memory for secrets: internal RAM only, never PSRAM (0.3.44).
//
// Owner's rule (2026-12-19): "Ключи не должны попадать в psram". The PSRAM
// of the ESP32-S3 is a separate chip on an external octal bus: without flash
// encryption its contents travel and sit in the clear, where a probe on the
// bus or a read of the chip after power-off can see them. Internal SRAM is
// inside the SoC.
//
// Why plain malloc() is not enough: the Arduino core adds PSRAM to the heap
// with heap_caps_malloc_extmem_enable(CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL =
// 4096). A malloc()/calloc()/new of 4096 bytes or more goes to PSRAM FIRST,
// and a smaller one falls back to PSRAM when the internal heap is short. So
// every buffer that holds a key, a seed, a password, a PIN, a session key or
// anything derived from them comes from here:
//
//   mw_secure_alloc(n)      zero-filled block of internal RAM (8-bit
//                           capable); NULL when there is none - the caller
//                           fails with MW_ERR_MEMORY, it never falls back
//                           to PSRAM
//   mw_secure_free(p, n)    wipes n bytes (mw_memzero) and frees; NULL is ok
//   mw_secure_is_internal(p) true for an address inside the SoC (or on the
//                           host build)
//
// Stacks of the FreeRTOS tasks (xTaskCreate*) are internal RAM, so locals of
// the crypto code are fine; .bss/.data statics are internal as well (nothing
// in this firmware uses EXT_RAM_BSS_ATTR). Only heap blocks need care.
//
// What may stay in PSRAM: ciphertext (sealed files, encrypted link records),
// public data (addresses, public keys, signed transactions, key images),
// firmware images, pixels of non-secret screens. See CONTEXT.md, 0.3.44.
//
// SPDX-License-Identifier: MIT
#pragma once

#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "../crypto/memzero.h"

#if defined(ESP_PLATFORM) && !defined(MW_HOST_BUILD)
#include "esp_heap_caps.h"
#include "esp_memory_utils.h"
#define MW_SECURE_ESP 1
#else
#define MW_SECURE_ESP 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

static inline void* mw_secure_alloc(size_t n)
{
    if (n == 0) n = 1;
#if MW_SECURE_ESP
    return heap_caps_calloc(1, n, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
#else
    return calloc(1, n);
#endif
}

static inline void mw_secure_free(void* p, size_t n)
{
    if (!p) return;
    if (n) mw_memzero(p, n);
#if MW_SECURE_ESP
    heap_caps_free(p);
#else
    free(p);
#endif
}

static inline bool mw_secure_is_internal(const void* p)
{
#if MW_SECURE_ESP
    return p != NULL && esp_ptr_internal(p);
#else
    return p != NULL;
#endif
}

#ifdef __cplusplus
}
#endif
