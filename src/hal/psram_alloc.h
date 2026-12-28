// malloc() from PSRAM for big short-lived buffers of PUBLIC data (0.3.58,
// the decoder of the carried extension); free() releases it. NEVER for
// secrets, see psram_static.h and secure_mem.h. NULL when there is no room.
//
// SPDX-License-Identifier: MIT
#pragma once

#include <stddef.h>
#include <stdlib.h>
#if defined(ESP_PLATFORM)
#include "esp_heap_caps.h"
#endif

static inline void* mw_psram_malloc(size_t n) {
#if defined(ESP_PLATFORM)
    return heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#else
    return malloc(n);
#endif
}
