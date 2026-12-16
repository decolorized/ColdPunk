// See mem_guard.h.
// SPDX-License-Identifier: MIT
#include "mem_guard.h"
#include "log.h"
#include "../wallet/secure_storage.h"

#include "sdkconfig.h"
#include "esp_secure_boot.h"
#include "esp_flash_encrypt.h"

// Stack canaries must stay on: parsers of USB/Bluetooth/sound/QR/SD input
// keep byte buffers on the stack. The core passes -fstack-protector; if a
// future core drops it, refuse to build rather than lose it unnoticed.
#if !defined(__SSP__) && !defined(__SSP_STRONG__) && !defined(__SSP_ALL__) && \
    !defined(__SSP_EXPLICIT__) && !defined(MW_ALLOW_NO_SSP)
#error "stack protector is off in this core build (define MW_ALLOW_NO_SSP to build anyway)"
#endif

extern "C" void mw_mem_guard_report(void)
{
#if defined(__SSP_ALL__)
    const char* ssp = "all";
#elif defined(__SSP_STRONG__)
    const char* ssp = "strong";
#elif defined(__SSP__)
    const char* ssp = "normal";
#else
    const char* ssp = "OFF";
#endif
#if defined(CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK)
    const bool wp = true;
#else
    const bool wp = false;
#endif
#if defined(CONFIG_ESP_SYSTEM_MEMPROT_FEATURE)
    const bool pms = true;
#else
    const bool pms = false;
#endif
    MW_LOGI("memguard", "stack canaries: %s; end-of-stack watchpoint: %s; PMS: %s",
            ssp, wp ? "on" : "off", pms ? "on" : "not in this core");
    MW_LOGI("memguard", "secure boot: %s; flash encryption: %s; JTAG+download locked: %s",
            esp_secure_boot_enabled() ? "on" : "off",
            esp_flash_encryption_enabled() ? "on" : "off",
            (mw_secure_flashing_locked() || mw_secure_boot_only_locked()) ? "yes" : "no");
}
