// See mem_guard.h.
// SPDX-License-Identifier: MIT
#include "mem_guard.h"
#include "log.h"
#include "../wallet/secure_storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sdkconfig.h"
#include "esp_secure_boot.h"
#include "esp_flash_encrypt.h"
#if defined(CONFIG_ESP_SYSTEM_MEMPROT_FEATURE)
#include "esp_memprot.h"
#include "soc/soc.h"
#include "soc/sensitive_reg.h"
#endif

// Stack canaries must stay on: parsers of USB/Bluetooth/sound/QR/SD input
// keep byte buffers on the stack. The core passes -fstack-protector; if a
// future core drops it, refuse to build rather than lose it unnoticed.
#if !defined(__SSP__) && !defined(__SSP_STRONG__) && !defined(__SSP_ALL__) && \
    !defined(__SSP_EXPLICIT__) && !defined(MW_ALLOW_NO_SSP)
#error "stack protector is off in this core build (define MW_ALLOW_NO_SSP to build anyway)"
#endif

#if defined(CONFIG_ESP_SYSTEM_MEMPROT_FEATURE)
// 0.3.46: the lock bits read straight from the PMS registers (bit = register
// bit 0, 1 = locked until reset). All of them are set by the startup code
// (esp_mprot_set_prot, lock_feature) when CONFIG_..._MEMPROT_FEATURE_LOCK is on.
//   0 I/D split line     1 IRAM0 areas      2 DRAM0 areas
//   3/4 IRAM0 monitor core 0/1              5/6 DRAM0 monitor core 0/1
//   7/8 RTC FAST areas core 0/1             9/10 RTC FAST monitor core 0/1
static uint32_t pms_lock_bits(void)
{
    static const uint32_t regs[] = {
        SENSITIVE_CORE_X_IRAM0_DRAM0_DMA_SPLIT_LINE_CONSTRAIN_0_REG,
        SENSITIVE_CORE_X_IRAM0_PMS_CONSTRAIN_0_REG,
        SENSITIVE_CORE_X_DRAM0_PMS_CONSTRAIN_0_REG,
        SENSITIVE_CORE_0_IRAM0_PMS_MONITOR_0_REG,
        SENSITIVE_CORE_1_IRAM0_PMS_MONITOR_0_REG,
        SENSITIVE_CORE_0_DRAM0_PMS_MONITOR_0_REG,
        SENSITIVE_CORE_1_DRAM0_PMS_MONITOR_0_REG,
        SENSITIVE_CORE_0_PIF_PMS_CONSTRAIN_0_REG,
        SENSITIVE_CORE_1_PIF_PMS_CONSTRAIN_0_REG,
        SENSITIVE_CORE_0_PIF_PMS_MONITOR_0_REG,
        SENSITIVE_CORE_1_PIF_PMS_MONITOR_0_REG,
    };
    uint32_t bits = 0;
    for (unsigned i = 0; i < sizeof regs / sizeof regs[0]; i++)
        if (REG_READ(regs[i]) & 1u) bits |= 1u << i;
    return bits;
}
#define PMS_ALL_LOCKS 0x7FFu

static esp_err_t s_ena_err = ESP_OK, s_lock_err = ESP_OK;
static bool s_api_locked = false;
static uint32_t s_bits = 0;
#endif

extern "C" mw_pms_state_t mw_mem_guard_pms(void)
{
    // PMS (0.3.43): on only with the core libraries rebuilt with
    // CONFIG_ESP_SYSTEM_MEMPROT_FEATURE (tools/core_pms/). The startup code
    // sets it and locks it until reset; here it is only read back.
#if defined(CONFIG_ESP_SYSTEM_MEMPROT_FEATURE)
    bool on = false, locked = false;
    s_ena_err = esp_mprot_is_intr_ena_any(&on);
    s_lock_err = esp_mprot_is_conf_locked_any(&locked);
    s_api_locked = locked;
    s_bits = pms_lock_bits();
    if (s_ena_err != ESP_OK) return MW_PMS_ERROR;
    if (!on) return MW_PMS_OFF;
    // 0.3.46: "locked" from the registers themselves, every lock bit set.
    // (0.3.45 showed "NOT locked" whenever the library call failed.)
    if (s_bits == PMS_ALL_LOCKS) return MW_PMS_ON_LOCKED;
    return MW_PMS_ON_UNLOCKED;
#else
    return MW_PMS_ABSENT;
#endif
}

extern "C" void mw_mem_guard_pms_detail(char* out, size_t cap)
{
    if (!out || !cap) return;
    out[0] = 0;
#if defined(CONFIG_ESP_SYSTEM_MEMPROT_FEATURE)
    (void)mw_mem_guard_pms();
    snprintf(out, cap, "locks %03X/%03X, api %s/%X/%X", (unsigned)s_bits,
             (unsigned)PMS_ALL_LOCKS, s_api_locked ? "L" : "U",
             (unsigned)s_ena_err, (unsigned)s_lock_err);
#endif
}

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
    const char* pms = "not in this core";
    switch (mw_mem_guard_pms()) {
    case MW_PMS_ERROR:       pms = "error"; break;
    case MW_PMS_OFF:         pms = "OFF (debugger attached?)"; break;
    case MW_PMS_ON_UNLOCKED: pms = "on, NOT locked"; break;
    case MW_PMS_ON_LOCKED:   pms = "on, locked"; break;
    case MW_PMS_ABSENT:      break;
    }
    char detail[64];
    mw_mem_guard_pms_detail(detail, sizeof detail);
    MW_LOGI("memguard", "stack canaries: %s; end-of-stack watchpoint: %s; PMS: %s %s",
            ssp, wp ? "on" : "off", pms, detail);
#if defined(CONFIG_ESP_SYSTEM_MEMPROT_FEATURE)
    if (mw_mem_guard_pms() != MW_PMS_ON_LOCKED) {
        // Full PMS configuration as the library sees it, to find out why.
        char* dump = NULL;
        if (esp_mprot_dump_configuration(&dump) == ESP_OK && dump) {
            // One log line (max 160 chars) per line of the dump.
            for (char* line = strtok(dump, "\n"); line; line = strtok(NULL, "\n"))
                MW_LOGE("memguard", "PMS cfg: %s", line);
        }
        free(dump);
    }
#endif
    MW_LOGI("memguard", "secure boot: %s; flash encryption: %s; JTAG+download locked: %s",
            esp_secure_boot_enabled() ? "on" : "off",
            esp_flash_encryption_enabled() ? "on" : "off",
            (mw_secure_flashing_locked() || mw_secure_boot_only_locked()) ? "yes" : "no");
}
