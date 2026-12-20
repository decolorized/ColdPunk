// Hardware / compiler memory protection status (0.3.43).
//
// What protects memory on this firmware (Arduino core 3.3.11, ESP-IDF 5.5,
// prebuilt libraries - their sdkconfig cannot be changed from the sketch):
//   - stack canaries (-fstack-protector from the core's flags; checked at
//     compile time in mem_guard.cpp so they can never vanish silently);
//   - a CPU watchpoint on the end of every FreeRTOS task stack
//     (CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK) plus the canary check on
//     each task switch: a stack overflow stops the chip instead of running on;
//   - heap poisoning "light" (block headers/footers checked on free);
//   - eFuses set from Settings: JTAG off, download modes off, secure boot.
// What is NOT available in this core: the ESP32-S3 PMS (permission control:
// IRAM/DRAM split, data never executable, locked until reset) - the core is
// built with CONFIG_ESP_SYSTEM_MEMPROT_FEATURE off and ships no memprot code.
//
// SPDX-License-Identifier: MIT
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Writes one line per protection to the log at boot.
void mw_mem_guard_report(void);

// 0.3.45: the PMS state as read back from the chip, for the About page.
typedef enum {
    MW_PMS_ABSENT = 0,    // core built without CONFIG_ESP_SYSTEM_MEMPROT_FEATURE
    MW_PMS_ERROR,         // esp_mprot_* failed
    MW_PMS_OFF,           // built in, but not active (a debugger attached?)
    MW_PMS_ON_UNLOCKED,   // active, settings could still be changed
    MW_PMS_ON_LOCKED      // active and locked until reset (the normal case)
} mw_pms_state_t;
mw_pms_state_t mw_mem_guard_pms(void);
// 0.3.46: raw lock bits and library results, e.g.
// "locks 7FF/7FF, api L/0/0" (empty without PMS in the core).
void mw_mem_guard_pms_detail(char* out, size_t cap);

#ifdef __cplusplus
}
#endif
