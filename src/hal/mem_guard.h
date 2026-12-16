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

#ifdef __cplusplus
extern "C" {
#endif

// Writes one line per protection to the log at boot.
void mw_mem_guard_report(void);

#ifdef __cplusplus
}
#endif
