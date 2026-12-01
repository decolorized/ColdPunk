// ColdPunk bootloader marker (0.3.28). The firmware (efuse_counter_esp32.cpp)
// reads the bootloader image from flash and looks for "CPBLMARK:ARB=0;".
// Only that exact text lets the owner enable the wrong-password counter in
// eFuse SECURE_VERSION, which ESP-IDF anti-rollback also uses.
//
// The value comes from this bootloader's own sdkconfig, so it cannot drift
// from what the bootloader really does. Anti-rollback is refused here as
// well: ColdPunk never builds such a bootloader.
// SPDX-License-Identifier: MIT
#include "sdkconfig.h"

#if defined(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK) && CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
#error "ColdPunk: CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK must stay off (eFuse SECURE_VERSION holds the wrong-password counter, see tools/docs/efuse_counter.md)"
#define CP_ARB "1"
#else
#define CP_ARB "0"
#endif

const char cp_bl_mark[] __attribute__((used)) = "CPBLMARK:ARB=" CP_ARB ";";

// Referenced from a hook so that --gc-sections keeps the string.
void bootloader_hooks_include(void) {}

void bootloader_after_init(void)
{
    volatile const char* p = cp_bl_mark;
    (void)p[0];
}
