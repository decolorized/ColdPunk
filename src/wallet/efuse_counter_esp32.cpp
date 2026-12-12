// eFuse counter on the device: SECURE_VERSION, Secure Boot / flash
// encryption state and the anti-rollback signal. Rules: efuse_counter.c.
//
// ASSUMPTIONS (not yet tried on hardware):
//   * esp_efuse_write_field_cnt(ESP_EFUSE_SECURE_VERSION, n) burns the next
//     n zero bits of BLOCK0 and nothing else (BLOCK0 has no RS coding);
//   * esp_flash_read_encrypted() reads the bootloader region (0x0..0x8000)
//     decrypted on a device with flash encryption;
//   * (0.3.37) RTC_NOINIT memory keeps the series across esp_restart(); see
//     s_series below for EN / download mode.
//
// The anti-rollback signal (MW_EFC_HW_ARB) - how this firmware tells whether
// the bootloader may refuse apps by SECURE_VERSION:
//   1. The bootloader built by build-secure / build-idf-bootloader carries a
//      marker compiled from its own sdkconfig ("CPBLMARK:ARB=0;", see
//      tools/bootloader/bootloader_components/cp_mark). It is searched for in
//      the bootloader image in flash. "ARB=1" or no marker at all (Arduino's
//      stock bootloader, an older ColdPunk bootloader, someone else's) count
//      as anti-rollback: nothing can prove the opposite.
//   2. This app's own secure_version (esp_app_desc_t) is not 0: someone built
//      it for anti-rollback.
//   3. Compile time: this file refuses to build when the app's sdkconfig has
//      CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK (the Arduino libraries do not).
//   The bootloader's options are not readable at run time any other way
//   (its descriptor holds only a version number and the build date), so the
//   marker is the only direct signal; 2 and 3 cover the app side.
//
// SPDX-License-Identifier: MIT
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include "efuse_counter.h"
#include "../hal/hal.h"
#include "../hal/log.h"

#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_flash.h"
#include "esp_flash_encrypt.h"
#include "esp_secure_boot.h"

#if defined(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK) && CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
#error "ColdPunk: CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK is on. It shares eFuse SECURE_VERSION with the wrong-password counter (efuse_counter.h) and would refuse this firmware once bits are burned. Build without anti-rollback."
#endif

#ifndef CONFIG_BOOTLOADER_OFFSET_IN_FLASH
#define CONFIG_BOOTLOADER_OFFSET_IN_FLASH 0x0
#endif
#ifndef CONFIG_PARTITION_TABLE_OFFSET
#define CONFIG_PARTITION_TABLE_OFFSET 0x8000
#endif

namespace {

constexpr char   kMark[]   = "CPBLMARK:ARB=";
constexpr size_t kMarkLen  = sizeof(kMark) - 1;
constexpr size_t kChunk    = 1024;

// 1: marker with ARB=0; 0: marker with anything else or none; -1: unreadable.
int bootloader_says_no_arb()
{
    const uint32_t base = CONFIG_BOOTLOADER_OFFSET_IN_FLASH;
    const uint32_t end  = CONFIG_PARTITION_TABLE_OFFSET;
    uint8_t* buf = (uint8_t*)malloc(kChunk + kMarkLen + 1);
    if (!buf) return -1;
    const bool enc = esp_flash_encryption_enabled();
    size_t keep = 0;
    int found = 0;
    for (uint32_t a = base; a < end && found == 0; a += kChunk) {
        const uint32_t n = (end - a) < kChunk ? (end - a) : kChunk;
        const esp_err_t e = enc ? esp_flash_read_encrypted(NULL, a, buf + keep, n)
                                : esp_flash_read(NULL, buf + keep, a, n);
        if (e != ESP_OK) { found = -2; break; }
        const size_t have = keep + n;
        for (size_t i = 0; i + kMarkLen < have; ++i) {
            if (buf[i] == 'C' && memcmp(buf + i, kMark, kMarkLen) == 0) {
                const uint8_t v = buf[i + kMarkLen];
                const uint8_t t = (i + kMarkLen + 1 < have) ? buf[i + kMarkLen + 1] : ';';
                found = (v == '0' && t == ';') ? 1 : -3;
                break;
            }
        }
        // The last kMarkLen bytes may hold the start of the marker.
        keep = have < kMarkLen + 1 ? have : kMarkLen + 1;
        memmove(buf, buf + have - keep, keep);
    }
    free(buf);
    if (found == -2) return -1;
    return found == 1 ? 1 : 0;
}

unsigned s_flags;
bool     s_flags_done;

// The wrong-password series (efuse_counter.c). RTC slow memory: kept across
// a software restart, a panic, the watchdogs and deep sleep; random after a
// power-on (the HMAC in the record rejects that). Whether a chip reset by
// the EN pin or a reset into the ROM download mode keeps it is to be checked
// on the board: either way is safe (kept = the series and its attempt count
// go on; lost = the next attempt starts a new series and burns a bit).
RTC_NOINIT_ATTR uint8_t s_series[MW_EFC_RTC_LEN];

}  // namespace

extern "C" int mw_efc_hw_count(void)
{
    size_t cnt = 0;
    if (esp_efuse_read_field_cnt(ESP_EFUSE_SECURE_VERSION, &cnt) != ESP_OK) return -1;
    return (int)cnt;
}

extern "C" mw_err_t mw_efc_hw_burn(int n)
{
    if (n <= 0) return MW_OK;
    const esp_err_t e = esp_efuse_write_field_cnt(ESP_EFUSE_SECURE_VERSION, (size_t)n);
    if (e != ESP_OK) MW_LOGE("efc", "esp_efuse_write_field_cnt: %d", (int)e);
    return e == ESP_OK ? MW_OK : MW_ERR_IO;
}

extern "C" unsigned mw_efc_hw_flags(void)
{
    // Secure Boot, flash encryption and the bootloader do not change while
    // the firmware runs: computed once (the bootloader scan reads 32 KB).
    if (!s_flags_done) {
        unsigned f = 0;
        if (esp_secure_boot_enabled())     f |= MW_EFC_HW_SB;
        if (esp_flash_encryption_enabled()) f |= MW_EFC_HW_FE;
        if (esp_efuse_read_field_bit(ESP_EFUSE_WR_DIS_SECURE_VERSION)) f |= MW_EFC_HW_WRDIS;
        const esp_app_desc_t* d = esp_app_get_description();
        const int bl = bootloader_says_no_arb();
        if (bl != 1 || (d && d->secure_version != 0)) f |= MW_EFC_HW_ARB;
        MW_LOGI("efc", "SB %d, FE %d, SECURE_VERSION %s, bootloader marker %s, app secure_version %u",
                (f & MW_EFC_HW_SB) ? 1 : 0, (f & MW_EFC_HW_FE) ? 1 : 0,
                (f & MW_EFC_HW_WRDIS) ? "write-protected" : "writable",
                bl == 1 ? "ARB=0" : bl == 0 ? "missing or ARB=1" : "unreadable",
                d ? (unsigned)d->secure_version : 0u);
        // An unreadable bootloader is not cached: tried again next time.
        if (bl >= 0) s_flags_done = true;
        s_flags = f;
        return f;
    }
    return s_flags;
}

extern "C" void mw_efc_hw_rtc_read(uint8_t out[MW_EFC_RTC_LEN])
{
    memcpy(out, s_series, MW_EFC_RTC_LEN);
}

extern "C" void mw_efc_hw_rtc_write(const uint8_t in[MW_EFC_RTC_LEN])
{
    memcpy(s_series, in, MW_EFC_RTC_LEN);
}

extern "C" bool mw_efc_hw_power_ok(void)
{
    if (mw_usb_connected()) return true;
    const int b = mw_battery_percent();
    return b < 0 || b >= MW_EFC_MIN_BATTERY;
}

#endif  // ARDUINO && !MW_HOST_BUILD
