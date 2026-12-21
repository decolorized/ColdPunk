// The application description of the firmware image (2026-12-21, 0.3.52).
//
// Every ESP-IDF app image carries an esp_app_desc_t at the start of its first
// (DROM) segment: the bootloader, esp_ota_get_partition_description(), the
// web flasher and esptool read the app version from it. The Arduino core
// links ESP-IDF's own one, whose version is the core build's
// ("idf-master-113-gee57070-dirty"), so nothing outside the firmware could
// tell which ColdPunk is on a board. ESP-IDF declares esp_app_desc weak
// (components/esp_app_format/esp_app_desc.c): this strong one replaces it,
// with MW_FIRMWARE_VERSION as the version and "ColdPunk" as the project.
//
// Placement: the linker script puts *(.rodata_desc) first in .flash.appdesc,
// in link order; the sketch's objects come before the core's libraries, so
// this one is the first (the core's weak copy follows, unused). The build
// scripts check it: the image's version field must be MW_FIRMWARE_VERSION
// (tools/build/check_app.ps1, lib.sh cp_check_version); the build stops if not.
//
// Every other field is what ESP-IDF's own one has (same sdkconfig). In
// particular secure_version stays 0: eFuse SECURE_VERSION holds the
// wrong-password counter and anti-rollback is never on (efuse_counter.md).
//
// SPDX-License-Identifier: MIT
#if defined(ESP_PLATFORM) && !defined(MW_HOST_BUILD)

#include "esp_app_desc.h"
#include "esp_idf_version.h"
#include "sdkconfig.h"

#include "../config/app_config.h"

#define MW_AD_STR2(x) #x
#define MW_AD_STR(x)  MW_AD_STR2(x)

#ifdef IDF_VER
#define MW_AD_IDF_VER IDF_VER
#else
#define MW_AD_IDF_VER "v" MW_AD_STR(ESP_IDF_VERSION_MAJOR) "." \
                      MW_AD_STR(ESP_IDF_VERSION_MINOR) "." MW_AD_STR(ESP_IDF_VERSION_PATCH)
#endif

// These go into how the bootloader maps and admits the image: never guess.
#if !defined(CONFIG_MMU_PAGE_SIZE) || !defined(CONFIG_ESP_EFUSE_BLOCK_REV_MIN_FULL) || \
    !defined(CONFIG_ESP_EFUSE_BLOCK_REV_MAX_FULL)
#error "app_desc_esp32.c: sdkconfig.h lacks CONFIG_MMU_PAGE_SIZE / CONFIG_ESP_EFUSE_BLOCK_REV_*_FULL (another core version?)"
#endif
#if defined(CONFIG_BOOTLOADER_APP_SECURE_VERSION) && CONFIG_BOOTLOADER_APP_SECURE_VERSION != 0
#error "app_desc_esp32.c: secure_version must stay 0 (eFuse SECURE_VERSION is the wrong-password counter)"
#endif

_Static_assert(sizeof(MW_FIRMWARE_VERSION) <= 32, "MW_FIRMWARE_VERSION is longer than esp_app_desc_t.version");
_Static_assert(sizeof(MW_AD_IDF_VER) <= 32, "IDF version is longer than esp_app_desc_t.idf_ver");

const __attribute__((section(".rodata_desc"))) __attribute__((used)) esp_app_desc_t esp_app_desc = {
    .magic_word = ESP_APP_DESC_MAGIC_WORD,
    .secure_version = 0,
    .version = MW_FIRMWARE_VERSION,
    .project_name = "ColdPunk",
    .idf_ver = MW_AD_IDF_VER,
    // app_elf_sha256 is filled in by esptool elf2image (--elf-sha256-offset 0xb0).
#ifdef CONFIG_APP_COMPILE_TIME_DATE
    .time = __TIME__,
    .date = __DATE__,
#else
    .time = "",
    .date = "",
#endif
    .min_efuse_blk_rev_full = CONFIG_ESP_EFUSE_BLOCK_REV_MIN_FULL,
    .max_efuse_blk_rev_full = CONFIG_ESP_EFUSE_BLOCK_REV_MAX_FULL,
    .mmu_page_size = 31 - __builtin_clz(CONFIG_MMU_PAGE_SIZE),
};

#endif
