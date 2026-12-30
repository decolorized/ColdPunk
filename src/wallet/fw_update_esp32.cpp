// Firmware update from the SD card, on the device: the info of this
// firmware, the update keys, the card -> the other firmware slot, the switch
// and the trial start. The checks themselves are fw_update.c.
//
// Trial start: CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE is on in both
// bootloaders (the Arduino core's and tools/bootloader). verifyRollbackLater()
// below keeps the Arduino core from confirming a new firmware by itself;
// mw_fw_boot_confirm() does it after the first correct password. A restart
// before that: the bootloader marks the new slot aborted and starts the old
// one, which then tells the user (mw_fw_boot_note).
//
// ASSUMPTIONS (not yet tried on hardware):
//   * esp_ota_* with OTA_WITH_SEQUENTIAL_WRITES erases sector by sector and
//     encrypts by itself on a device with flash encryption; esp_partition_read
//     gives the plain bytes back;
//   * esp_ota_end() accepts an image with the signature sector appended
//     (--secure-pad-v2) on a build without CONFIG_SECURE_BOOT in the app.
//
// 2026-11-29 (owner, at the user's own risk): ONE firmware slot (layouts
// 8-1slot / 4-1slot). There is no other slot, so the file goes into PSRAM,
// is read back and checked there like a slot, and mw_fw_activate() writes it
// over the RUNNING firmware from IRAM: the other core stalled, interrupts
// and watchdogs off, the flash driver without the OS (as the panic handler
// writes a core dump), sector 0 (the image header) erased first and written
// last, every sector read back (not with flash encryption: the raw read is
// ciphertext), then the chip restarts. A power cut in those ~30-60 s leaves
// nothing that starts: cable flash only. No trial start, no way back.
// More ASSUMPTIONS (not tried on hardware):
//   * esp_flash_erase_region / _write / _write_encrypted / _read and what
//     they call are in IRAM (CONFIG_SPI_FLASH_PLACE_FUNCTIONS_IN_IRAM, the
//     IDF default), and with esp_flash_app_disable_os_functions() they do
//     not refuse the running firmware's region (no region_protected check);
//   * the task that calls mw_fw_activate() has its stack in internal RAM
//     (checked: otherwise nothing is written).
//
// SPDX-License-Identifier: MIT
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include "fw_update.h"
#include "flash_layout.h"
#include "../config/app_config.h"
#include "../hal/display_drivers.h"   // board_config.h (BOARD_NAME), SD extras
#include "../hal/log.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_cpu.h"
#include "esp_efuse.h"
#include "esp_flash.h"
#include "esp_flash_encrypt.h"
#include "esp_heap_caps.h"
#include "esp_memory_utils.h"
#include "esp_rom_sys.h"
#include "esp32s3/rom/cache.h"
#include "freertos/FreeRTOS.h"
#include "hal/wdt_hal.h"
#include "soc/timer_group_struct.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_secure_boot.h"
#include "esp_image_format.h"
#include "driver/gpio.h"
#include "../hal/hal.h"
#include "nvs.h"

// The key of build-update.sh / build-secure.sh (generated, not in git).
#if __has_include("../config/update_key.h")
#  include "../config/update_key.h"
#endif
#ifndef MW_UPDATE_KEY_N
#  define MW_UPDATE_KEY_N 0
#endif

#ifndef BOARD_NAME
#  error "BOARD_NAME missing (board_config.h)"
#endif
static_assert(sizeof(BOARD_NAME) <= 32, "BOARD_NAME longer than mw_fw_info_t.board");
static_assert(sizeof(MW_FIRMWARE_VERSION) <= 16, "version longer than mw_fw_info_t.version");
static_assert(MW_DATA_FORMAT >= 1 && MW_DATA_FORMAT <= 15, "MW_DATA_FORMAT must fit flags bits 4-7");

// The one copy of the magic in the image (~mw_fw_info_magic_inv).
extern "C" __attribute__((used)) const mw_fw_info_t mw_fw_info_image = {
    { 0x43, 0x50, 0x46, 0x57, 0x49, 0x4E, 0x46, 0x4F,
      0xA5, 0xEC, 0x3B, 0xD8, 0x71, 0x9E, 0x0F, 0xC2 },
    MW_FW_INFO_VER, MW_FW_SECURITY_EPOCH, MW_FLASH_MB, MW_FLASH_AB,
    (uint8_t)(MW_FW_FLAG_ONCE | (MW_DATA_FORMAT << MW_FW_FLAG_FMT_SHIFT)),   // flags
    (uint8_t)MW_USERS_SLOTS,                         // account slots
    MW_FIRMWARE_VERSION, BOARD_NAME, MW_FW_INFO_END,
};

// spi_flash (esp_flash_internal.h): the flash driver without the OS, as the
// panic handler uses it; declared here so no private header path is needed.
extern "C" esp_err_t esp_flash_app_disable_os_functions(esp_flash_t* chip);

// Arduino core (esp32-hal-misc.c): true = the app confirms itself.
extern "C" bool verifyRollbackLater(void) { return true; }

namespace {

uint8_t s_keys[MW_FW_SIG_MAX][32];
int     s_nkeys = -1;

void load_keys(void)
{
    s_nkeys = 0;
    if (esp_secure_boot_enabled()) {
        // Secure boot: exactly the digests the chip itself checks against.
        for (int i = 0; i < 6 && s_nkeys < MW_FW_SIG_MAX; ++i) {
            const esp_efuse_block_t blk = (esp_efuse_block_t)(EFUSE_BLK_KEY0 + i);
            const esp_efuse_purpose_t p = esp_efuse_get_key_purpose(blk);
            int n;
            if (p == ESP_EFUSE_KEY_PURPOSE_SECURE_BOOT_DIGEST0)      n = 0;
            else if (p == ESP_EFUSE_KEY_PURPOSE_SECURE_BOOT_DIGEST1) n = 1;
            else if (p == ESP_EFUSE_KEY_PURPOSE_SECURE_BOOT_DIGEST2) n = 2;
            else continue;
            if (esp_efuse_get_digest_revoke((unsigned)n)) continue;
            if (esp_efuse_read_block(blk, s_keys[s_nkeys], 0, 256) == ESP_OK) s_nkeys++;
        }
        return;
    }
#if MW_UPDATE_KEY_N > 0
    static const uint8_t built[MW_UPDATE_KEY_N][32] = MW_UPDATE_KEY_DIGESTS;
    for (int i = 0; i < MW_UPDATE_KEY_N && i < MW_FW_SIG_MAX; ++i) {
        memcpy(s_keys[i], built[i], 32);
        s_nkeys++;
    }
#endif
}

const esp_partition_t* target(void)
{
    const esp_partition_t* run = esp_ota_get_running_partition();
    const esp_partition_t* next = esp_ota_get_next_update_partition(NULL);
    return (next && run && next->address != run->address) ? next : NULL;
}

// One firmware slot: the update can only overwrite the running one.
bool inplace(void)
{
    return !MW_FLASH_AB && !target() && esp_ota_get_running_partition() != NULL;
}

// Work buffers of the list and the slot scan (0.3.23; static internal RAM
// before): PSRAM when there is some, else the heap. Zeroed.
void* ps_calloc(size_t n)
{
    void* p = heap_caps_calloc(1, n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : heap_caps_calloc(1, n, MALLOC_CAP_8BIT);
}

// In place: the checked copy in PSRAM, kept from install to activate.
uint8_t* s_img = NULL;
size_t   s_img_len = 0, s_img_cap = 0;

void img_free(void)
{
    if (s_img) {
        memset(s_img, 0xFF, s_img_cap);
        heap_caps_free(s_img);
    }
    s_img = NULL;
    s_img_len = s_img_cap = 0;
}

// ---- the card and the slot ------------------------------------------------------
struct dev_io_t {
    const char*            path;
    uint32_t               len;
    const esp_partition_t* part;
    esp_ota_handle_t       h;
    bool                   open, ended;
    bool                   ram;          // in place: the slot is s_img
    void                   (*cb)(int);
};

mw_err_t d_rewind(void* c)
{
    dev_io_t* d = (dev_io_t*)c;
    uint32_t sz = 0;
    const mw_err_t e = mw_sd_stream_open(d->path, &sz);
    if (e != MW_OK) return e;
    return sz == d->len ? MW_OK : MW_ERR_IO;            // the file changed meanwhile
}

mw_err_t d_read(void* c, uint8_t* b, size_t cap, size_t* got)
{
    (void)c;
    return mw_sd_stream_read(b, cap, got);
}

mw_err_t d_begin(void* c, size_t len)
{
    dev_io_t* d = (dev_io_t*)c;
    if (!d->part || len > d->part->size) return MW_ERR_RANGE;
    if (d->ram) {
        img_free();
        s_img = (uint8_t*)heap_caps_malloc(len, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_img) {
            MW_LOGE("fwupd", "no %u bytes of PSRAM for the in-place update", (unsigned)len);
            return MW_ERR_MEMORY;
        }
        s_img_cap = len;
        d->open = true;
        return MW_OK;
    }
    const esp_err_t e = esp_ota_begin(d->part, OTA_WITH_SEQUENTIAL_WRITES, &d->h);
    if (e != ESP_OK) {
        MW_LOGE("fwupd", "esp_ota_begin: %s", esp_err_to_name(e));
        return MW_ERR_IO;
    }
    d->open = true;
    return MW_OK;
}

mw_err_t d_write(void* c, const uint8_t* b, size_t len)
{
    dev_io_t* d = (dev_io_t*)c;
    if (d->ram) {
        if (!s_img || len > s_img_cap - s_img_len) return MW_ERR_RANGE;
        memcpy(s_img + s_img_len, b, len);
        s_img_len += len;
        return MW_OK;
    }
    const esp_err_t e = esp_ota_write(d->h, b, len);
    if (e != ESP_OK) MW_LOGE("fwupd", "esp_ota_write: %s", esp_err_to_name(e));
    return e == ESP_OK ? MW_OK : MW_ERR_IO;
}

mw_err_t d_finish(void* c)
{
    dev_io_t* d = (dev_io_t*)c;
    if (d->ram) {
        d->ended = true;
        return (s_img && s_img_len == s_img_cap) ? MW_OK : MW_ERR_CHECKSUM;
    }
    const esp_err_t e = esp_ota_end(d->h);               // also the image check of ESP-IDF
    d->ended = true;
    if (e != ESP_OK) MW_LOGE("fwupd", "esp_ota_end: %s", esp_err_to_name(e));
    return e == ESP_OK ? MW_OK : MW_ERR_CHECKSUM;
}

mw_err_t d_dread(void* c, size_t off, uint8_t* b, size_t len)
{
    dev_io_t* d = (dev_io_t*)c;
    if (d->ram) {
        if (!s_img || off > s_img_len || len > s_img_len - off) return MW_ERR_RANGE;
        memcpy(b, s_img + off, len);
        return MW_OK;
    }
    return esp_partition_read(d->part, off, b, len) == ESP_OK ? MW_OK : MW_ERR_IO;
}

void d_abort(void* c)
{
    dev_io_t* d = (dev_io_t*)c;
    if (d->ram) {                    // the flash was never touched
        img_free();
        d->open = false;
        return;
    }
    if (d->open && !d->ended) esp_ota_abort(d->h);
    d->open = false;
    // No image start: the slot reads as empty (Settings -> Firmware check)
    // and can never be booted by accident.
    if (d->part) (void)esp_partition_erase_range(d->part, 0, MW_FW_SECTOR);
}

void d_prog(void* c, int p)
{
    dev_io_t* d = (dev_io_t*)c;
    if (d->cb) d->cb(p);
}

mw_err_t open_file(dev_io_t* d, const char* path, void (*cb)(int), mw_fw_io_t* io)
{
    memset(d, 0, sizeof *d);
    d->path = path;
    d->cb = cb;
    d->part = target();
    if (!d->part && inplace()) {
        d->part = esp_ota_get_running_partition();
        d->ram = true;
    }
    if (!d->part) return MW_ERR_NOT_SUPPORTED;
    const mw_err_t e = mw_sd_stream_open(path, &d->len);
    if (e != MW_OK) return e;
    *io = { d, d_rewind, d_read, d_begin, d_write, d_finish, d_dread, d_abort, d_prog };
    return MW_OK;
}

// ---- what is remembered across the restart ----------------------------------------
constexpr const char* kNvsNs = "mw_fw";
constexpr const char* kNvsKey = "pend";
constexpr uint32_t kPendMagic = 0x50465755u;   // "UWFP"
struct pend_t {
    uint32_t magic;
    uint32_t slot;            // address of the slot written
    char     from[16], to[16];
};

bool pend_load(pend_t* p)
{
    nvs_handle_t h;
    size_t n = sizeof *p;
    if (nvs_open(kNvsNs, NVS_READONLY, &h) != ESP_OK) return false;
    const bool ok = nvs_get_blob(h, kNvsKey, p, &n) == ESP_OK && n == sizeof *p &&
                    p->magic == kPendMagic;
    nvs_close(h);
    if (ok) { p->from[15] = 0; p->to[15] = 0; }
    return ok;
}

bool pend_store(const pend_t* p)
{
    nvs_handle_t h;
    if (nvs_open(kNvsNs, NVS_READWRITE, &h) != ESP_OK) return false;
    bool ok = nvs_set_blob(h, kNvsKey, p, sizeof *p) == ESP_OK && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    return ok;
}

void pend_clear(void)
{
    nvs_handle_t h;
    if (nvs_open(kNvsNs, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_erase_key(h, kNvsKey) == ESP_OK) (void)nvs_commit(h);
    nvs_close(h);
}

mw_fw_note_t s_note = MW_FW_NOTE_NONE;
char s_from[16], s_to[16];
bool s_checked = false;

void note_check(void)
{
    if (s_checked) return;
    s_checked = true;
    pend_t p;
    if (!pend_load(&p)) return;
    const esp_partition_t* run = esp_ota_get_running_partition();
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (run) (void)esp_ota_get_state_partition(run, &st);
    if (run && run->address == p.slot) {
        if (st == ESP_OTA_IMG_PENDING_VERIFY) { s_checked = false; return; }   // on trial
        s_note = MW_FW_NOTE_UPDATED;
    } else {
        s_note = MW_FW_NOTE_ROLLED_BACK;     // the old one runs again
    }
    memcpy(s_from, p.from, sizeof s_from);
    memcpy(s_to, p.to, sizeof s_to);
    pend_clear();
}

// ---- start once / recovery mode (2026-12-01, rollback_once.md) -------------------
// NVS mw_fw/"once", written by the firmware that switches, read and erased
// by the one that starts (at its first mw_fw_recovery()). Recovery mode lives
// in RAM from then on: one start only.
constexpr const char* kOnceKey = "once";
constexpr uint32_t kOnceMagic = 0x45434E4Fu;   // "ONCE"
struct once_t {
    uint32_t magic;
    uint32_t slot;            // address of the slot to start in recovery mode
    uint32_t back;            // address of the slot that wrote it (0: none)
    char     from[16];        // its version
};

bool s_rcv_checked = false;
bool s_recovery = false;
bool s_way_back = false;
char s_back_ver[16];

bool once_store(const once_t* o)
{
    nvs_handle_t h;
    if (nvs_open(kNvsNs, NVS_READWRITE, &h) != ESP_OK) return false;
    bool ok = nvs_set_blob(h, kOnceKey, o, sizeof *o) == ESP_OK && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    return ok;
}

void once_clear(void)
{
    nvs_handle_t h;
    if (nvs_open(kNvsNs, NVS_READWRITE, &h) != ESP_OK) return;
    if (nvs_erase_key(h, kOnceKey) == ESP_OK) (void)nvs_commit(h);
    nvs_close(h);
}

bool running_on_trial(void)
{
    const esp_partition_t* run = esp_ota_get_running_partition();
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    return run && esp_ota_get_state_partition(run, &st) == ESP_OK &&
           st == ESP_OTA_IMG_PENDING_VERIFY;
}

void rcv_check(void)
{
    if (s_rcv_checked) return;
    s_rcv_checked = true;
    once_t o;
    size_t n = sizeof o;
    nvs_handle_t h;
    if (nvs_open(kNvsNs, NVS_READONLY, &h) != ESP_OK) return;
    const bool ok = nvs_get_blob(h, kOnceKey, &o, &n) == ESP_OK && n == sizeof o &&
                    o.magic == kOnceMagic;
    nvs_close(h);
    if (!ok) return;
    once_clear();                                    // one start only
    const esp_partition_t* run = esp_ota_get_running_partition();
    if (!run || run->address != o.slot) {
        // Back in the firmware that wrote it (the restart rolled back), or
        // a record for another slot: nothing to do.
        MW_LOGI("fwupd", "start-once record for 0x%x dropped (running 0x%x)",
                (unsigned)o.slot, run ? (unsigned)run->address : 0u);
        return;
    }
    o.from[15] = 0;
    s_recovery = true;
    s_way_back = o.back != 0 && o.back != run->address && running_on_trial();
    memcpy(s_back_ver, o.from, sizeof s_back_ver);
    MW_LOGE("fwupd", "RECOVERY MODE: %s in %s, %s", MW_FIRMWARE_VERSION, run->label,
            s_way_back ? "a restart returns to the other slot" : "no way back by restart");
}

// ---- in place: the copy over the running firmware --------------------------------
// From the first erase on, nothing in flash may run: this code, what it
// calls and every byte it touches are in IRAM / DRAM (the image in PSRAM is
// read only while the flash driver has the cache on again between two
// operations).
struct ow_t {
    esp_flash_t*   chip;
    uint32_t       base;     // the running slot
    const uint8_t* src;      // the checked copy (PSRAM)
    size_t         len;      // a multiple of MW_FW_SECTOR
    uint32_t*      sec;      // one sector, internal RAM
    uint32_t*      chk;      // its read-back, internal RAM
    bool           enc;      // flash encryption on
};

IRAM_ATTR __attribute__((noinline)) void ow_copy(uint32_t* d, const uint8_t* s)
{
    const volatile uint32_t* w = (const volatile uint32_t*)s;   // no memcpy (flash)
    for (size_t i = 0; i < MW_FW_SECTOR / 4; ++i) d[i] = w[i];
}

IRAM_ATTR __attribute__((noinline)) bool ow_sector(const ow_t* o, uint32_t off)
{
    for (int t = 0; t < 3; ++t) {
        if (esp_flash_erase_region(o->chip, o->base + off, MW_FW_SECTOR) != ESP_OK) continue;
        const esp_err_t e = o->enc
            ? esp_flash_write_encrypted(o->chip, o->base + off, o->sec, MW_FW_SECTOR)
            : esp_flash_write(o->chip, o->sec, o->base + off, MW_FW_SECTOR);
        if (e != ESP_OK) continue;
        if (o->enc) return true;             // a raw read gives the ciphertext
        if (esp_flash_read(o->chip, o->chk, o->base + off, MW_FW_SECTOR) != ESP_OK) continue;
        uint32_t diff = 0;
        for (size_t i = 0; i < MW_FW_SECTOR / 4; ++i) diff |= o->sec[i] ^ o->chk[i];
        if (!diff) return true;
    }
    return false;
}

IRAM_ATTR __attribute__((noinline, noreturn)) void ow_run(const ow_t* o)
{
    const uint32_t n = (uint32_t)(o->len / MW_FW_SECTOR);
    // The header first: from here on an interrupted copy is no image at all,
    // never half of one that the bootloader might try.
    for (int t = 0; t < 3; ++t)
        if (esp_flash_erase_region(o->chip, o->base, MW_FW_SECTOR) == ESP_OK) break;
    for (uint32_t i = 1; i < n; ++i) {
        ow_copy(o->sec, o->src + (size_t)i * MW_FW_SECTOR);
        (void)ow_sector(o, i * MW_FW_SECTOR);
    }
    ow_copy(o->sec, o->src);
    (void)ow_sector(o, 0);
    esp_rom_software_reset_system();
    for (;;) {}
}

void wdt_off(void)
{
    wdt_hal_context_t c;
    memset(&c, 0, sizeof c);
    c.inst = WDT_MWDT0; c.mwdt_dev = &TIMERG0;
    wdt_hal_write_protect_disable(&c); wdt_hal_disable(&c); wdt_hal_write_protect_enable(&c);
    c.inst = WDT_MWDT1; c.mwdt_dev = &TIMERG1;
    wdt_hal_write_protect_disable(&c); wdt_hal_disable(&c); wdt_hal_write_protect_enable(&c);
    wdt_hal_context_t rw = RWDT_HAL_CONTEXT_DEFAULT();
    wdt_hal_write_protect_disable(&rw); wdt_hal_disable(&rw); wdt_hal_write_protect_enable(&rw);
}

// Returns only with an error found before anything is erased.
mw_err_t overwrite_running(const esp_partition_t* run)
{
    if (!run || !s_img || !s_img_len || s_img_len % MW_FW_SECTOR || s_img_len > run->size)
        return MW_ERR_INVALID_ARG;
    if (!esp_flash_default_chip || run->flash_chip != esp_flash_default_chip)
        return MW_ERR_NOT_SUPPORTED;
    uint32_t* sec = (uint32_t*)heap_caps_aligned_alloc(16, MW_FW_SECTOR,
                                                       MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    uint32_t* chk = (uint32_t*)heap_caps_aligned_alloc(16, MW_FW_SECTOR,
                                                       MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    static DRAM_ATTR ow_t o;
    const bool stack_ok = esp_ptr_internal(__builtin_frame_address(0));
    if (!sec || !chk || !stack_ok || !esp_ptr_internal(&o)) {
        MW_LOGE("fwupd", "in place: no internal RAM (stack %d)", (int)stack_ok);
        heap_caps_free(sec);
        heap_caps_free(chk);
        return MW_ERR_MEMORY;
    }
    o.chip = esp_flash_default_chip;
    o.base = run->address;
    o.src = s_img;
    o.len = s_img_len;
    o.sec = sec;
    o.chk = chk;
    o.enc = esp_flash_encryption_enabled();
    MW_LOGE("fwupd", "in place: %u bytes over %s at 0x%x, restart follows",
            (unsigned)o.len, run->label, (unsigned)o.base);
    esp_rom_delay_us(50 * 1000);                         // the log line out
    Cache_WriteBack_All();                               // the copy really in PSRAM
    portDISABLE_INTERRUPTS();                            // no task switch from here
#if !CONFIG_FREERTOS_UNICORE
    esp_cpu_stall(esp_cpu_get_core_id() == 0 ? 1 : 0);
#endif
    wdt_off();
    (void)esp_flash_app_disable_os_functions(o.chip);
    ow_run(&o);
}

}  // namespace

// ---- the API ---------------------------------------------------------------------------
extern "C" const mw_fw_info_t* mw_fw_self_info(void) { return &mw_fw_info_image; }

extern "C" void mw_fw_self(mw_fw_self_t* out)
{
    if (s_nkeys < 0) load_keys();
    const mw_fw_info_t* i = mw_fw_self_info();
    const esp_partition_t* t = target();
    memset(out, 0, sizeof *out);
    out->version = i->version;
    out->board = i->board;
    out->epoch = i->epoch;
    out->flash_mb = i->flash_mb;
    out->ab = i->ab != 0;
    out->users = i->users;
    const bool ip = !t && inplace();
    const esp_partition_t* run = ip ? esp_ota_get_running_partition() : NULL;
    out->slot = t ? t->size : (run ? run->size : 0);
    out->inplace = ip;
    out->keys = (const uint8_t (*)[32])s_keys;
    out->nkeys = s_nkeys;
}

extern "C" bool mw_fw_inplace(void) { return inplace(); }

extern "C" mw_fw_why_t mw_fw_sd_possible(void)
{
    mw_fw_self_t s;
    mw_fw_self(&s);
    if (!s.slot) return MW_FW_OTHER_LAYOUT;
    if (s.nkeys <= 0) return MW_FW_NO_KEY;
    return MW_FW_OK;
}

static bool ends_bin(const char* n)
{
    const size_t l = strlen(n);
    return l > 4 && n[l - 4] == '.' && tolower((unsigned char)n[l - 3]) == 'b' &&
           tolower((unsigned char)n[l - 2]) == 'i' && tolower((unsigned char)n[l - 1]) == 'n';
}

extern "C" int mw_fw_list(mw_fw_file_t* out, int max)
{
    static const char* const dirs[] = { "/", "/update" };
    mw_fw_self_t s;
    mw_fw_self(&s);
    if (!out || max <= 0) return 0;
    mw_sd_entry_t* ent = (mw_sd_entry_t*)ps_calloc(32 * sizeof(mw_sd_entry_t));
    if (!ent) return 0;
    int n = 0;
    for (const char* dir : dirs) {
        int cnt = 0;
        if (mw_sd_list_files(dir, ent, 32, &cnt) != MW_OK) continue;
        for (int i = 0; i < cnt && n < max; ++i) {
            if (!ends_bin(ent[i].name) || strlen(ent[i].name) >= sizeof out[n].name) continue;
            mw_fw_file_t* f = &out[n];
            snprintf(f->path, sizeof f->path, "%s%s%s", dir, dir[1] ? "/" : "", ent[i].name);
            uint8_t head[16];
            size_t got = 0;
            if (mw_sd_read_head(f->path, head, sizeof head, &got) != MW_OK) continue;
            if (mw_fw_precheck(head, got, ent[i].size, s.slot ? s.slot : 0x400000) != MW_FW_OK)
                continue;
            snprintf(f->name, sizeof f->name, "%s", ent[i].name);
            f->size = ent[i].size;
            n++;
        }
    }
    heap_caps_free(ent);
    return n;
}

extern "C" mw_err_t mw_fw_sd_check(const char* path, bool reinstall, void (*progress)(int),
                                   mw_fw_result_t* out)
{
    static dev_io_t d;
    mw_fw_io_t io;
    mw_fw_self_t s;
    mw_fw_self(&s);
    mw_err_t e = open_file(&d, path, progress, &io);
    if (e == MW_OK) e = mw_fw_check_file(&io, d.len, &s, reinstall, out);
    mw_sd_stream_close();
    MW_LOGI("fwupd", "check %s: %s, verdict %d", path, mw_err_str(e), (int)out->why);
    return e;
}

extern "C" mw_err_t mw_fw_sd_install(const char* path, bool reinstall, const uint8_t file_sha[32],
                                     void (*progress)(int), mw_fw_result_t* out)
{
    static dev_io_t d;
    mw_fw_io_t io;
    mw_fw_self_t s;
    mw_fw_self(&s);
    mw_err_t e = open_file(&d, path, progress, &io);
    if (e == MW_OK) e = mw_fw_install(&io, d.len, &s, reinstall, file_sha, out);
    mw_sd_stream_close();
    MW_LOGE("fwupd", "install %s into %s: %s", path, d.part ? d.part->label : "-", mw_err_str(e));
    return e;
}

extern "C" mw_err_t mw_fw_activate(const mw_fw_result_t* r)
{
    if (inplace()) {
        const esp_partition_t* run = esp_ota_get_running_partition();
        if (!r || r->why != MW_FW_OK || !run || !s_img || s_img_len != r->len)
            return MW_ERR_INVALID_ARG;
        pend_t p;
        memset(&p, 0, sizeof p);
        p.magic = kPendMagic;
        p.slot = run->address;                 // the same slot: "updated" after the start
        snprintf(p.from, sizeof p.from, "%s", MW_FIRMWARE_VERSION);
        snprintf(p.to, sizeof p.to, "%s", r->info.version);
        if (!pend_store(&p)) return MW_ERR_IO;
        const mw_err_t e = overwrite_running(run);     // returns only before any erase
        pend_clear();
        img_free();
        return e;
    }
    const esp_partition_t* t = target();
    if (!r || r->why != MW_FW_OK || !t) return MW_ERR_INVALID_ARG;
    // Recovery mode, started once from the other slot: this firmware is still
    // on trial. Confirmed first, so that a new image that fails falls back to
    // this one and not to a slot the bootloader has given up.
    rcv_check();
    if (s_recovery && running_on_trial()) {
        const esp_err_t ce = esp_ota_mark_app_valid_cancel_rollback();
        MW_LOGE("fwupd", "recovery: %s confirmed before the update: %s",
                MW_FIRMWARE_VERSION, esp_err_to_name(ce));
    }
    pend_t p;
    memset(&p, 0, sizeof p);
    p.magic = kPendMagic;
    p.slot = t->address;
    snprintf(p.from, sizeof p.from, "%s", MW_FIRMWARE_VERSION);
    snprintf(p.to, sizeof p.to, "%s", r->info.version);
    if (!pend_store(&p)) return MW_ERR_IO;
    const esp_err_t e = esp_ota_set_boot_partition(t);
    if (e != ESP_OK) {
        MW_LOGE("fwupd", "esp_ota_set_boot_partition: %s", esp_err_to_name(e));
        pend_clear();
        return MW_ERR_IO;
    }
    MW_LOGE("fwupd", "boot slot now %s (%s -> %s)", t->label, p.from, p.to);
    return MW_OK;
}

extern "C" bool mw_fw_on_trial(void) { return running_on_trial(); }

extern "C" void mw_fw_boot_confirm(void)
{
    rcv_check();
    if (s_recovery) return;          // never: a restart must go back (rollback_once.md)
    const esp_partition_t* run = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    if (run && esp_ota_get_state_partition(run, &st) == ESP_OK &&
        st == ESP_OTA_IMG_PENDING_VERIFY) {
        const esp_err_t e = esp_ota_mark_app_valid_cancel_rollback();
        MW_LOGE("fwupd", "new firmware %s confirmed: %s", MW_FIRMWARE_VERSION, esp_err_to_name(e));
        s_checked = false;
    }
    note_check();
}

extern "C" mw_fw_note_t mw_fw_boot_note(char from[16], char to[16])
{
    note_check();
    const mw_fw_note_t n = s_note;
    if (from) memcpy(from, s_from, 16);
    if (to) memcpy(to, s_to, 16);
    s_note = MW_FW_NOTE_NONE;
    return n;
}

// ---- the two slots, start once, recovery mode (2026-12-01) ---------------------------
namespace {

uint32_t img_len(const esp_partition_t* p)
{
    if (!p) return 0;
    const esp_partition_pos_t pos = { p->address, p->size };
    esp_image_metadata_t md;
    memset(&md, 0, sizeof md);
    if (esp_image_verify(ESP_IMAGE_VERIFY_SILENT, &pos, &md) != ESP_OK) return 0;
    return md.image_len;
}

// The image's info, scanned as the SD check does (exactly one).
bool slot_info(const esp_partition_t* p, uint32_t len, mw_fw_info_t* out)
{
    // 4.5 + 4 KB, off the stack and out of internal RAM.
    struct work_t { mw_fw_verify_t v; uint8_t buf[MW_FW_SECTOR]; };
    work_t* w = (work_t*)ps_calloc(sizeof(work_t));
    if (!w) return false;
    mw_fw_verify_init(&w->v, (size_t)len + MW_FW_SECTOR);   // contents = len
    bool ok = true;
    for (uint32_t off = 0; off < len && ok; off += MW_FW_SECTOR) {
        const uint32_t k = len - off < MW_FW_SECTOR ? len - off : MW_FW_SECTOR;
        ok = esp_partition_read(p, off, w->buf, k) == ESP_OK;
        if (ok) mw_fw_verify_feed(&w->v, w->buf, k);
    }
    ok = ok && w->v.found == 1 && mw_fw_info_valid(&w->v.info);
    if (ok) *out = w->v.info;
    heap_caps_free(w);
    return ok;
}

void fill_slot(mw_fw_slot_t* s, const esp_partition_t* p, bool running,
               const esp_partition_t* boot)
{
    memset(s, 0, sizeof *s);
    if (!p) return;
    s->present = true;
    s->running = running;
    s->address = p->address;
    s->next_boot = boot && boot->address == p->address;
    snprintf(s->label, sizeof s->label, "%s", p->label);
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    s->trial = esp_ota_get_state_partition(p, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY;
    const uint32_t len = img_len(p);
    s->image_ok = len != 0;
    if (running) {
        s->info = *mw_fw_self_info();
        s->has_info = true;
    } else if (len) {
        s->has_info = slot_info(p, len, &s->info);
    }
}

const esp_partition_t* other_slot(void)
{
    const esp_partition_t* run = esp_ota_get_running_partition();
    const esp_partition_t* o = esp_ota_get_next_update_partition(run);
    return (run && o && o->address != run->address) ? o : NULL;
}

}  // namespace

extern "C" mw_err_t mw_fw_slots(mw_fw_slots_t* out)
{
    if (!out) return MW_ERR_INVALID_ARG;
    memset(out, 0, sizeof *out);
    const esp_partition_t* run = esp_ota_get_running_partition();
    if (!run) return MW_ERR_IO;
    const esp_partition_t* boot = esp_ota_get_boot_partition();
    fill_slot(&out->run, run, true, boot);
    fill_slot(&out->other, other_slot(), false, boot);
    MW_LOGI("fwupd", "slots: %s %s%s, other %s %s", out->run.label, out->run.info.version,
            out->run.trial ? " (trial)" : "", out->other.present ? out->other.label : "-",
            out->other.has_info ? out->other.info.version : "?");
    return MW_OK;
}

extern "C" mw_fw_go_t mw_fw_other_go(const mw_fw_slots_t* s)
{
    if (!s || !s->other.present) return MW_FW_GO_NO_SLOT;
    if (!s->other.image_ok) return MW_FW_GO_EMPTY;
    if (!s->other.has_info) return MW_FW_GO_NO_INFO;
    const mw_fw_info_t* me = mw_fw_self_info();
    const mw_fw_info_t* o = &s->other.info;
    if (strncmp(o->board, me->board, sizeof o->board) != 0) return MW_FW_GO_BOARD;
    if (o->flash_mb != me->flash_mb || (o->ab != 0) != (me->ab != 0)) return MW_FW_GO_LAYOUT;
    // As from the card: never below this device's security epoch (an older
    // image with a known hole must not come back this way either).
    if (o->epoch < me->epoch) return MW_FW_GO_EPOCH;
    if (s->run.trial) return MW_FW_GO_TRIAL;
    return (o->flags & MW_FW_FLAG_ONCE) ? MW_FW_GO_ONCE : MW_FW_GO_FOREVER;
}

extern "C" mw_err_t mw_fw_start_other(bool once)
{
    const esp_partition_t* run = esp_ota_get_running_partition();
    const esp_partition_t* o = other_slot();
    if (!run || !o) return MW_ERR_NOT_SUPPORTED;
    if (once) {
        once_t r;
        memset(&r, 0, sizeof r);
        r.magic = kOnceMagic;
        r.slot = o->address;
        r.back = run->address;
        snprintf(r.from, sizeof r.from, "%s", MW_FIRMWARE_VERSION);
        if (!once_store(&r)) return MW_ERR_IO;
    }
    // With the rollback of the bootloader the slot starts on trial
    // (PENDING_VERIFY): unless it confirms itself, the next restart comes
    // back here. A "once" image never confirms itself in recovery mode.
    const esp_err_t e = esp_ota_set_boot_partition(o);
    if (e != ESP_OK) {
        MW_LOGE("fwupd", "esp_ota_set_boot_partition(%s): %s", o->label, esp_err_to_name(e));
        if (once) once_clear();
        return MW_ERR_IO;
    }
    MW_LOGE("fwupd", "boot slot now %s (%s)", o->label, once ? "once, recovery" : "for good");
    return MW_OK;
}

extern "C" mw_err_t mw_fw_start_recovery_here(void)
{
    const esp_partition_t* run = esp_ota_get_running_partition();
    if (!run) return MW_ERR_IO;
    once_t r;
    memset(&r, 0, sizeof r);
    r.magic = kOnceMagic;
    r.slot = run->address;
    r.back = 0;
    snprintf(r.from, sizeof r.from, "%s", MW_FIRMWARE_VERSION);
    return once_store(&r) ? MW_OK : MW_ERR_IO;
}

extern "C" bool mw_fw_recovery(void)
{
    rcv_check();
    return s_recovery;
}

extern "C" bool mw_fw_recovery_way_back(char to[16])
{
    rcv_check();
    if (to) memcpy(to, s_way_back ? s_back_ver : "", s_way_back ? 16 : 1);
    return s_recovery && s_way_back;
}

extern "C" mw_err_t mw_fw_recovery_keep(void)
{
    rcv_check();
    if (!s_recovery) return MW_ERR_NOT_SUPPORTED;
    if (running_on_trial()) {
        const esp_err_t e = esp_ota_mark_app_valid_cancel_rollback();
        MW_LOGE("fwupd", "recovery: %s kept: %s", MW_FIRMWARE_VERSION, esp_err_to_name(e));
        if (e != ESP_OK) return MW_ERR_IO;
    }
    return MW_OK;
}

// ---- BOOT held for a minute while locked ---------------------------------------------
// GPIO0 is the BOOT strap: sampled only at reset (held at power-on it starts
// the ROM download mode instead), free afterwards. No board uses it for
// anything else; a board that does sets MW_BOOT_BUTTON_PIN -1.
#ifndef MW_BOOT_BUTTON_PIN
#  define MW_BOOT_BUTTON_PIN 0
#endif
#ifndef MW_RESCUE_HOLD_MS
#  define MW_RESCUE_HOLD_MS 60000u          // owner, 2026-12-01: one minute
#endif

namespace {
volatile bool s_rescue_armed = false;
}

extern "C" void mw_fw_rescue_arm(bool on) { s_rescue_armed = on; }

extern "C" void mw_fw_rescue_poll(void)
{
#if MW_BOOT_BUTTON_PIN >= 0
    static bool     inited = false, fired = false;
    static uint32_t last = 0, since = 0;
    const uint32_t now = mw_millis();
    if (now - last < 50) return;
    last = now;
    if (!inited) {
        inited = true;
        gpio_set_direction((gpio_num_t)MW_BOOT_BUTTON_PIN, GPIO_MODE_INPUT);
        gpio_set_pull_mode((gpio_num_t)MW_BOOT_BUTTON_PIN, GPIO_PULLUP_ONLY);
    }
    const bool down = gpio_get_level((gpio_num_t)MW_BOOT_BUTTON_PIN) == 0;
    if (!down || !s_rescue_armed || fired || s_recovery) { since = 0; return; }
    if (!since) { since = now ? now : 1; return; }
    if (now - since < MW_RESCUE_HOLD_MS) return;
    fired = true;
    // Nothing on the screen: the game (or the password field) stays a game.
    static mw_fw_slots_t sl;
    mw_err_t e = mw_fw_slots(&sl);
    const mw_fw_go_t go = e == MW_OK ? mw_fw_other_go(&sl) : MW_FW_GO_NO_SLOT;
    if (go == MW_FW_GO_ONCE) {
        e = mw_fw_start_other(true);
    } else if (go == MW_FW_GO_TRIAL && sl.other.has_info &&
               (sl.other.info.flags & MW_FW_FLAG_ONCE)) {
        // This firmware is on trial: the restart goes back to the old one
        // anyway; the record makes it start in recovery mode.
        once_t r;
        memset(&r, 0, sizeof r);
        r.magic = kOnceMagic;
        r.slot = sl.other.address;
        snprintf(r.from, sizeof r.from, "%s", MW_FIRMWARE_VERSION);
        e = once_store(&r) ? MW_OK : MW_ERR_IO;
    } else {
        // No usable other slot (one slot, older image, ...): this firmware
        // in recovery mode. A permanent switch never happens without a password.
        e = mw_fw_start_recovery_here();
    }
    MW_LOGE("fwupd", "BOOT held %u s: %s (%d), restarting", (unsigned)(MW_RESCUE_HOLD_MS / 1000),
            mw_err_str(e), (int)go);
    if (e == MW_OK) mw_reboot();
    fired = false;                     // not done: again only after a new full minute
    since = 0;
#endif
}

#endif  // ARDUINO
