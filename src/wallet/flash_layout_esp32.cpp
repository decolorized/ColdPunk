// flash_layout.h on the device. See flash_layout.h for the layouts.
//
// The partition table update writes flash below 0x9000, which ESP-IDF's own
// flash API refuses (CONFIG_SPI_FLASH_DANGEROUS_WRITE_ABORTS in the Arduino
// core's prebuilt sdkconfig) and esp_flash_write_encrypted() only does on the
// main chip through that same check. So the sector is written with the ROM
// SPI flash routines, with the caches and the other core stopped as ESP-IDF
// does it, from IRAM. Before the table is touched the very same routine
// writes and reads back a test sector outside every partition: if the ROM
// path does not work on this chip, that test fails and nothing changed.
//
// ASSUMPTIONS (to be confirmed on hardware before MW_PT_UPDATE_ON_LOCKED):
//   * esp_rom_spiflash_erase_sector / _write / _write_encrypted of the
//     ESP32-S3 ROM work after ESP-IDF has set the flash up (QIO, 80 MHz);
//   * spi_flash_disable_interrupts_caches_and_other_cpu() is exported by
//     the core's spi_flash component (esp_private/cache_utils.h);
//   * one 4 KB sector erase finishes within the interrupt watchdog time;
//   * the bootloader reads only the first 0xC00 bytes of the sector (the
//     rest stays erased, as the build and the first encryption left it);
//   * esp_flash_get_physical_size() reports the chip's real size (JEDEC ID).
//
// SPDX-License-Identifier: MIT
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include "flash_layout.h"
#include "secure_storage.h"
#include "../hal/log.h"

#include <stdio.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_err.h"
#include "esp_flash.h"
#include "esp_flash_encrypt.h"
#include "esp_flash_partitions.h"
#include "esp_partition.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "esp_image_format.h"
#include "esp_rom_md5.h"
#include "esp_rom_spiflash.h"
#include "esp_private/cache_utils.h"
#include "esp32s3/rom/cache.h"

namespace {

constexpr uint32_t kSector = 0x1000;

// The three table buffers (3 x 3 KB). Internal RAM, never PSRAM: the ROM
// routines read them with the caches off. Taken from the heap only while a
// public call below runs (0.3.23; they were static .dram1 before), so the
// 9 KB stay free the rest of the time. Bufs nests: the outermost one
// allocates, the last one out frees.
uint8_t* s_new = nullptr;
uint8_t* s_old = nullptr;
uint8_t* s_chk = nullptr;
int s_users = 0;

struct Bufs {
    Bufs() {
        if (s_users++ > 0) return;
        uint8_t* b = (uint8_t*)heap_caps_aligned_alloc(
            16, 3 * MW_PT_LEN, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        if (!b) {
            MW_LOGE("flash", "no internal RAM for the table buffers");
            return;
        }
        s_new = b;
        s_old = b + MW_PT_LEN;
        s_chk = b + 2 * MW_PT_LEN;
    }
    ~Bufs() {
        if (--s_users > 0) return;
        if (s_new) heap_caps_free(s_new);
        s_new = s_old = s_chk = nullptr;
    }
    bool ok() const { return s_new != nullptr; }
    Bufs(const Bufs&) = delete;
    Bufs& operator=(const Bufs&) = delete;
};

bool fe_on(void) { return esp_flash_encryption_enabled(); }

// What the CPU sees at addr (decrypted with flash encryption on).
bool flash_read(uint32_t addr, void* dst, uint32_t len) {
    const esp_err_t e = fe_on() ? esp_flash_read_encrypted(NULL, addr, dst, len)
                                : esp_flash_read(NULL, dst, addr, len);
    return e == ESP_OK;
}

// Erases one sector and writes len bytes at its start (encrypted with flash
// encryption on). IRAM, caches and the other core stopped.
IRAM_ATTR esp_rom_spiflash_result_t rom_rewrite(uint32_t addr, const uint8_t* data,
                                                uint32_t len, bool enc) {
    spi_flash_disable_interrupts_caches_and_other_cpu();
    esp_rom_spiflash_result_t r = esp_rom_spiflash_erase_sector(addr / kSector);
    if (r == ESP_ROM_SPIFLASH_RESULT_OK && len) {
        r = enc ? esp_rom_spiflash_write_encrypted(addr, (uint32_t*)data, len)
                : esp_rom_spiflash_write(addr, (const uint32_t*)data, len);
    }
    Cache_Invalidate_DCache_All();
    Cache_Invalidate_ICache_All();
    spi_flash_enable_interrupts_caches_and_other_cpu();
    return r;
}

// Writes data at addr and reads it back.
bool write_check(uint32_t addr, const uint8_t* data, uint32_t len) {
    if (!s_chk) return false;
    if (rom_rewrite(addr, data, len, fe_on()) != ESP_ROM_SPIFLASH_RESULT_OK) return false;
    if (!flash_read(addr, s_chk, len)) return false;
    return memcmp(s_chk, data, len) == 0;
}

void rom_md5(const uint8_t* data, size_t len, uint8_t out[16]) {
    md5_context_t ctx;
    esp_rom_md5_init(&ctx);
    esp_rom_md5_update(&ctx, data, len);
    esp_rom_md5_final(out, &ctx);
}

// The known layout the table on the flash is, byte for byte as
// gen_esp32part writes it (entries, MD5 entry, FF). s_old holds it.
const mw_layout_t* table_on_flash(void) {
    if (!s_old) return nullptr;
    if (!flash_read(MW_PT_ADDR, s_old, MW_PT_LEN)) return nullptr;
    mw_pt_part_t p[MW_PT_MAX];
    char labels[MW_PT_MAX][17];
    const int n = mw_layout_parse(s_old, p, labels);
    if (n <= 0) return nullptr;
    const mw_layout_t* l = mw_layout_match(p, n);
    if (!l) return nullptr;
    mw_layout_table(l, s_chk, rom_md5);        // also checks the MD5 entry
    return memcmp(s_chk, s_old, MW_PT_LEN) == 0 ? l : nullptr;
}

uint32_t board_bytes(void) {
    uint32_t sz = 0;
    if (esp_flash_get_physical_size(esp_flash_default_chip, &sz) != ESP_OK) return 0;
    return sz;
}

uint32_t layout_end(const mw_layout_t* l) {
    uint32_t e = 0;
    for (uint8_t i = 0; i < l->n; i++)
        if (l->p[i].offset + l->p[i].size > e) e = l->p[i].offset + l->p[i].size;
    return e;
}

bool overlaps(uint32_t a, uint32_t an, uint32_t b, uint32_t bn) {
    return a < b + bn && b < a + an;
}

// A sector outside every partition of the table in use (nothing keeps data
// there), above the bootloader, for the test write; erased again afterwards.
bool test_sector(const mw_layout_t* cur, uint32_t board, uint32_t* out) {
    for (uint32_t a = board - kSector; a >= 0x10000; a -= kSector) {
        bool free_ = true;
        for (uint8_t i = 0; i < cur->n && free_; i++)
            free_ = !overlaps(a, kSector, cur->p[i].offset, cur->p[i].size);
        if (free_) { *out = a; return true; }
    }
    return false;
}

// Length of the valid image in p (0: none).
uint32_t image_len(const esp_partition_t* p) {
    if (!p) return 0;
    const esp_partition_pos_t pos = { p->address, p->size };
    esp_image_metadata_t md;
    memset(&md, 0, sizeof md);
    if (esp_image_verify(ESP_IMAGE_VERIFY_SILENT, &pos, &md) != ESP_OK) return 0;
    return md.image_len;
}

int slot_state(const esp_partition_t* p) {
    if (!p) return MW_FW_SLOT_NONE;
    return image_len(p) ? MW_FW_SLOT_OK : MW_FW_SLOT_EMPTY;
}

// The checks of mw_pt_update_available(); *cur: the table in use.
bool pt_update_ok(const mw_layout_t** cur_out) {
    const mw_layout_t* self = mw_layout_self();
    const mw_layout_t* cur = table_on_flash();
    if (!self || !cur || cur == self) return false;
    const uint32_t board = board_bytes();
    if (board == 0 || layout_end(self) > board) return false;
    if ((uint32_t)self->mb << 20 > board) return false;
    // nvs, otadata and the storage start stay; the storage only grows.
    static const char* const keep[] = { "nvs", "otadata" };
    for (const char* k : keep) {
        const mw_pt_part_t* a = mw_layout_part(cur, k);
        const mw_pt_part_t* b = mw_layout_part(self, k);
        if (!a || !b || a->offset != b->offset || a->size != b->size) return false;
    }
    const mw_pt_part_t* sa = mw_layout_part(cur, "storage");
    const mw_pt_part_t* sb = mw_layout_part(self, "storage");
    if (!sa || !sb || sa->offset != sb->offset || sb->size < sa->size) return false;
    // app0 runs and its image fits the new app0.
    const esp_partition_t* run = esp_ota_get_running_partition();
    const mw_pt_part_t* a0 = mw_layout_part(self, "app0");
    if (!run || !a0 || run->address != a0->offset) return false;
    const uint32_t len = image_len(run);
    if (len == 0 || len > a0->size) return false;
    if (cur_out) *cur_out = cur;
    return true;
}

}  // namespace

extern "C" void mw_flash_info(mw_flash_info_t* out)
{
    if (!out) return;
    memset(out, 0, sizeof *out);
    out->board_bytes = board_bytes();
    out->built_mb = MW_FLASH_MB;
    out->built_ab = MW_FLASH_AB != 0;
    out->has_ota1 = esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                                             ESP_PARTITION_SUBTYPE_APP_OTA_1, NULL) != NULL;
    {
        Bufs bufs;
        out->table = table_on_flash();
    }
    out->smaller_build = out->board_bytes > ((uint32_t)MW_FLASH_MB << 20);
    out->header_bytes = esp_flash_default_chip ? esp_flash_default_chip->size : 0;
    out->header_small = out->header_bytes != 0 &&
                        out->header_bytes < ((uint32_t)MW_FLASH_MB << 20);
    MW_LOGI("flash", "board %u MB, header %u MB, build %u MB%s, table %s",
            (unsigned)(out->board_bytes >> 20), (unsigned)(out->header_bytes >> 20),
            (unsigned)MW_FLASH_MB, MW_FLASH_AB ? " A/B" : "",
            out->table ? out->table->name : "unknown");
}

extern "C" mw_err_t mw_fw_check(mw_fw_check_t* out)
{
    if (!out) return MW_ERR_INVALID_ARG;
    memset(out, 0, sizeof *out);
    const esp_partition_t* run = esp_ota_get_running_partition();
    if (!run) return MW_ERR_IO;
    snprintf(out->running, sizeof out->running, "%s", run->label);
    out->running_ok = slot_state(run) == MW_FW_SLOT_OK;
    const esp_partition_t* other = esp_ota_get_next_update_partition(run);
    if (other && other != run) {
        snprintf(out->other, sizeof out->other, "%s", other->label);
        out->other_state = slot_state(other);
    } else {
        out->other_state = MW_FW_SLOT_NONE;
    }
    if (esp_app_get_elf_sha256(out->elf_sha, sizeof out->elf_sha) == 0) out->elf_sha[0] = 0;
    MW_LOGI("flash", "firmware check: %s %s, other %s %d", out->running,
            out->running_ok ? "ok" : "BAD", out->other[0] ? out->other : "-", out->other_state);
    return MW_OK;
}

extern "C" uint32_t mw_fw_running_end(void)
{
    const esp_partition_t* run = esp_ota_get_running_partition();
    const uint32_t len = image_len(run);
    return len ? run->address + len : 0;
}

extern "C" bool mw_pt_update_available(void)
{
    Bufs bufs;
    return bufs.ok() && pt_update_ok(nullptr);
}

extern "C" mw_err_t mw_pt_update(void)
{
    Bufs bufs;
    if (!bufs.ok()) return MW_ERR_MEMORY;
    const mw_layout_t* cur = nullptr;
    if (!pt_update_ok(&cur)) return MW_ERR_NOT_SUPPORTED;      // s_old = table
    if (mw_secure_flashing_locked() && !MW_PT_UPDATE_ON_LOCKED) {
        MW_LOGE("flash", "partition table update refused: updates are locked");
        return MW_ERR_NOT_SUPPORTED;
    }
    const mw_layout_t* self = mw_layout_self();
    mw_layout_table(self, s_new, rom_md5);

    // 1. The same write on a sector no partition uses.
    uint32_t t = 0;
    if (!test_sector(cur, board_bytes(), &t)) return MW_ERR_IO;
    const bool probe_ok = write_check(t, s_new, MW_PT_LEN);
    (void)rom_rewrite(t, s_new, 0, false);         // erase it again
    if (!probe_ok) {
        MW_LOGE("flash", "test write at 0x%x failed: table not touched", (unsigned)t);
        return MW_ERR_IO;
    }

    // 2. The table. From here until it reads back right the device must not
    // lose power.
    MW_LOGE("flash", "writing the partition table: layout %s -> %s", cur->name, self->name);
    for (int i = 0; i < 3; ++i)
        if (write_check(MW_PT_ADDR, s_new, MW_PT_LEN)) {
            MW_LOGI("flash", "partition table written and verified");
            return MW_OK;
        }
    MW_LOGE("flash", "the new table does not read back: restoring the old one");
    for (int i = 0; i < 3; ++i)
        if (write_check(MW_PT_ADDR, s_old, MW_PT_LEN)) return MW_ERR_CHECKSUM;
    MW_LOGE("flash", "the old table does not read back either");
    return MW_ERR_FORMAT;
}

#endif  // ARDUINO && !MW_HOST_BUILD
