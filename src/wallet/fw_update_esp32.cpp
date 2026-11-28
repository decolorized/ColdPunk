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

#include "esp_efuse.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_secure_boot.h"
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

// The one copy of the magic in the image (~mw_fw_info_magic_inv).
extern "C" __attribute__((used)) const mw_fw_info_t mw_fw_info_image = {
    { 0x43, 0x50, 0x46, 0x57, 0x49, 0x4E, 0x46, 0x4F,
      0xA5, 0xEC, 0x3B, 0xD8, 0x71, 0x9E, 0x0F, 0xC2 },
    MW_FW_INFO_VER, MW_FW_SECURITY_EPOCH, MW_FLASH_MB, MW_FLASH_AB,
    0, (uint8_t)MW_USERS_SLOTS,                      // flags, account slots
    MW_FIRMWARE_VERSION, BOARD_NAME, MW_FW_INFO_END,
};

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

// ---- the card and the slot ------------------------------------------------------
struct dev_io_t {
    const char*            path;
    uint32_t               len;
    const esp_partition_t* part;
    esp_ota_handle_t       h;
    bool                   open, ended;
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
    const esp_err_t e = esp_ota_write(d->h, b, len);
    if (e != ESP_OK) MW_LOGE("fwupd", "esp_ota_write: %s", esp_err_to_name(e));
    return e == ESP_OK ? MW_OK : MW_ERR_IO;
}

mw_err_t d_finish(void* c)
{
    dev_io_t* d = (dev_io_t*)c;
    const esp_err_t e = esp_ota_end(d->h);               // also the image check of ESP-IDF
    d->ended = true;
    if (e != ESP_OK) MW_LOGE("fwupd", "esp_ota_end: %s", esp_err_to_name(e));
    return e == ESP_OK ? MW_OK : MW_ERR_CHECKSUM;
}

mw_err_t d_dread(void* c, size_t off, uint8_t* b, size_t len)
{
    dev_io_t* d = (dev_io_t*)c;
    return esp_partition_read(d->part, off, b, len) == ESP_OK ? MW_OK : MW_ERR_IO;
}

void d_abort(void* c)
{
    dev_io_t* d = (dev_io_t*)c;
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
    out->slot = t ? t->size : 0;
    out->keys = (const uint8_t (*)[32])s_keys;
    out->nkeys = s_nkeys;
}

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
    static mw_sd_entry_t ent[32];
    static const char* const dirs[] = { "/", "/update" };
    mw_fw_self_t s;
    mw_fw_self(&s);
    if (!out || max <= 0) return 0;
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
    const esp_partition_t* t = target();
    if (!r || r->why != MW_FW_OK || !t) return MW_ERR_INVALID_ARG;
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

extern "C" void mw_fw_boot_confirm(void)
{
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

#endif  // ARDUINO
