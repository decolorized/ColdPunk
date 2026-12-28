// The Chrome extension carried by the device: the storage and the card.
// The rules are ext_pack.c.
//
// SPDX-License-Identifier: MIT
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include "ext_pack.h"
#include "file_store.h"
#include "flash_layout.h"
#include "../hal/display_drivers.h"
#include "../hal/log.h"
#include "../hal/psram_static.h"

#include "esp_ota_ops.h"
#include "esp_partition.h"

#include <stdio.h>
#include <string.h>

namespace {

const uint8_t kSha[32] = MW_EXT_SHA256;          // the packed zip
const uint8_t kRawSha[32] = MW_EXT_RAW_SHA256;   // the one ext_data.c holds
constexpr char kPrefix[] = "ext_";

// "ext_" + the first 8 bytes of the hash: an archive kept by a firmware that
// knows another version has another name.
void own_name(char out[MW_FSTORE_NAME_MAX + 1])
{
    size_t n = (size_t)snprintf(out, MW_FSTORE_NAME_MAX + 1, "%s", kPrefix);
    for (int i = 0; i < 8; i++)
        n += (size_t)snprintf(out + n, MW_FSTORE_NAME_MAX + 1 - n, "%02x", kSha[i]);
}

struct store_rd_t { mw_fstore_rd_t* r; size_t left; };

mw_err_t rd_store(void* c, uint8_t* b, size_t cap, size_t* got)
{
    store_rd_t* s = (store_rd_t*)c;
    const size_t k = cap < s->left ? cap : s->left;
    *got = 0;
    if (!k) return MW_OK;
    const mw_err_t e = mw_fstore_rget(s->r, b, k);
    if (e != MW_OK) return e;
    s->left -= k;
    *got = k;
    return MW_OK;
}

mw_err_t rd_card(void* c, uint8_t* b, size_t cap, size_t* got)
{
    (void)c;
    return mw_sd_stream_read(b, cap, got);
}

mw_err_t cp_store(void* c, const uint8_t* b, size_t n) { return mw_fstore_wput((mw_fstore_wr_t*)c, b, n); }

mw_err_t cp_card(void* c, const uint8_t* b, size_t n) { (void)c; return mw_sd_wstream_write(b, n); }

// A file of the card against the zip of its size.
mw_err_t check_card(const char* name, int stage, mw_ext_prog_fn prog)
{
    uint32_t size = 0;
    mw_err_t e = mw_sd_stream_open(name, &size);
    if (e != MW_OK) return e;
    e = size == MW_EXT_SIZE ? mw_ext_check(rd_card, NULL, MW_EXT_SIZE, kSha, NULL, NULL, stage, prog)
      : size == MW_EXT_RAW_SIZE
            ? mw_ext_check(rd_card, NULL, MW_EXT_RAW_SIZE, kRawSha, NULL, NULL, stage, prog)
            : MW_ERR_CHECKSUM;
    mw_sd_stream_close();
    return e;
}

// ---- the zip in the second firmware slot --------------------------------------
struct slot_rd_t { const esp_partition_t* p; uint32_t at; };

mw_err_t rd_slot(void* c, uint8_t* b, size_t cap, size_t* got)
{
    slot_rd_t* s = (slot_rd_t*)c;
    const size_t left = MW_EXT_SIZE - s->at, k = cap < left ? cap : left;
    *got = 0;
    if (!k) return MW_OK;
    if (esp_partition_read(s->p, s->at, b, k) != ESP_OK) return MW_ERR_IO;
    s->at += (uint32_t)k;
    *got = k;
    return MW_OK;
}

const esp_partition_t* staged_slot(void)
{
    if (!MW_FLASH_AB || !mw_ext_can_store() || !mw_ext_known()) return NULL;
    const esp_partition_t* run = esp_ota_get_running_partition();
    const esp_partition_t* p = esp_ota_get_next_update_partition(NULL);
    if (!run || !p || p->address == run->address || p->size < MW_EXT_SIZE) return NULL;
    uint8_t h[4];                                    // an app image starts with 0xE9
    if (esp_partition_read(p, 0, h, sizeof h) != ESP_OK) return NULL;
    return memcmp(h, "PK\x03\x04", 4) == 0 ? p : NULL;
}

// `check` reads the source from its start, `copy` as well: the first pass
// only checks, so that nothing kept is given up for a wrong file.
mw_err_t keep(mw_ext_read_fn rd, void* ctx, mw_err_t (*rewind)(void*), mw_ext_prog_fn prog)
{
    mw_err_t e = mw_ext_check(rd, ctx, MW_EXT_SIZE, kSha, NULL, NULL, MW_EXT_ST_CHECK, prog);
    if (e == MW_OK) e = rewind(ctx);
    if (e == MW_OK) e = mw_ext_remove();
    size_t room = 0;
    if (e == MW_OK) e = mw_fstore_free_bytes(&room);
    if (e == MW_OK && room < (size_t)MW_EXT_SIZE + MW_EXT_KEEP_FREE) e = MW_ERR_RANGE;
    if (e != MW_OK) return e;

    char own[MW_FSTORE_NAME_MAX + 1];
    own_name(own);
    mw_fstore_wr_t* w = NULL;
    if ((e = mw_fstore_wopen(own, &w)) != MW_OK) return e;
    e = mw_ext_check(rd, ctx, MW_EXT_SIZE, kSha, cp_store, w, MW_EXT_ST_STORE, prog);
    if (e != MW_OK) { mw_fstore_wabort(w); return e; }
    if ((e = mw_fstore_wcommit(w, NULL, 0)) != MW_OK) return e;
    // What the flash really holds.
    store_rd_t s = { NULL, 0 };
    e = mw_fstore_ropen(own, &s.r, &s.left);
    if (e == MW_OK) {
        e = mw_ext_check(rd_store, &s, MW_EXT_SIZE, kSha, NULL, NULL, MW_EXT_ST_VERIFY, prog);
        mw_fstore_rclose(s.r);
    }
    if (e != MW_OK) (void)mw_fstore_remove(own);
    return e;
}

}  // namespace

extern "C" bool mw_ext_can_store(void) { return MW_FLASH_MB >= 16; }

extern "C" mw_ext_state_t mw_ext_state(void)
{
    char own[MW_FSTORE_NAME_MAX + 1];
    own_name(own);
    size_t len = 0;
    if (mw_fstore_size(own, &len) == MW_OK && len == MW_EXT_SIZE) return MW_EXT_STORED;
    return mw_fstore_list(kPrefix, NULL, 0) > 0 ? MW_EXT_OLD : MW_EXT_NONE;
}

extern "C" mw_err_t mw_ext_remove(void)
{
    char names[4][MW_FSTORE_NAME_MAX + 1];
    for (;;) {
        const int n = mw_fstore_list(kPrefix, names, 4);
        if (n < 0) return MW_ERR_IO;
        if (n == 0) return MW_OK;
        for (int i = 0; i < n && i < 4; i++) {
            const mw_err_t e = mw_fstore_remove(names[i]);
            if (e != MW_OK) return e;
        }
    }
}

extern "C" mw_err_t mw_ext_find(char* name, size_t cap)
{
    constexpr int kMax = 64;
    MW_PSRAM_STATIC(mw_sd_entry_t, all, [kMax]);
    int n = 0;
    const mw_err_t e = mw_sd_list_files("/", all, kMax, &n);
    if (e != MW_OK) return e;
    // Browsers rename a second download ("... (1).zip"): the size picks
    // the file, the hash decides.
    bool other = false;
    for (int i = 0; i < n; i++) {
        const char* nm = all[i].name;
        if (strncmp(nm, MW_EXT_FILE_PFX, sizeof(MW_EXT_FILE_PFX) - 1) != 0) continue;
        if (all[i].size == MW_EXT_SIZE || all[i].size == MW_EXT_RAW_SIZE) {
            if (strlen(nm) >= cap) return MW_ERR_TOO_MANY;
            snprintf(name, cap, "%s", nm);
            return MW_OK;
        }
        other = true;
    }
    return other ? MW_ERR_VERSION : MW_ERR_IO;
}

extern "C" mw_err_t mw_ext_store(const char* name, mw_ext_prog_fn prog)
{
    if (!mw_ext_known() || !mw_ext_can_store()) return MW_ERR_NOT_SUPPORTED;
    uint32_t size = 0;
    mw_err_t e = mw_sd_stream_open(name, &size);
    if (e != MW_OK) return e;
    e = size == MW_EXT_RAW_SIZE ? MW_ERR_VERSION
                                : keep(rd_card, NULL, [](void*) { return mw_sd_stream_seek(0); }, prog);
    mw_sd_stream_close();
    MW_LOGI("ext", "keep extension %s: %s", MW_EXT_VERSION, mw_err_str(e));
    return e;
}

extern "C" bool mw_ext_staged(void) { return staged_slot() != NULL; }

extern "C" mw_err_t mw_ext_store_staged(mw_ext_prog_fn prog)
{
    slot_rd_t s = { staged_slot(), 0 };
    if (!s.p) return MW_ERR_NOT_SUPPORTED;
    const mw_err_t e = keep(rd_slot, &s, [](void* c) { ((slot_rd_t*)c)->at = 0; return MW_OK; }, prog);
    (void)esp_partition_erase_range(s.p, 0, s.p->erase_size);
    MW_LOGI("ext", "extension %s from the second slot: %s", MW_EXT_VERSION, mw_err_str(e));
    return e;
}

extern "C" mw_err_t mw_ext_check_card(const char* name, mw_ext_prog_fn prog)
{
    if (!mw_ext_known()) return MW_ERR_NOT_SUPPORTED;
    const mw_err_t e = check_card(name, MW_EXT_ST_CHECK, prog);
    MW_LOGI("ext", "check extension %s: %s", MW_EXT_VERSION, mw_err_str(e));
    return e;
}

extern "C" mw_err_t mw_ext_write_card(mw_ext_prog_fn prog)
{
    if (!mw_ext_known()) return MW_ERR_NOT_SUPPORTED;
    static const char kFile[] = "/" MW_EXT_FILE_PFX MW_EXT_VERSION MW_EXT_FILE_SFX;
    const uint32_t bytes = mw_ext_write_size();
    // An older copy under this name is truncated: its room counts as free.
    uint64_t room = 0;
    uint32_t old = 0;
    if (mw_sd_stream_open(kFile, &old) == MW_OK) mw_sd_stream_close();
    else old = 0;
    if (mw_sd_free_bytes(&room) == MW_OK && room + old < (uint64_t)bytes + 65536u) return MW_ERR_RANGE;

    mw_err_t e;
#if MW_EXT_EMBED
    mw_ext_xz_t x;
    e = mw_ext_xz_open(&x, (const uint8_t*)mw_ext_xz_data, MW_EXT_XZ_SIZE);
#else
    char own[MW_FSTORE_NAME_MAX + 1];
    own_name(own);
    store_rd_t s = { NULL, 0 };
    e = mw_fstore_ropen(own, &s.r, &s.left);
    if (e != MW_OK) return e;
#endif
    if (e == MW_OK) e = mw_sd_wstream_open(kFile, false, NULL);
    const bool opened = e == MW_OK;
    if (opened) {
#if MW_EXT_EMBED
        e = mw_ext_check(mw_ext_xz_read, &x, bytes, kRawSha, cp_card, NULL, MW_EXT_ST_CARD, prog);
#else
        e = mw_ext_check(rd_store, &s, bytes, kSha, cp_card, NULL, MW_EXT_ST_CARD, prog);
#endif
        const mw_err_t ce = mw_sd_wstream_close();
        if (e == MW_OK) e = ce;
    }
#if MW_EXT_EMBED
    mw_ext_xz_close(&x);
#else
    mw_fstore_rclose(s.r);
#endif

    // The card mounted again (nothing cached) and the file read back.
    if (e == MW_OK) {
        mw_sd_release();
        e = mw_sd_ensure();
        if (e == MW_OK) e = check_card(kFile, MW_EXT_ST_VERIFY, prog);
    }
    if (e != MW_OK && opened) (void)mw_sd_unlink(kFile);   // no half file is left
    MW_LOGI("ext", "extension %s to the card: %s", MW_EXT_VERSION, mw_err_str(e));
    return e;
}

#endif
