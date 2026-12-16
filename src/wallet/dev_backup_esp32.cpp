// Device backup to the SD card, on the device: the raw flash, the card, the
// device key and the check of a firmware slot. The rules are dev_backup.c.
//
// ASSUMPTIONS (not yet tried on hardware):
//   * esp_flash_read / _write / _erase_region on esp_flash_default_chip are
//     raw: with flash encryption a read gives the ciphertext and a write
//     stores the bytes as given, so a copy written back at the same address
//     on the same chip decrypts as before;
//   * the restore never touches the bootloader, the partition table or the
//     running firmware slot (CONFIG_SPI_FLASH_DANGEROUS_WRITE would abort);
//   * esp_image_verify() and esp_partition_read() read app slots decrypted;
//   * SD.totalBytes()/usedBytes() and File "r+" work on the core in use.
//
// SPDX-License-Identifier: MIT
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include "dev_backup.h"
#include "fw_update.h"
#include "secure_storage.h"
#include "../config/app_config.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"
#include "../hal/display_drivers.h"
#include "../hal/log.h"

#include <stdio.h>
#include <string.h>

#include "esp_efuse.h"
#include "esp_flash.h"
#include "esp_flash_encrypt.h"
#include "esp_heap_caps.h"
#include "esp_image_format.h"
#include "esp_mac.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_secure_boot.h"

#ifndef MW_FLASH_AB
#define MW_FLASH_AB 1
#endif

namespace {

constexpr size_t kBuf = 32 * 1024;

mw_bk_prog_fn s_prog = NULL;

// ---- keys ---------------------------------------------------------------------------
// HMAC(eFuse, tag 0x00) - the same peripheral as the password KDF, with tags
// of its own (device_id.h explains why such answers give nothing away).
bool hw(const char* tag, uint8_t out[32])
{
    uint8_t msg[32];
    const size_t n = strlen(tag);
    if (n + 1 > sizeof msg) return false;
    memcpy(msg, tag, n);
    msg[n] = 0;
    bool bound = false;
    const bool ok = mw_secure_hw_hmac(msg, n + 1, out, &bound) == MW_OK && bound;
    if (!ok) mw_memzero(out, 32);
    return ok;
}

mw_err_t auth(void* ctx, const uint8_t* msg, size_t len, uint8_t out[32])
{
    (void)ctx;
    uint8_t k[32];
    if (!hw("mw.bk.auth.v1", k)) return MW_ERR_NOT_SUPPORTED;
    mw_hmac_sha256(k, sizeof k, msg, len, out);
    mw_memzero(k, sizeof k);
    return MW_OK;
}

// ---- the flash -------------------------------------------------------------------------
mw_err_t fl_read(void* c, uint32_t a, uint8_t* b, size_t n)
{
    (void)c;
    return esp_flash_read(esp_flash_default_chip, b, a, n) == ESP_OK ? MW_OK : MW_ERR_IO;
}

mw_err_t fl_erase(void* c, uint32_t a, size_t n)
{
    (void)c;
    const esp_err_t e = esp_flash_erase_region(esp_flash_default_chip, a, n);
    if (e != ESP_OK) MW_LOGE("backup", "erase 0x%x+%u: %s", (unsigned)a, (unsigned)n, esp_err_to_name(e));
    return e == ESP_OK ? MW_OK : MW_ERR_IO;
}

mw_err_t fl_write(void* c, uint32_t a, const uint8_t* b, size_t n)
{
    (void)c;
    const esp_err_t e = esp_flash_write(esp_flash_default_chip, b, a, n);
    if (e != ESP_OK) MW_LOGE("backup", "write 0x%x: %s", (unsigned)a, esp_err_to_name(e));
    return e == ESP_OK ? MW_OK : MW_ERR_IO;
}

// ---- the card ------------------------------------------------------------------------------
mw_err_t f_create(void* c, const char* p) { (void)c; return mw_sd_wstream_open(p, false, NULL); }
mw_err_t f_wopen(void* c, const char* p, uint32_t* s) { (void)c; return mw_sd_wstream_open(p, true, s); }
mw_err_t f_write(void* c, const uint8_t* b, size_t n) { (void)c; return mw_sd_wstream_write(b, n); }
mw_err_t f_close(void* c) { (void)c; return mw_sd_wstream_close(); }
mw_err_t f_open(void* c, const char* p, uint32_t* s) { (void)c; return mw_sd_stream_open(p, s); }
mw_err_t f_seek(void* c, uint32_t pos) { (void)c; return mw_sd_stream_seek(pos); }
void     f_rclose(void* c) { (void)c; mw_sd_stream_close(); }

mw_err_t f_read(void* c, uint8_t* b, size_t n, size_t* got)
{
    (void)c;
    // The stream may return less than asked: read until full or the end.
    size_t have = 0;
    while (have < n) {
        size_t k = 0;
        const mw_err_t e = mw_sd_stream_read(b + have, n - have, &k);
        if (e != MW_OK) return e;
        if (!k) break;
        have += k;
    }
    *got = have;
    return MW_OK;
}

mw_err_t f_put(void* c, const char* p, const uint8_t* b, size_t n) { (void)c; return mw_sd_write_file(p, b, n); }
mw_err_t f_get(void* c, const char* p, uint8_t* b, size_t cap, size_t* n) { (void)c; return mw_sd_read_file(p, b, cap, n); }
mw_err_t f_remove(void* c, const char* p) { (void)c; return mw_sd_unlink(p); }
mw_err_t f_erase(void* c, const char* p)
{
    (void)c;
    const mw_err_t e = mw_sd_erase_file(p);
    MW_LOGI("backup", "card erase %s: %s", p, mw_err_str(e));
    return e;
}

mw_err_t f_remount(void* c)
{
    (void)c;
    mw_sd_release();                         // everything flushed, unmounted
    return mw_sd_ensure();                   // a fresh mount: nothing cached
}

void rng(void* c, uint8_t* b, size_t n) { (void)c; mw_random_bytes(b, n); }

void prog(void* c, int stage, int pm)
{
    (void)c;
    if (s_prog) s_prog(stage, pm);
}

// ---- a firmware slot that would start -----------------------------------------------------
const esp_partition_t* part_at(uint32_t addr)
{
    const esp_partition_t* found = NULL;
    esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_APP,
                                                     ESP_PARTITION_SUBTYPE_ANY, NULL);
    for (; it && !found; it = esp_partition_next(it)) {
        const esp_partition_t* p = esp_partition_get(it);
        if (p->address == addr) found = p;
    }
    if (it) esp_partition_iterator_release(it);
    return found;
}

mw_err_t slot_check(void* c, const mw_bk_part_t* bp)
{
    (void)c;
    const esp_partition_t* p = part_at(bp->offset);
    if (!p) return MW_ERR_RANGE;
    const esp_partition_pos_t pos = { p->address, p->size };
    esp_image_metadata_t md;
    memset(&md, 0, sizeof md);
    if (esp_image_verify(ESP_IMAGE_VERIFY_SILENT, &pos, &md) != ESP_OK || !md.image_len) {
        MW_LOGE("backup", "slot %s: no valid image", p->label);
        return MW_ERR_FORMAT;
    }
    // The image plus its signature sector, as the SD update checks a file.
    const uint32_t L = (md.image_len + MW_FW_SECTOR - 1) & ~(MW_FW_SECTOR - 1);
    mw_fw_self_t s;
    mw_fw_self(&s);
    s.version = "0.0.0";                     // older is what a restore is for
    s.slot = p->size;
    const bool sigs = s.nkeys > 0;
    const uint32_t total = sigs ? L + MW_FW_SECTOR : L;
    if (total > p->size) return MW_ERR_RANGE;
    struct work_t { mw_fw_verify_t v; uint8_t buf[MW_FW_SECTOR]; };
    work_t* w = (work_t*)heap_caps_calloc(1, sizeof(work_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!w) w = (work_t*)heap_caps_calloc(1, sizeof(work_t), MALLOC_CAP_8BIT);
    if (!w) return MW_ERR_MEMORY;
    mw_fw_verify_init(&w->v, total);
    bool ok = true;
    for (uint32_t off = 0; off < total && ok; off += MW_FW_SECTOR) {
        ok = esp_partition_read(p, off, w->buf, MW_FW_SECTOR) == ESP_OK;
        if (ok) mw_fw_verify_feed(&w->v, w->buf, MW_FW_SECTOR);
    }
    mw_err_t e = ok ? MW_OK : MW_ERR_IO;
    if (e == MW_OK && sigs) {
        static mw_fw_result_t r;
        mw_fw_verify_finish(&w->v, &s, true, &r);
        if (r.why != MW_FW_OK) {
            MW_LOGE("backup", "slot %s: firmware check %d", p->label, (int)r.why);
            e = MW_ERR_SIGNATURE;
        }
    } else if (e == MW_OK) {
        // No update key in this build: then there is no secure boot either
        // (load_keys reads its digests), so the bootloader checks no
        // signature. Board, layout and epoch still have to fit.
        if (esp_secure_boot_enabled()) e = MW_ERR_SIGNATURE;
        else if (w->v.found != 1 || !mw_fw_info_valid(&w->v.info)) e = MW_ERR_FORMAT;
        else if (mw_fw_admit(&w->v.info, &s, true) != MW_FW_OK) e = MW_ERR_SIGNATURE;
    }
    heap_caps_free(w);
    return e;
}

// ---- buffers and the io ----------------------------------------------------------------------
struct bufs_t {
    uint8_t* a = NULL;
    uint8_t* b = NULL;
    bool get()
    {
        a = (uint8_t*)heap_caps_malloc(kBuf, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!a) a = (uint8_t*)heap_caps_malloc(kBuf, MALLOC_CAP_8BIT);
        b = (uint8_t*)heap_caps_malloc(kBuf, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!b) b = (uint8_t*)heap_caps_malloc(kBuf, MALLOC_CAP_8BIT);
        return a && b;
    }
    ~bufs_t()
    {
        if (a) { mw_memzero(a, kBuf); heap_caps_free(a); }
        if (b) { mw_memzero(b, kBuf); heap_caps_free(b); }
    }
};

void make_io(mw_bk_io_t* io, bufs_t* bf, mw_bk_prog_fn progress)
{
    memset(io, 0, sizeof *io);
    io->fl_read = fl_read; io->fl_erase = fl_erase; io->fl_write = fl_write;
    io->f_create = f_create; io->f_wopen = f_wopen; io->f_write = f_write; io->f_close = f_close;
    io->f_open = f_open; io->f_seek = f_seek; io->f_read = f_read; io->f_rclose = f_rclose;
    io->f_put = f_put; io->f_get = f_get; io->f_remove = f_remove; io->f_remount = f_remount;
    io->f_erase = f_erase;
    io->slot_check = slot_check;
    io->rng = rng;
    io->auth = auth;
    io->progress = prog;
    io->buf = bf->a;
    io->buf2 = bf->b;
    io->buf_len = kBuf;
    s_prog = progress;
}

bool ends_with(const char* n, const char* suf)
{
    const size_t a = strlen(n), b = strlen(suf);
    return a > b && strcmp(n + a - b, suf) == 0;
}

}  // namespace

// ---- the API ---------------------------------------------------------------------------------
extern "C" uint32_t mw_bk_flash_bytes(void)
{
    uint32_t sz = 0;
    if (!esp_flash_default_chip || esp_flash_get_size(esp_flash_default_chip, &sz) != ESP_OK) return 0;
    return sz;
}

extern "C" mw_err_t mw_bk_self(mw_bk_meta_t* m)
{
    if (!m) return MW_ERR_INVALID_ARG;
    memset(m, 0, sizeof *m);
    m->flash_bytes = mw_bk_flash_bytes();
    if (!m->flash_bytes) return MW_ERR_IO;

    uint8_t mac[6] = { 0 };
    (void)esp_efuse_mac_get_default(mac);
    mw_sha256_ctx c;
    mw_sha256_init(&c);
    mw_sha256_update(&c, (const uint8_t*)"mw.bk.mac", 9);
    mw_sha256_update(&c, mac, sizeof mac);
    mw_sha256_final(&c, m->mac_hash);
    uint8_t h[32];
    if (hw("mw.bk.tag.v1", h)) {
        mw_sha256_init(&c);
        mw_sha256_update(&c, (const uint8_t*)"mw.bk.tag.out", 13);
        mw_sha256_update(&c, h, sizeof h);
        mw_sha256_final(&c, m->tag);
        mw_memzero(h, sizeof h);
        m->flags |= MW_BK_F_KEY;
    } else {
        memcpy(m->tag, m->mac_hash, 32);
    }
    if (esp_secure_boot_enabled()) m->flags |= MW_BK_F_SB;
    if (esp_flash_encryption_enabled()) m->flags |= MW_BK_F_FE;
    if (MW_FLASH_AB) m->flags |= MW_BK_F_AB;

    const mw_fw_info_t* me = mw_fw_self_info();
    m->flash_mb = me->flash_mb;
    m->data_fmt = (uint8_t)MW_FW_INFO_FMT(me);
    snprintf(m->version, sizeof m->version, "%s", me->version);
    snprintf(m->board, sizeof m->board, "%s", me->board);
    m->epoch = me->epoch;
    const esp_partition_t* run = esp_ota_get_running_partition();
    const esp_partition_t* boot = esp_ota_get_boot_partition();
    m->run_addr = run ? run->address : 0;
    m->boot_addr = boot ? boot->address : m->run_addr;

    static mw_fw_slots_t sl;
    if (mw_fw_slots(&sl) == MW_OK) {
        const mw_fw_slot_t* ss[2] = { &sl.run, &sl.other };
        for (int i = 0; i < 2; i++) {
            if (!ss[i]->present) continue;
            mw_bk_slot_t* d = &m->slot[m->nslots++];
            d->addr = ss[i]->address;
            d->has_info = ss[i]->has_info;
            if (d->has_info) {
                d->epoch = ss[i]->info.epoch;
                d->fmt = (uint8_t)MW_FW_INFO_FMT(&ss[i]->info);
                snprintf(d->version, sizeof d->version, "%s", ss[i]->info.version);
            }
        }
    }

    // The partitions, by address.
    esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_ANY,
                                                     ESP_PARTITION_SUBTYPE_ANY, NULL);
    bool too_many = false;
    for (; it; it = esp_partition_next(it)) {
        const esp_partition_t* p = esp_partition_get(it);
        if (p->flash_chip != esp_flash_default_chip) continue;
        if (m->nparts >= MW_BK_PARTS) { too_many = true; continue; }
        mw_bk_part_t* d = &m->part[m->nparts++];
        snprintf(d->label, sizeof d->label, "%s", p->label);
        d->type = (uint8_t)p->type;
        d->subtype = (uint8_t)p->subtype;
        d->offset = p->address;
        d->size = p->size;
    }
    if (it) esp_partition_iterator_release(it);
    for (int i = 1; i < m->nparts; i++)                  // insertion sort
        for (int j = i; j > 0 && m->part[j - 1].offset > m->part[j].offset; j--) {
            const mw_bk_part_t t = m->part[j];
            m->part[j] = m->part[j - 1];
            m->part[j - 1] = t;
        }
    if (too_many) {
        MW_LOGE("backup", "more than %d partitions", MW_BK_PARTS);
        return MW_ERR_NOT_SUPPORTED;
    }
    return MW_OK;
}

extern "C" int mw_bk_list(mw_bk_file_t* out, int max)
{
    if (!out || max <= 0) return 0;
    static mw_bk_meta_t self, m;
    if (mw_bk_self(&self) != MW_OK) return 0;
    const int cap = 2 * MW_BK_MAX + 8;
    mw_sd_entry_t* ent = (mw_sd_entry_t*)heap_caps_calloc(cap, sizeof(mw_sd_entry_t),
                                                          MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!ent) ent = (mw_sd_entry_t*)heap_caps_calloc(cap, sizeof(mw_sd_entry_t), MALLOC_CAP_8BIT);
    if (!ent) return 0;
    int cnt = 0, n = 0;
    static uint8_t mb[MW_BK_META_LEN];
    if (mw_sd_list_files(MW_BK_DIR, ent, cap, &cnt) == MW_OK) {
        for (int pass = 0; pass < 2; pass++) {           // this device's first
            for (int i = 0; i < cnt && n < max; i++) {
                if (!ends_with(ent[i].name, ".cpb")) continue;
                const size_t bl = strlen(ent[i].name) - 4;
                if (bl == 0 || bl >= sizeof out[n].name) continue;
                mw_bk_file_t f;
                memset(&f, 0, sizeof f);
                memcpy(f.name, ent[i].name, bl);
                snprintf(f.meta, sizeof f.meta, "%s/%s", MW_BK_DIR, ent[i].name);
                snprintf(f.bin, sizeof f.bin, "%s/%s.bin", MW_BK_DIR, f.name);
                size_t len = 0;
                mw_err_t r = mw_sd_read_file(f.meta, mb, sizeof mb, &len);
                if (r == MW_OK) r = mw_bk_meta_read(mb, len, &m, auth, NULL);
                f.readable = r == MW_OK || r == MW_ERR_SIGNATURE || r == MW_ERR_NOT_SUPPORTED ||
                             r == MW_ERR_CHECKSUM;
                f.ours = r == MW_OK && memcmp(m.mac_hash, self.mac_hash, 32) == 0 &&
                         (m.flags & MW_BK_F_KEY) == (self.flags & MW_BK_F_KEY) &&
                         (!(m.flags & MW_BK_F_KEY) || memcmp(m.tag, self.tag, 32) == 0);
                if (f.readable) snprintf(f.version, sizeof f.version, "%s", m.version);
                for (int k = 0; k < cnt; k++) {
                    char want[40];
                    snprintf(want, sizeof want, "%s.bin", f.name);
                    if (strcmp(ent[k].name, want) == 0) f.size = ent[k].size;
                }
                if ((pass == 0) == f.ours) out[n++] = f;
            }
        }
    }
    heap_caps_free(ent);
    return n;
}

extern "C" mw_err_t mw_bk_dev_create(mw_bk_prog_fn progress, mw_bk_file_t* out, mw_bk_made_t* made)
{
    static mw_bk_meta_t self, got;
    mw_bk_made_t dummy;
    if (!made) made = &dummy;
    memset(made, 0, sizeof *made);
    mw_err_t e = mw_bk_self(&self);
    if (e != MW_OK) return made->err = e;
    uint64_t free_b = 0;
    if (mw_sd_free_bytes(&free_b) != MW_OK) return made->err = MW_ERR_IO;
    if (free_b < (uint64_t)self.flash_bytes + 65536u) return made->err = MW_ERR_RANGE;
    if (mw_sd_mkdir(MW_BK_DIR) != MW_OK) return made->err = MW_ERR_IO;
    mw_bk_file_t f;
    memset(&f, 0, sizeof f);
    int nn = 1;
    for (; nn <= 99; nn++) {
        mw_bk_paths(&self, nn, f.bin, f.meta, sizeof f.bin);
        if (!mw_sd_exists(f.bin) && !mw_sd_exists(f.meta)) break;
    }
    if (nn > 99) return made->err = MW_ERR_TOO_MANY;
    char t[9];
    mw_bk_tag_hex(&self, t);
    snprintf(f.name, sizeof f.name, "%s-%02d", t, nn);
    bufs_t bf;
    if (!bf.get()) return made->err = MW_ERR_MEMORY;
    mw_bk_io_t io;
    make_io(&io, &bf, progress);
    MW_LOGE("backup", "copy of %u bytes to %s", (unsigned)self.flash_bytes, f.bin);
    e = mw_bk_create(&io, &self, f.bin, f.meta, &got, made);
    MW_LOGE("backup", "copy %s: %s, verified %d (bad 0x%x)", f.bin, mw_err_str(e),
            (int)made->verified, (unsigned)made->bad_addr);
    s_prog = NULL;
    if (e == MW_OK && out) {
        f.ours = f.readable = true;
        f.size = got.flash_bytes;
        snprintf(f.version, sizeof f.version, "%s", got.version);
        *out = f;
    }
    return e;
}

extern "C" mw_err_t mw_bk_dev_check(const mw_bk_file_t* f, mw_bk_prog_fn progress,
                                    mw_bk_meta_t* m, mw_bk_why_t* why)
{
    static mw_bk_meta_t self;
    if (!f || !m || !why) return MW_ERR_INVALID_ARG;
    mw_err_t e = mw_bk_self(&self);
    if (e != MW_OK) return e;
    bufs_t bf;
    if (!bf.get()) return MW_ERR_MEMORY;
    mw_bk_io_t io;
    make_io(&io, &bf, progress);
    e = mw_bk_check(&io, &self, f->bin, f->meta, m, why);
    s_prog = NULL;
    MW_LOGI("backup", "check %s: %s, verdict %d", f->bin, mw_err_str(e), (int)*why);
    return e;
}

extern "C" mw_err_t mw_bk_dev_plan(const mw_bk_meta_t* m, mw_bk_prog_fn progress,
                                   mw_bk_plan_t* plan)
{
    static mw_bk_meta_t cur;
    if (!m || !plan) return MW_ERR_INVALID_ARG;
    mw_err_t e = mw_bk_self(&cur);
    if (e != MW_OK) return e;
    bufs_t bf;
    if (!bf.get()) return MW_ERR_MEMORY;
    mw_bk_io_t io;
    make_io(&io, &bf, progress);
    e = mw_bk_scan(&io, &cur);
    s_prog = NULL;
    if (e != MW_OK) return e;
    mw_bk_plan(m, &cur, plan);
    MW_LOGI("backup", "plan: %d, %d partitions, %u bytes, boot %d (check %d), boot region %s",
            (int)plan->why, plan->norder, (unsigned)plan->write_bytes, plan->boot_part,
            (int)plan->boot_check, plan->boot_differs ? "differs (kept)" : "same");
    return MW_OK;
}

extern "C" mw_err_t mw_bk_dev_restore(const mw_bk_file_t* f, const mw_bk_meta_t* m,
                                      mw_bk_plan_t* plan, mw_bk_prog_fn progress, int* failed_part)
{
    if (failed_part) *failed_part = -1;
    if (!f || !m || !plan) return MW_ERR_INVALID_ARG;
    if (!mw_fw_recovery()) return MW_ERR_NOT_SUPPORTED;   // nothing else may run on the flash
    bufs_t bf;
    if (!bf.get()) return MW_ERR_MEMORY;
    mw_bk_io_t io;
    make_io(&io, &bf, progress);
    MW_LOGE("backup", "RESTORE from %s: %d partitions, %u bytes", f->bin, plan->norder,
            (unsigned)plan->write_bytes);
    const mw_err_t e = mw_bk_restore(&io, f->bin, m, plan, failed_part);
    s_prog = NULL;
    MW_LOGE("backup", "restore: %s (part %d)", mw_err_str(e), failed_part ? *failed_part : -1);
    return e;
}

extern "C" mw_err_t mw_bk_dev_wipe(const mw_bk_file_t* f, mw_bk_prog_fn progress)
{
    if (!f) return MW_ERR_INVALID_ARG;
    bufs_t bf;
    if (!bf.get()) return MW_ERR_MEMORY;
    mw_bk_io_t io;
    make_io(&io, &bf, progress);
    mw_err_t e = MW_OK;
    if (mw_sd_exists(f->bin)) e = mw_bk_wipe(&io, f->bin);
    const mw_err_t e2 = mw_sd_exists(f->meta) ? mw_bk_wipe(&io, f->meta) : MW_OK;
    s_prog = NULL;
    MW_LOGI("backup", "wipe %s: %s / %s", f->name, mw_err_str(e), mw_err_str(e2));
    return e != MW_OK ? e : e2;
}

#endif  // ARDUINO
