// Device backup (0.3.27): the copy, its check after the remount, the checks
// before a restore and the restore order, on a RAM flash and a RAM card.
#include "test_framework.h"
#include "wallet/dev_backup.h"
#include "crypto/hash.h"

#include <stdlib.h>
#include <string.h>

// ---- a 1 MB flash with a small table -------------------------------------------------
#define FL   (1024u * 1024u)
#define BUFN (16u * 1024u)

static uint8_t g_fl[FL];
static int     g_erase_n, g_write_n;
static int     g_wlog[64], g_wlog_n;            // offsets of the first write per erase
static uint32_t g_corrupt_flash_at = 0xFFFFFFFFu; // a write there reads back wrong

// the card: up to 8 files
typedef struct { char path[64]; uint8_t* d; uint32_t len, cap; bool used; } file_t;
static file_t g_f[8];
static int    g_open = -1, g_wr = -1;
static uint32_t g_pos;
static int    g_remounts;
static int    g_flip_after_remount = -1;        // flip a byte of the .bin at remount
static uint8_t g_key[32];                       // this device's backup key
static bool   g_haskey = true;
static int    g_slot_ok = 1;
static int    g_slot_checks;
static int    g_wipe_writes;

static file_t* ffind(const char* p) {
    for (int i = 0; i < 8; i++) if (g_f[i].used && !strcmp(g_f[i].path, p)) return &g_f[i];
    return NULL;
}
static file_t* fnew(const char* p) {
    file_t* f = ffind(p);
    if (!f) for (int i = 0; i < 8 && !f; i++) if (!g_f[i].used) f = &g_f[i];
    if (!f) return NULL;
    f->used = true;
    snprintf(f->path, sizeof f->path, "%s", p);
    f->len = 0;
    return f;
}
static void fgrow(file_t* f, uint32_t n) {
    if (n <= f->cap) return;
    f->cap = n + 65536;
    f->d = realloc(f->d, f->cap);
}

static mw_err_t fl_read(void* c, uint32_t a, uint8_t* b, size_t n) { (void)c; if (a + n > FL) return MW_ERR_IO; memcpy(b, g_fl + a, n); return MW_OK; }
static mw_err_t fl_erase(void* c, uint32_t a, size_t n) {
    (void)c;
    if (a % 4096 || n % 4096 || a + n > FL) return MW_ERR_INVALID_ARG;
    memset(g_fl + a, 0xFF, n);
    g_erase_n++;
    if (g_wlog_n < 64) g_wlog[g_wlog_n++] = (int)a;
    return MW_OK;
}
static mw_err_t fl_write(void* c, uint32_t a, const uint8_t* b, size_t n) {
    (void)c;
    if (a + n > FL) return MW_ERR_IO;
    for (size_t i = 0; i < n; i++) g_fl[a + i] &= b[i];
    if (g_corrupt_flash_at >= a && g_corrupt_flash_at < a + n) g_fl[g_corrupt_flash_at] ^= 0x01;
    g_write_n++;
    return MW_OK;
}
static mw_err_t f_create(void* c, const char* p) { (void)c; file_t* f = fnew(p); if (!f) return MW_ERR_IO; g_wr = (int)(f - g_f); return MW_OK; }
static mw_err_t f_wopen(void* c, const char* p, uint32_t* s) {
    (void)c; file_t* f = ffind(p); if (!f) return MW_ERR_IO;
    g_wr = (int)(f - g_f); *s = f->len; f->len = 0; g_wipe_writes++; return MW_OK;
}
static mw_err_t f_write(void* c, const uint8_t* b, size_t n) {
    (void)c; if (g_wr < 0) return MW_ERR_IO;
    file_t* f = &g_f[g_wr]; fgrow(f, f->len + (uint32_t)n);
    memcpy(f->d + f->len, b, n); f->len += (uint32_t)n; return MW_OK;
}
static mw_err_t f_close(void* c) { (void)c; g_wr = -1; return MW_OK; }
static mw_err_t f_open(void* c, const char* p, uint32_t* s) {
    (void)c; file_t* f = ffind(p); if (!f) return MW_ERR_IO;
    g_open = (int)(f - g_f); g_pos = 0; *s = f->len; return MW_OK;
}
static mw_err_t f_seek(void* c, uint32_t pos) { (void)c; if (g_open < 0 || pos > g_f[g_open].len) return MW_ERR_IO; g_pos = pos; return MW_OK; }
static mw_err_t f_read(void* c, uint8_t* b, size_t n, size_t* got) {
    (void)c; if (g_open < 0) return MW_ERR_IO;
    file_t* f = &g_f[g_open];
    size_t k = f->len - g_pos < n ? f->len - g_pos : n;
    memcpy(b, f->d + g_pos, k); g_pos += (uint32_t)k; *got = k; return MW_OK;
}
static void f_rclose(void* c) { (void)c; g_open = -1; }
static mw_err_t f_put(void* c, const char* p, const uint8_t* b, size_t n) {
    mw_err_t e = f_create(c, p); if (e) return e; e = f_write(c, b, n); f_close(c); return e;
}
static mw_err_t f_get(void* c, const char* p, uint8_t* b, size_t cap, size_t* n) {
    (void)c; file_t* f = ffind(p); if (!f) return MW_ERR_IO;
    if (f->len > cap) return MW_ERR_MEMORY;
    memcpy(b, f->d, f->len); *n = f->len; return MW_OK;
}
static mw_err_t f_remove(void* c, const char* p) { (void)c; file_t* f = ffind(p); if (!f) return MW_ERR_IO; f->used = false; return MW_OK; }
static int g_erases, g_erase_fail, g_erase_at_write;
// the card's erase: the file must still be there (erase comes before remove)
static mw_err_t f_erase(void* c, const char* p) {
    (void)c; file_t* f = ffind(p); if (!f) return MW_ERR_IO;
    g_erases++; g_erase_at_write = g_wipe_writes;
    if (g_erase_fail) return MW_ERR_NOT_SUPPORTED;
    memset(f->d, 0, f->len); return MW_OK;
}
static mw_err_t f_remount(void* c) {
    (void)c; g_remounts++;
    if (g_flip_after_remount >= 0) {
        for (int i = 0; i < 8; i++)
            if (g_f[i].used && strstr(g_f[i].path, ".bin")) g_f[i].d[g_flip_after_remount] ^= 0x80;
        g_flip_after_remount = -1;
    }
    return MW_OK;
}
static uint32_t g_slot_bad_at = 0xFFFFFFFFu;   // one slot that fails the check
static mw_err_t slot_check(void* c, const mw_bk_part_t* p) {
    (void)c; g_slot_checks++;
    if (p->offset == g_slot_bad_at) return MW_ERR_SIGNATURE;
    return g_slot_ok ? MW_OK : MW_ERR_SIGNATURE;
}
static void rng(void* c, uint8_t* b, size_t n) { (void)c; for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand(); }
static mw_err_t auth(void* c, const uint8_t* m, size_t n, uint8_t out[32]) {
    (void)c; if (!g_haskey) return MW_ERR_NOT_SUPPORTED;
    mw_hmac_sha256(g_key, 32, m, n, out); return MW_OK;
}

static uint8_t g_b1[BUFN], g_b2[BUFN];
static mw_bk_io_t io(void) {
    mw_bk_io_t x;
    memset(&x, 0, sizeof x);
    x.fl_read = fl_read; x.fl_erase = fl_erase; x.fl_write = fl_write;
    x.f_create = f_create; x.f_wopen = f_wopen; x.f_write = f_write; x.f_close = f_close;
    x.f_open = f_open; x.f_seek = f_seek; x.f_read = f_read; x.f_rclose = f_rclose;
    x.f_put = f_put; x.f_get = f_get; x.f_remove = f_remove; x.f_remount = f_remount; x.f_erase = f_erase;
    x.slot_check = slot_check; x.rng = rng; x.auth = auth;
    x.buf = g_b1; x.buf2 = g_b2; x.buf_len = BUFN;
    return x;
}

// Table: nvs 0x9000/0x5000, otadata 0xE000/0x2000, app0 0x10000/0x40000,
// app1 0x50000/0x40000, storage 0x90000/0x70000.
static void self_meta(mw_bk_meta_t* m) {
    memset(m, 0, sizeof *m);
    m->flash_bytes = FL;
    memset(m->tag, 0x5A, 32);
    memset(m->mac_hash, 0x11, 32);
    m->flags = MW_BK_F_KEY | MW_BK_F_AB;
    m->flash_mb = 1;
    m->data_fmt = 1;
    strcpy(m->version, "0.3.27");
    strcpy(m->board, "TEST");
    m->epoch = 2;
    m->run_addr = 0x10000;
    m->boot_addr = 0x10000;
    m->nslots = 2;
    m->slot[0] = (mw_bk_slot_t){ 0x10000, 2, "0.3.27", 1, true };
    m->slot[1] = (mw_bk_slot_t){ 0x50000, 2, "0.3.25", 1, true };
    const struct { const char* l; uint8_t t, s; uint32_t o, z; } P[] = {
        { "nvs", 1, 2, 0x9000, 0x5000 }, { "otadata", 1, 0, 0xE000, 0x2000 },
        { "app0", 0, 0x10, 0x10000, 0x40000 }, { "app1", 0, 0x11, 0x50000, 0x40000 },
        { "storage", 1, 0x82, 0x90000, 0x70000 },
    };
    m->nparts = 5;
    for (int i = 0; i < 5; i++) {
        strcpy(m->part[i].label, P[i].l);
        m->part[i].type = P[i].t; m->part[i].subtype = P[i].s;
        m->part[i].offset = P[i].o; m->part[i].size = P[i].z;
    }
}

static void reset_all(void) {
    for (int i = 0; i < 8; i++) { free(g_f[i].d); memset(&g_f[i], 0, sizeof g_f[i]); }
    g_open = g_wr = -1; g_remounts = 0; g_flip_after_remount = -1;
    g_haskey = true; g_slot_ok = 1; g_slot_checks = 0; g_wipe_writes = 0; g_erases = 0; g_erase_fail = 0;
    g_corrupt_flash_at = 0xFFFFFFFFu;
    g_slot_bad_at = 0xFFFFFFFFu;
    memset(g_key, 0x42, 32);
    srand(7);
    for (uint32_t i = 0; i < FL; i++) g_fl[i] = (uint8_t)rand();
}

static const char* BIN = "/cpbackup/5A5A5A5A-01.bin";
static const char* MET = "/cpbackup/5A5A5A5A-01.cpb";

static void make_copy(mw_bk_meta_t* out) {
    mw_bk_io_t x = io();
    mw_bk_meta_t self;
    mw_bk_made_t made;
    self_meta(&self);
    CHECK_EQ_INT(mw_bk_create(&x, &self, BIN, MET, out, &made), MW_OK);
    CHECK(made.verified);
}

static void scan_now(mw_bk_meta_t* cur) {
    mw_bk_io_t x = io();
    self_meta(cur);
    CHECK_EQ_INT(mw_bk_scan(&x, cur), MW_OK);
}

MW_TEST(test_paths_and_meta_roundtrip) {
    mw_bk_meta_t m, r;
    uint8_t b[MW_BK_META_LEN];
    char bin[48], met[48];
    reset_all();
    self_meta(&m);
    mw_bk_paths(&m, 1, bin, met, sizeof bin);
    CHECK_EQ_STR(bin, BIN);
    CHECK_EQ_STR(met, MET);
    CHECK_EQ_INT(mw_bk_meta_write(&m, b, auth, NULL), MW_OK);
    CHECK_EQ_INT(mw_bk_meta_read(b, sizeof b, &r, auth, NULL), MW_OK);
    CHECK_EQ_STR(r.version, "0.3.27");
    CHECK_EQ_INT((int)r.nparts, 5);
    CHECK_EQ_STR(r.part[4].label, "storage");
    CHECK_EQ_INT((int)r.part[3].offset, 0x50000);
    // Another device's key: the keyed check fails.
    memset(g_key, 0x43, 32);
    CHECK_EQ_INT(mw_bk_meta_read(b, sizeof b, &r, auth, NULL), MW_ERR_SIGNATURE);
    // No key now: refused, not accepted.
    g_haskey = false;
    CHECK_EQ_INT(mw_bk_meta_read(b, sizeof b, &r, auth, NULL), MW_ERR_NOT_SUPPORTED);
    // Unkeyed description: integrity only.
    m.flags &= (uint8_t)~MW_BK_F_KEY;
    CHECK_EQ_INT(mw_bk_meta_write(&m, b, auth, NULL), MW_OK);
    CHECK_EQ_INT(mw_bk_meta_read(b, sizeof b, &r, auth, NULL), MW_OK);
    b[100] ^= 1;
    CHECK_EQ_INT(mw_bk_meta_read(b, sizeof b, &r, auth, NULL), MW_ERR_CHECKSUM);
    b[0] = 'X';
    CHECK_EQ_INT(mw_bk_meta_read(b, sizeof b, &r, auth, NULL), MW_ERR_MAGIC);
}

MW_TEST(test_create_verifies_after_remount) {
    mw_bk_meta_t m;
    reset_all();
    make_copy(&m);
    CHECK_EQ_INT(g_remounts, 1);
    file_t* f = ffind(BIN);
    CHECK(f != NULL);
    CHECK_EQ_INT((int)f->len, (int)FL);
    CHECK(memcmp(f->d, g_fl, FL) == 0);
    uint8_t h[32];
    mw_sha256(g_fl, FL, h);
    CHECK_EQ_MEM(h, m.sha_all, 32);
    mw_sha256(g_fl + 0x90000, 0x70000, h);
    CHECK_EQ_MEM(h, m.part[4].sha, 32);
    mw_sha256(g_fl, 0x8000, h);
    CHECK_EQ_MEM(h, m.sha_boot, 32);
}

MW_TEST(test_create_bad_card_is_caught_and_removed) {
    mw_bk_io_t x = io();
    mw_bk_meta_t self, out;
    mw_bk_made_t made;
    reset_all();
    self_meta(&self);
    g_flip_after_remount = 123457;                 // the card returns other bytes
    CHECK_EQ_INT(mw_bk_create(&x, &self, BIN, MET, &out, &made), MW_ERR_CHECKSUM);
    CHECK(!made.verified);
    CHECK_EQ_INT((int)made.bad_addr, 123457);
    CHECK(ffind(BIN) == NULL);
    CHECK(ffind(MET) == NULL);
}

MW_TEST(test_check_finds_damage_and_strangers) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m, self, got;
    mw_bk_why_t why;
    reset_all();
    make_copy(&m);
    self_meta(&self);
    CHECK_EQ_INT(mw_bk_check(&x, &self, BIN, MET, &got, &why), MW_OK);
    CHECK_EQ_INT(why, MW_BK_OK);
    // One bit in the storage region.
    ffind(BIN)->d[0x95000] ^= 4;
    CHECK_EQ_INT(mw_bk_check(&x, &self, BIN, MET, &got, &why), MW_OK);
    CHECK_EQ_INT(why, MW_BK_DAMAGED);
    ffind(BIN)->d[0x95000] ^= 4;
    // Shorter file.
    ffind(BIN)->len -= 4096;
    CHECK_EQ_INT(mw_bk_check(&x, &self, BIN, MET, &got, &why), MW_OK);
    CHECK_EQ_INT(why, MW_BK_DAMAGED);
    ffind(BIN)->len += 4096;
    // Another chip: other key -> the description does not verify.
    memset(g_key, 0x99, 32);
    CHECK_EQ_INT(mw_bk_check(&x, &self, BIN, MET, &got, &why), MW_OK);
    CHECK_EQ_INT(why, MW_BK_OTHER_DEVICE);
    memset(g_key, 0x42, 32);
    // Same key (cloned?) but another MAC: refused too.
    memset(self.mac_hash, 0x12, 32);
    CHECK_EQ_INT(mw_bk_check(&x, &self, BIN, MET, &got, &why), MW_OK);
    CHECK_EQ_INT(why, MW_BK_OTHER_DEVICE);
    self_meta(&self);
    self.flash_bytes = 2 * FL;
    CHECK_EQ_INT(mw_bk_check(&x, &self, BIN, MET, &got, &why), MW_OK);
    CHECK_EQ_INT(why, MW_BK_FLASH_SIZE);
}

MW_TEST(test_plan_rules) {
    mw_bk_meta_t m, cur;
    mw_bk_plan_t p;
    reset_all();
    make_copy(&m);
    scan_now(&cur);
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_SAME);
    // The table changed since: never.
    g_fl[0x8000 + 3] ^= 1;
    scan_now(&cur);
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_LAYOUT);
    g_fl[0x8000 + 3] ^= 1;
    // Flash encryption turned on since: never.
    scan_now(&cur);
    cur.flags |= MW_BK_F_FE;
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_SECURITY);
    // The bootloader differs: kept, the rest goes on.
    g_fl[0x100] ^= 1;
    g_fl[0x95000] ^= 1;
    scan_now(&cur);
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_OK);
    CHECK(p.boot_differs);
    CHECK_EQ_INT(p.norder, 1);
    CHECK_EQ_INT(p.order[0], 4);
    // The running slot differs and starts afterwards: kept; a newer data
    // format in the copy than this firmware knows is refused.
    g_fl[0x12000] ^= 1;
    scan_now(&cur);
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_OK);
    CHECK(p.run_kept);
    CHECK_EQ_INT(p.act[2], MW_BK_KEEP_RUN);
    cur.data_fmt = 0;
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_DATA_FMT);
}

MW_TEST(test_restore_order_and_running_slot_untouched) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m, cur;
    mw_bk_plan_t p;
    int failed;
    reset_all();
    make_copy(&m);
    static uint8_t orig[FL];
    memcpy(orig, g_fl, FL);
    // Later: an SD update into app1 and running from it; wallets changed.
    for (uint32_t i = 0x50000; i < 0x90000; i++) g_fl[i] = (uint8_t)(i * 7);
    for (uint32_t i = 0x90000; i < 0x98000; i++) g_fl[i] = 0;
    g_fl[0x9100] ^= 0xFF;                          // nvs
    g_fl[0xE010] ^= 0xFF;                          // otadata (boot app1)
    scan_now(&cur);
    cur.run_addr = 0x50000;                        // runs app1 now
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_OK);
    // app1 is the running slot now: kept; app0 (boot in the copy) unchanged.
    CHECK_EQ_INT(p.act[3], MW_BK_KEEP_RUN);
    CHECK_EQ_INT(p.act[2], MW_BK_SKIP);
    CHECK(p.boot_check);
    CHECK_EQ_INT(p.boot_part, 2);
    // order: storage, nvs, otadata
    CHECK_EQ_INT(p.norder, 3);
    CHECK_EQ_INT(p.order[0], 4);
    CHECK_EQ_INT(p.order[1], 0);
    CHECK_EQ_INT(p.order[2], 1);
    static uint8_t app1_now[0x40000];
    memcpy(app1_now, g_fl + 0x50000, 0x40000);
    g_wlog_n = 0;
    CHECK_EQ_INT(mw_bk_restore(&x, BIN, &m, &p, &failed), MW_OK);
    CHECK_EQ_INT(g_slot_checks, 1);                // app0 checked before any write
    CHECK_EQ_INT(g_wlog[0], 0x90000);
    CHECK_EQ_INT(g_wlog[g_wlog_n - 1], 0xE000);   // otadata last
    CHECK(memcmp(g_fl + 0x50000, app1_now, 0x40000) == 0);  // running slot untouched
    CHECK(memcmp(g_fl + 0x90000, orig + 0x90000, 0x70000) == 0);
    CHECK(memcmp(g_fl + 0x9000, orig + 0x9000, 0x7000) == 0);
}

MW_TEST(test_restore_bad_boot_slot_stops_before_data) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m, cur;
    mw_bk_plan_t p;
    int failed;
    reset_all();
    make_copy(&m);
    // The copy starts app0; now the device runs app1 and app0 was replaced.
    for (uint32_t i = 0x10000; i < 0x50000; i++) g_fl[i] ^= 0x33;
    for (uint32_t i = 0x90000; i < 0x91000; i++) g_fl[i] = 0;
    scan_now(&cur);
    cur.run_addr = 0x50000;
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_OK);
    CHECK_EQ_INT(p.order[0], 2);                   // app0 first
    static uint8_t stor[0x70000];
    memcpy(stor, g_fl + 0x90000, sizeof stor);
    g_slot_ok = 0;
    CHECK_EQ_INT(mw_bk_restore(&x, BIN, &m, &p, &failed), MW_ERR_SIGNATURE);
    CHECK_EQ_INT(p.why, MW_BK_BOOT_BAD);
    CHECK_EQ_INT(failed, 2);
    CHECK(memcmp(g_fl + 0x90000, stor, sizeof stor) == 0);   // data untouched
    CHECK(g_fl[0x10000] == 0xFF && g_fl[0x10FFF] == 0xFF);   // header erased
}

MW_TEST(test_restore_epoch_and_flash_readback) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m, cur;
    mw_bk_plan_t p;
    int failed;
    reset_all();
    make_copy(&m);
    g_fl[0x91000] ^= 1;
    scan_now(&cur);
    cur.run_addr = 0x50000;                         // the copy starts app0 (epoch 2)
    cur.epoch = 3;
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_EPOCH);
    cur.epoch = 2;
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_OK);
    g_corrupt_flash_at = 0x91234;                  // the chip keeps a wrong bit there
    CHECK_EQ_INT(mw_bk_restore(&x, BIN, &m, &p, &failed), MW_ERR_CHECKSUM);
    CHECK_EQ_INT(failed, 4);
}

MW_TEST(test_wipe_overwrites_then_removes) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m;
    reset_all();
    make_copy(&m);
    // keep a view of the buffer across the passes: the last pass is random
    file_t* f = ffind(BIN);
    uint8_t* d = f->d;
    CHECK_EQ_INT(mw_bk_wipe(&x, BIN), MW_OK);
    CHECK_EQ_INT(g_wipe_writes, MW_BK_WIPE_PASSES);
    CHECK(ffind(BIN) == NULL);
    CHECK(memcmp(d, g_fl, 4096) != 0);
    CHECK_EQ_INT(g_erases, 1);                    // erased while the file was there
    CHECK_EQ_INT(g_erase_at_write, 0);            // ...and before the first overwrite
    CHECK_EQ_INT(mw_bk_wipe(&x, MET), MW_OK);
    CHECK(ffind(MET) == NULL);
    CHECK_EQ_INT(g_erases, 2);
}

MW_TEST(test_wipe_without_card_erase) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m;
    reset_all();
    make_copy(&m);
    file_t* f = ffind(BIN);
    uint8_t* d = f->d;
    g_erase_fail = 1;                             // the card cannot erase
    CHECK_EQ_INT(mw_bk_wipe(&x, BIN), MW_OK);
    CHECK_EQ_INT(g_erases, 1);
    CHECK(ffind(BIN) == NULL);                    // removed all the same
    int zeros = 0;
    for (int i = 0; i < 4096; i++) zeros += d[i] == 0;
    CHECK(zeros < 200);                           // the last pass is random
    x.f_erase = NULL;                             // no erase at all
    CHECK_EQ_INT(mw_bk_wipe(&x, MET), MW_OK);
    CHECK(ffind(MET) == NULL);
}

// 0.3.43: a copy described without the key must not pass on a keyed device
// (its description is only hashed, and the MAC hash is not secret).
MW_TEST(test_unkeyed_copy_refused_on_keyed_device) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m, cur, r;
    mw_bk_plan_t p;
    mw_bk_why_t why;
    uint8_t b[MW_BK_META_LEN];
    reset_all();
    make_copy(&m);
    m.flags &= (uint8_t)~MW_BK_F_KEY;              // forged: flag dropped
    memset(m.tag, 0, 32);
    CHECK_EQ_INT(mw_bk_meta_write(&m, b, auth, NULL), MW_OK);
    CHECK_EQ_INT(mw_bk_meta_read(b, sizeof b, &r, auth, NULL), MW_OK);
    CHECK_EQ_INT(x.f_put(x.ctx, MET, b, sizeof b), MW_OK);
    g_fl[0x91000] ^= 1;
    scan_now(&cur);                                 // the device has the key
    mw_bk_plan(&r, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_OTHER_DEVICE);
    mw_bk_meta_t self;
    self_meta(&self);
    CHECK_EQ_INT(mw_bk_check(&x, &self, BIN, MET, &r, &why), MW_OK);
    CHECK_EQ_INT(why, MW_BK_OTHER_DEVICE);
}

// 0.3.43: another firmware slot written from the card that fails the check is
// made unbootable (first sector erased); the rest of the restore goes on.
MW_TEST(test_restore_bad_other_slot_is_disabled) {
    mw_bk_io_t x = io();
    mw_bk_meta_t m, cur;
    mw_bk_plan_t p;
    int failed;
    reset_all();
    make_copy(&m);
    for (uint32_t i = 0x50000; i < 0x90000; i++) g_fl[i] ^= 0x5A;   // app1 changed
    g_fl[0x91000] ^= 1;
    scan_now(&cur);                                 // runs app0 = boot of the copy
    mw_bk_plan(&m, &cur, &p);
    CHECK_EQ_INT(p.why, MW_BK_OK);
    CHECK_EQ_INT(p.act[3], MW_BK_WRITE);
    CHECK(!p.boot_check);
    g_slot_bad_at = 0x50000;
    CHECK_EQ_INT(mw_bk_restore(&x, BIN, &m, &p, &failed), MW_OK);
    CHECK(g_slot_checks >= 1);
    CHECK(g_fl[0x50000] == 0xFF && g_fl[0x50FFF] == 0xFF);   // app1 header erased
    CHECK(g_fl[0x51000] != 0xFF || g_fl[0x51001] != 0xFF);   // body written
}

int main(void)
{
    RUN_TEST(test_paths_and_meta_roundtrip);
    RUN_TEST(test_create_verifies_after_remount);
    RUN_TEST(test_create_bad_card_is_caught_and_removed);
    RUN_TEST(test_check_finds_damage_and_strangers);
    RUN_TEST(test_plan_rules);
    RUN_TEST(test_restore_order_and_running_slot_untouched);
    RUN_TEST(test_restore_bad_boot_slot_stops_before_data);
    RUN_TEST(test_restore_epoch_and_flash_readback);
    RUN_TEST(test_wipe_overwrites_then_removes);
    RUN_TEST(test_wipe_without_card_erase);
    RUN_TEST(test_unkeyed_copy_refused_on_keyed_device);
    RUN_TEST(test_restore_bad_other_slot_is_disabled);
    return mw_test_summary();
}
