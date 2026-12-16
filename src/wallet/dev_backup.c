// Device backup to the SD card - the part without hardware. See dev_backup.h.
// SPDX-License-Identifier: MIT
#include "dev_backup.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"

#include <stdio.h>
#include <string.h>

static const uint8_t BK_MAGIC[8] = { 'C', 'P', 'B', 'A', 'C', 'K', 'U', 'P' };

// ---- serialisation ------------------------------------------------------------------
static void put32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_str(uint8_t* p, const char* s, size_t n) {
    memset(p, 0, n);
    if (s) { size_t l = strlen(s); memcpy(p, s, l < n ? l : n); }
}
static void get_str(char* d, const uint8_t* p, size_t n, size_t cap) {
    size_t l = 0;
    while (l < n && l + 1 < cap && p[l]) { d[l] = (char)p[l]; l++; }
    d[l] = 0;
}

// Layout (little-endian), MW_BK_META_LEN bytes:
//   0 magic 8 | 8 ver 4 | 12 flash_bytes 4 | 16 tag 32 | 48 mac_hash 32 |
//   80 flags | 81 flash_mb | 82 data_fmt | 83 nslots | 84 version 16 |
//   100 board 32 | 132 run_addr | 136 boot_addr | 140 epoch |
//   144 2 x slot 32 (addr 4, epoch 4, version 16, fmt 1, has_info 1, 6 zero) |
//   208 sha_boot 32 | 240 sha_pt 32 | 272 sha_all 32 | 304 nparts, 3 zero |
//   308 8 x part 60 (label 16, type, subtype, 2 zero, offset 4, size 4, sha 32) |
//   788 zero up to 992 | 992 auth 32
#define OFF_SLOT  144
#define OFF_PART  308
#define PART_LEN  60
#define OFF_AUTH  (MW_BK_META_LEN - 32)

static void meta_body(const mw_bk_meta_t* m, uint8_t* b) {
    memset(b, 0, MW_BK_META_LEN);
    memcpy(b, BK_MAGIC, 8);
    put32(b + 8, MW_BK_META_VER);
    put32(b + 12, m->flash_bytes);
    memcpy(b + 16, m->tag, 32);
    memcpy(b + 48, m->mac_hash, 32);
    b[80] = m->flags;
    b[81] = m->flash_mb;
    b[82] = m->data_fmt;
    b[83] = m->nslots > 2 ? 2 : m->nslots;
    put_str(b + 84, m->version, 16);
    put_str(b + 100, m->board, 32);
    put32(b + 132, m->run_addr);
    put32(b + 136, m->boot_addr);
    put32(b + 140, m->epoch);
    for (int i = 0; i < 2; i++) {
        uint8_t* s = b + OFF_SLOT + 32 * i;
        put32(s, m->slot[i].addr);
        put32(s + 4, m->slot[i].epoch);
        put_str(s + 8, m->slot[i].version, 16);
        s[24] = m->slot[i].fmt;
        s[25] = m->slot[i].has_info ? 1 : 0;
    }
    memcpy(b + 208, m->sha_boot, 32);
    memcpy(b + 240, m->sha_pt, 32);
    memcpy(b + 272, m->sha_all, 32);
    const int np = m->nparts > MW_BK_PARTS ? MW_BK_PARTS : m->nparts;
    b[304] = (uint8_t)np;
    for (int i = 0; i < np; i++) {
        uint8_t* p = b + OFF_PART + PART_LEN * i;
        put_str(p, m->part[i].label, 16);
        p[16] = m->part[i].type;
        p[17] = m->part[i].subtype;
        put32(p + 20, m->part[i].offset);
        put32(p + 24, m->part[i].size);
        memcpy(p + 28, m->part[i].sha, 32);
    }
}

static mw_err_t meta_auth(const uint8_t* b, uint8_t flags, uint8_t out[32],
                          mw_bk_auth_fn auth, void* ctx) {
    if (flags & MW_BK_F_KEY) {
        if (!auth) return MW_ERR_NOT_SUPPORTED;
        return auth(ctx, b, OFF_AUTH, out);
    }
    // No eFuse key: integrity only (the MAC hash binds it, weakly).
    mw_sha256_ctx c;
    static const char tag[] = "mw.bk.meta.v1";
    mw_sha256_init(&c);
    mw_sha256_update(&c, (const uint8_t*)tag, sizeof tag - 1);
    mw_sha256_update(&c, b, OFF_AUTH);
    mw_sha256_final(&c, out);
    return MW_OK;
}

mw_err_t mw_bk_meta_write(const mw_bk_meta_t* m, uint8_t out[MW_BK_META_LEN],
                          mw_bk_auth_fn auth, void* ctx) {
    if (!m || !out) return MW_ERR_INVALID_ARG;
    meta_body(m, out);
    return meta_auth(out, m->flags, out + OFF_AUTH, auth, ctx);
}

static int ct_diff(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d != 0;
}

mw_err_t mw_bk_meta_read(const uint8_t* b, size_t len, mw_bk_meta_t* m,
                         mw_bk_auth_fn auth, void* ctx) {
    if (!b || !m) return MW_ERR_INVALID_ARG;
    memset(m, 0, sizeof *m);
    if (len != MW_BK_META_LEN || memcmp(b, BK_MAGIC, 8) != 0) return MW_ERR_MAGIC;
    if (get32(b + 8) != MW_BK_META_VER) return MW_ERR_VERSION;
    m->flash_bytes = get32(b + 12);
    memcpy(m->tag, b + 16, 32);
    memcpy(m->mac_hash, b + 48, 32);
    m->flags = b[80];
    m->flash_mb = b[81];
    m->data_fmt = b[82];
    m->nslots = b[83] > 2 ? 2 : b[83];
    get_str(m->version, b + 84, 16, sizeof m->version);
    get_str(m->board, b + 100, 32, sizeof m->board);
    m->run_addr = get32(b + 132);
    m->boot_addr = get32(b + 136);
    m->epoch = get32(b + 140);
    for (int i = 0; i < 2; i++) {
        const uint8_t* s = b + OFF_SLOT + 32 * i;
        m->slot[i].addr = get32(s);
        m->slot[i].epoch = get32(s + 4);
        get_str(m->slot[i].version, s + 8, 16, sizeof m->slot[i].version);
        m->slot[i].fmt = s[24];
        m->slot[i].has_info = s[25] != 0;
    }
    memcpy(m->sha_boot, b + 208, 32);
    memcpy(m->sha_pt, b + 240, 32);
    memcpy(m->sha_all, b + 272, 32);
    m->nparts = b[304] > MW_BK_PARTS ? MW_BK_PARTS : b[304];
    for (int i = 0; i < m->nparts; i++) {
        const uint8_t* p = b + OFF_PART + PART_LEN * i;
        get_str(m->part[i].label, p, 16, sizeof m->part[i].label);
        m->part[i].type = p[16];
        m->part[i].subtype = p[17];
        m->part[i].offset = get32(p + 20);
        m->part[i].size = get32(p + 24);
        memcpy(m->part[i].sha, p + 28, 32);
    }
    uint8_t want[32];
    const mw_err_t e = meta_auth(b, m->flags, want, auth, ctx);
    if (e != MW_OK) return e;
    const int bad = ct_diff(want, b + OFF_AUTH, 32);
    mw_memzero(want, sizeof want);
    if (bad) return (m->flags & MW_BK_F_KEY) ? MW_ERR_SIGNATURE : MW_ERR_CHECKSUM;
    return MW_OK;
}

void mw_bk_tag_hex(const mw_bk_meta_t* m, char out[9]) {
    static const char H[] = "0123456789ABCDEF";
    for (int i = 0; i < 4; i++) {
        out[2 * i] = H[m->tag[i] >> 4];
        out[2 * i + 1] = H[m->tag[i] & 15];
    }
    out[8] = 0;
}

void mw_bk_paths(const mw_bk_meta_t* m, int nn, char* bin, char* meta, size_t cap) {
    char t[9];
    mw_bk_tag_hex(m, t);
    if (bin) snprintf(bin, cap, "%s/%s-%02d.bin", MW_BK_DIR, t, nn);
    if (meta) snprintf(meta, cap, "%s/%s-%02d.cpb", MW_BK_DIR, t, nn);
}

// ---- hashing many regions of one stream ---------------------------------------------
// Region 0: everything; 1: boot; 2: table; 3..: partitions.
#define NREG (3 + MW_BK_PARTS)
typedef struct {
    int           n;
    uint32_t      lo[NREG], hi[NREG];
    mw_sha256_ctx c[NREG];
} hashes_t;

static void hs_init(hashes_t* h, const mw_bk_meta_t* m) {
    memset(h, 0, sizeof *h);
    h->lo[0] = 0;              h->hi[0] = m->flash_bytes;
    h->lo[1] = 0;              h->hi[1] = MW_BK_BOOT_END;
    h->lo[2] = MW_BK_BOOT_END; h->hi[2] = MW_BK_PT_END;
    h->n = 3;
    for (int i = 0; i < m->nparts && i < MW_BK_PARTS; i++) {
        h->lo[h->n] = m->part[i].offset;
        h->hi[h->n] = m->part[i].offset + m->part[i].size;
        h->n++;
    }
    for (int i = 0; i < h->n; i++) mw_sha256_init(&h->c[i]);
}

static void hs_feed(hashes_t* h, uint32_t addr, const uint8_t* buf, size_t len) {
    const uint32_t end = addr + (uint32_t)len;
    for (int i = 0; i < h->n; i++) {
        const uint32_t lo = h->lo[i] > addr ? h->lo[i] : addr;
        const uint32_t hi = h->hi[i] < end ? h->hi[i] : end;
        if (lo < hi) mw_sha256_update(&h->c[i], buf + (lo - addr), hi - lo);
    }
}

static void hs_final(hashes_t* h, mw_bk_meta_t* m) {
    mw_sha256_final(&h->c[0], m->sha_all);
    mw_sha256_final(&h->c[1], m->sha_boot);
    mw_sha256_final(&h->c[2], m->sha_pt);
    for (int i = 3; i < h->n; i++) mw_sha256_final(&h->c[i], m->part[i - 3].sha);
}

static void prog(const mw_bk_io_t* io, int stage, uint64_t done, uint64_t total) {
    if (io->progress && total) io->progress(io->ctx, stage, (int)(done * 1000u / total));
}

static uint32_t step_of(const mw_bk_io_t* io, uint32_t left) {
    return left < io->buf_len ? left : (uint32_t)io->buf_len;
}

// ---- make a copy -------------------------------------------------------------------------
static hashes_t s_hs;      // ~1 KB of SHA contexts, off the stack

// Card (remounted) against the flash, and the SHA-256 of the file once more.
static mw_err_t verify_copy(const mw_bk_io_t* io, const mw_bk_meta_t* m, const char* bin,
                            const char* meta, mw_bk_made_t* made) {
    static uint8_t want[MW_BK_META_LEN], got_meta[MW_BK_META_LEN];
    size_t got_len = 0;
    mw_err_t e = io->f_remount(io->ctx);
    if (e != MW_OK) return MW_ERR_IO;
    if ((e = mw_bk_meta_write(m, want, io->auth, io->ctx)) != MW_OK) return e;
    if (io->f_get(io->ctx, meta, got_meta, sizeof got_meta, &got_len) != MW_OK) return MW_ERR_IO;
    if (got_len != MW_BK_META_LEN || memcmp(want, got_meta, MW_BK_META_LEN) != 0) {
        made->bad_addr = 0xFFFFFFFFu;               // the description
        return MW_ERR_CHECKSUM;
    }
    uint32_t size = 0;
    if (io->f_open(io->ctx, bin, &size) != MW_OK) return MW_ERR_IO;
    if (size != m->flash_bytes) { io->f_rclose(io->ctx); made->bad_addr = size; return MW_ERR_CHECKSUM; }
    mw_sha256_ctx c;
    mw_sha256_init(&c);
    e = MW_OK;
    for (uint32_t a = 0; a < size && e == MW_OK;) {
        const uint32_t n = step_of(io, size - a);
        size_t got = 0;
        if (io->f_read(io->ctx, io->buf, n, &got) != MW_OK || got != n) { e = MW_ERR_IO; break; }
        if (io->fl_read(io->ctx, a, io->buf2, n) != MW_OK) { e = MW_ERR_IO; break; }
        if (memcmp(io->buf, io->buf2, n) != 0) {
            uint32_t k = 0;
            while (k < n && io->buf[k] == io->buf2[k]) k++;
            made->bad_addr = a + k;
            e = MW_ERR_CHECKSUM;
            break;
        }
        mw_sha256_update(&c, io->buf, n);
        a += n;
        prog(io, MW_BK_ST_VERIFY, a, size);
    }
    io->f_rclose(io->ctx);
    if (e != MW_OK) return e;
    uint8_t h[32];
    mw_sha256_final(&c, h);
    if (memcmp(h, m->sha_all, 32) != 0) { made->bad_addr = 0; return MW_ERR_CHECKSUM; }
    return MW_OK;
}

mw_err_t mw_bk_create(const mw_bk_io_t* io, const mw_bk_meta_t* self,
                      const char* bin, const char* meta, mw_bk_meta_t* out,
                      mw_bk_made_t* made) {
    static uint8_t mb[MW_BK_META_LEN];
    mw_bk_made_t dummy;
    if (!made) made = &dummy;
    memset(made, 0, sizeof *made);
    if (!io || !self || !bin || !meta || !out || !io->buf || !io->buf2 ||
        !io->buf_len || io->buf_len % MW_BK_SECTOR || !self->flash_bytes)
        return made->err = MW_ERR_INVALID_ARG;
    *out = *self;
    hs_init(&s_hs, out);
    mw_err_t e = io->f_create(io->ctx, bin);
    if (e != MW_OK) return made->err = MW_ERR_IO;
    for (uint32_t a = 0; a < out->flash_bytes;) {
        const uint32_t n = step_of(io, out->flash_bytes - a);
        if (io->fl_read(io->ctx, a, io->buf, n) != MW_OK) { e = MW_ERR_IO; break; }
        hs_feed(&s_hs, a, io->buf, n);
        if (io->f_write(io->ctx, io->buf, n) != MW_OK) { e = MW_ERR_IO; break; }
        a += n;
        prog(io, MW_BK_ST_READ, a, out->flash_bytes);
    }
    if (io->f_close(io->ctx) != MW_OK && e == MW_OK) e = MW_ERR_IO;
    hs_final(&s_hs, out);
    if (e == MW_OK) e = mw_bk_meta_write(out, mb, io->auth, io->ctx);
    if (e == MW_OK && io->f_put(io->ctx, meta, mb, sizeof mb) != MW_OK) e = MW_ERR_IO;
    if (e == MW_OK) {
        e = verify_copy(io, out, bin, meta, made);
        made->verified = e == MW_OK;
    }
    if (e != MW_OK) {
        // Nothing half-made stays on the card (a remount may be needed first).
        if (io->f_remove(io->ctx, bin) != MW_OK || io->f_remove(io->ctx, meta) != MW_OK) {
            (void)io->f_remount(io->ctx);
            (void)io->f_remove(io->ctx, bin);
            (void)io->f_remove(io->ctx, meta);
        }
    }
    return made->err = e;
}

// ---- check a copy -----------------------------------------------------------------------
static bool same_device(const mw_bk_meta_t* a, const mw_bk_meta_t* b) {
    if (memcmp(a->mac_hash, b->mac_hash, 32) != 0) return false;
    // The KEY flag is read from the file itself: a copy without it is only
    // hashed, so on a device that has the key such a copy could be forged
    // (the MAC hash is not secret). Both sides must agree on it.
    if ((a->flags & MW_BK_F_KEY) != (b->flags & MW_BK_F_KEY)) return false;
    if ((a->flags & MW_BK_F_KEY) && memcmp(a->tag, b->tag, 32) != 0) return false;
    return true;
}

mw_err_t mw_bk_check(const mw_bk_io_t* io, const mw_bk_meta_t* self, const char* bin,
                     const char* meta, mw_bk_meta_t* m, mw_bk_why_t* why) {
    static uint8_t mb[MW_BK_META_LEN];
    static mw_bk_meta_t again;
    size_t len = 0;
    *why = MW_BK_NOT_BACKUP;
    if (io->f_get(io->ctx, meta, mb, sizeof mb, &len) != MW_OK) return MW_ERR_IO;
    const mw_err_t r = mw_bk_meta_read(mb, len, m, io->auth, io->ctx);
    if (r == MW_ERR_SIGNATURE) { *why = MW_BK_OTHER_DEVICE; return MW_OK; }
    if (r == MW_ERR_NOT_SUPPORTED) { *why = MW_BK_NO_KEY; return MW_OK; }
    if (r == MW_ERR_CHECKSUM) { *why = MW_BK_DAMAGED; return MW_OK; }
    if (r != MW_OK) return MW_OK;                         // NOT_BACKUP
    if (!same_device(m, self)) { *why = MW_BK_OTHER_DEVICE; return MW_OK; }
    if (m->flash_bytes != self->flash_bytes) { *why = MW_BK_FLASH_SIZE; return MW_OK; }
    // A description that lies about its own regions (inside the flash,
    // sector aligned, not overlapping the boot region and table).
    for (int i = 0; i < m->nparts; i++) {
        const mw_bk_part_t* p = &m->part[i];
        if (p->offset < MW_BK_PT_END || p->offset % MW_BK_SECTOR || p->size % MW_BK_SECTOR ||
            p->size == 0 || p->offset > m->flash_bytes || p->size > m->flash_bytes - p->offset) {
            *why = MW_BK_DAMAGED;
            return MW_OK;
        }
    }
    uint32_t size = 0;
    if (io->f_open(io->ctx, bin, &size) != MW_OK) return MW_ERR_IO;
    if (size != m->flash_bytes) { io->f_rclose(io->ctx); *why = MW_BK_DAMAGED; return MW_OK; }
    again = *m;
    hs_init(&s_hs, &again);
    mw_err_t e = MW_OK;
    for (uint32_t a = 0; a < size;) {
        const uint32_t n = step_of(io, size - a);
        size_t got = 0;
        if (io->f_read(io->ctx, io->buf, n, &got) != MW_OK || got != n) { e = MW_ERR_IO; break; }
        hs_feed(&s_hs, a, io->buf, n);
        a += n;
        prog(io, MW_BK_ST_CHECK, a, size);
    }
    io->f_rclose(io->ctx);
    hs_final(&s_hs, &again);
    if (e != MW_OK) return e;
    bool ok = memcmp(again.sha_all, m->sha_all, 32) == 0 &&
              memcmp(again.sha_boot, m->sha_boot, 32) == 0 &&
              memcmp(again.sha_pt, m->sha_pt, 32) == 0;
    for (int i = 0; i < m->nparts && ok; i++)
        ok = memcmp(again.part[i].sha, m->part[i].sha, 32) == 0;
    *why = ok ? MW_BK_OK : MW_BK_DAMAGED;
    return MW_OK;
}

mw_err_t mw_bk_scan(const mw_bk_io_t* io, mw_bk_meta_t* cur) {
    hs_init(&s_hs, cur);
    // Only the regions that are compared: boot, table, partitions.
    uint64_t total = MW_BK_PT_END, done = 0;
    for (int i = 0; i < cur->nparts; i++) total += cur->part[i].size;
    for (int r = 1; r < s_hs.n; r++) {
        for (uint32_t a = s_hs.lo[r]; a < s_hs.hi[r];) {
            const uint32_t n = step_of(io, s_hs.hi[r] - a);
            if (io->fl_read(io->ctx, a, io->buf, n) != MW_OK) return MW_ERR_IO;
            mw_sha256_update(&s_hs.c[r], io->buf, n);
            a += n;
            done += n;
            prog(io, MW_BK_ST_SCAN, done, total);
        }
    }
    uint8_t unused[32];
    mw_sha256_final(&s_hs.c[0], unused);                 // "everything" is not scanned
    mw_sha256_final(&s_hs.c[1], cur->sha_boot);
    mw_sha256_final(&s_hs.c[2], cur->sha_pt);
    for (int i = 3; i < s_hs.n; i++) mw_sha256_final(&s_hs.c[i], cur->part[i - 3].sha);
    return MW_OK;
}

// ---- the plan ------------------------------------------------------------------------------
static bool is_app(const mw_bk_part_t* p) { return p->type == 0; }
static bool is_nvs(const mw_bk_part_t* p) { return p->type == 1 && p->subtype == 2; }
static bool is_otadata(const mw_bk_part_t* p) { return p->type == 1 && p->subtype == 0; }

static const mw_bk_slot_t* slot_at(const mw_bk_meta_t* m, uint32_t addr) {
    for (int i = 0; i < m->nslots && i < 2; i++)
        if (m->slot[i].addr == addr) return &m->slot[i];
    return NULL;
}

void mw_bk_plan(const mw_bk_meta_t* bk, const mw_bk_meta_t* cur, mw_bk_plan_t* out) {
    memset(out, 0, sizeof *out);
    out->boot_part = -1;
    if (!same_device(bk, cur)) { out->why = MW_BK_OTHER_DEVICE; return; }
    if (bk->flash_bytes != cur->flash_bytes) { out->why = MW_BK_FLASH_SIZE; return; }
    if ((bk->flags & (MW_BK_F_SB | MW_BK_F_FE)) != (cur->flags & (MW_BK_F_SB | MW_BK_F_FE))) {
        out->why = MW_BK_SECURITY;
        return;
    }
    // The table is never written here: it must be this very one.
    bool same_table = memcmp(bk->sha_pt, cur->sha_pt, 32) == 0 && bk->nparts == cur->nparts;
    for (int i = 0; i < bk->nparts && same_table; i++) {
        const mw_bk_part_t *a = &bk->part[i], *b = &cur->part[i];
        same_table = a->offset == b->offset && a->size == b->size && a->type == b->type &&
                     a->subtype == b->subtype && strcmp(a->label, b->label) == 0;
    }
    if (!same_table) { out->why = MW_BK_LAYOUT; return; }
    out->boot_differs = memcmp(bk->sha_boot, cur->sha_boot, 32) != 0;

    int nwrite = 0;
    for (int i = 0; i < bk->nparts; i++) {
        const mw_bk_part_t* p = &bk->part[i];
        if (memcmp(p->sha, cur->part[i].sha, 32) == 0) {
            out->act[i] = MW_BK_SKIP;
        } else if (is_app(p) && p->offset == cur->run_addr) {
            out->act[i] = MW_BK_KEEP_RUN;
            out->run_kept = true;
        } else {
            out->act[i] = MW_BK_WRITE;
            out->write_bytes += p->size;
            nwrite++;
        }
        if (is_app(p) && p->offset == bk->boot_addr) out->boot_part = i;
    }

    // Which firmware starts afterwards.
    if (out->boot_part < 0 || bk->boot_addr == cur->run_addr) {
        // This one, the running firmware (kept): it must know the data's format.
        if (out->run_kept && bk->data_fmt && (!cur->data_fmt || cur->data_fmt < bk->data_fmt)) {
            out->why = MW_BK_DATA_FMT;
            return;
        }
        out->boot_check = false;
    } else {
        const mw_bk_slot_t* s = slot_at(bk, bk->boot_addr);
        if (s && s->has_info && s->epoch < cur->epoch) { out->why = MW_BK_EPOCH; return; }
        out->boot_check = true;
    }
    if (!nwrite) { out->why = MW_BK_SAME; return; }

    // Order: the slot that starts, other slots, data, nvs, otadata.
    int k = 0;
    if (out->boot_part >= 0 && out->act[out->boot_part] == MW_BK_WRITE)
        out->order[k++] = out->boot_part;
    for (int pass = 0; pass < 4; pass++) {
        for (int i = 0; i < bk->nparts; i++) {
            const mw_bk_part_t* p = &bk->part[i];
            if (out->act[i] != MW_BK_WRITE || i == out->boot_part) continue;
            const int cls = is_app(p) ? 0 : is_otadata(p) ? 3 : is_nvs(p) ? 2 : 1;
            if (cls == pass) out->order[k++] = i;
        }
    }
    out->norder = k;
    out->why = MW_BK_OK;
}

// ---- restore -----------------------------------------------------------------------------
static mw_err_t write_part(const mw_bk_io_t* io, const mw_bk_part_t* p,
                           uint64_t* done, uint64_t total) {
    mw_sha256_ctx c;
    if (io->fl_erase(io->ctx, p->offset, p->size) != MW_OK) return MW_ERR_IO;
    if (io->f_seek(io->ctx, p->offset) != MW_OK) return MW_ERR_IO;
    mw_sha256_init(&c);
    for (uint32_t o = 0; o < p->size;) {
        const uint32_t n = step_of(io, p->size - o);
        size_t got = 0;
        if (io->f_read(io->ctx, io->buf, n, &got) != MW_OK || got != n) return MW_ERR_IO;
        mw_sha256_update(&c, io->buf, n);
        if (io->fl_write(io->ctx, p->offset + o, io->buf, n) != MW_OK) return MW_ERR_IO;
        if (io->fl_read(io->ctx, p->offset + o, io->buf2, n) != MW_OK) return MW_ERR_IO;
        if (memcmp(io->buf, io->buf2, n) != 0) return MW_ERR_CHECKSUM;
        o += n;
        *done += n;
        prog(io, MW_BK_ST_WRITE, *done, total);
    }
    uint8_t h[32];
    mw_sha256_final(&c, h);
    // What was read from the card now is what was checked before.
    return memcmp(h, p->sha, 32) == 0 ? MW_OK : MW_ERR_CHECKSUM;
}

mw_err_t mw_bk_restore(const mw_bk_io_t* io, const char* bin, const mw_bk_meta_t* bk,
                       mw_bk_plan_t* plan, int* failed_part) {
    int dummy;
    if (!failed_part) failed_part = &dummy;
    *failed_part = -1;
    if (!io || !bin || !bk || !plan || plan->why != MW_BK_OK) return MW_ERR_INVALID_ARG;
    uint32_t size = 0;
    if (io->f_open(io->ctx, bin, &size) != MW_OK) return MW_ERR_IO;
    if (size != bk->flash_bytes) { io->f_rclose(io->ctx); return MW_ERR_CHECKSUM; }
    uint64_t done = 0, total = plan->write_bytes ? plan->write_bytes : 1;
    mw_err_t e = MW_OK;
    bool boot_checked = !plan->boot_check;
    if (!boot_checked && plan->boot_part >= 0 && plan->act[plan->boot_part] != MW_BK_WRITE) {
        // It starts afterwards as it is now: checked before anything is written.
        if (io->slot_check && io->slot_check(io->ctx, &bk->part[plan->boot_part]) != MW_OK) {
            io->f_rclose(io->ctx);
            plan->why = MW_BK_BOOT_BAD;
            *failed_part = plan->boot_part;
            return MW_ERR_SIGNATURE;
        }
        boot_checked = true;
    }
    for (int k = 0; k < plan->norder && e == MW_OK; k++) {
        const int i = plan->order[k];
        const mw_bk_part_t* p = &bk->part[i];
        // A failed write is tried once more from the erase on.
        e = write_part(io, p, &done, total);
        if (e != MW_OK) {
            done -= done > p->size ? p->size : done;
            e = write_part(io, p, &done, total);
        }
        if (e != MW_OK) { *failed_part = i; break; }
        if (i == plan->boot_part && plan->boot_check) {
            if (io->slot_check && io->slot_check(io->ctx, p) != MW_OK) {
                // Never leave a slot that cannot start marked as the next one:
                // without its header the bootloader passes over it.
                (void)io->fl_erase(io->ctx, p->offset, MW_BK_SECTOR);
                plan->why = MW_BK_BOOT_BAD;
                *failed_part = i;
                e = MW_ERR_SIGNATURE;
            }
            boot_checked = true;
        } else if (is_app(p) && io->slot_check && io->slot_check(io->ctx, p) != MW_OK) {
            // Another firmware slot from the card that does not pass the same
            // check: otadata from the card (or a later rollback) could select
            // it. Without its first sector the bootloader passes over it.
            (void)io->fl_erase(io->ctx, p->offset, MW_BK_SECTOR);
        }
    }
    io->f_rclose(io->ctx);
    return e;
}

// ---- remove a copy -----------------------------------------------------------------------
mw_err_t mw_bk_wipe(const mw_bk_io_t* io, const char* path) {
    if (!io || !path) return MW_ERR_INVALID_ARG;
    uint32_t size = 0;
    // The card's own erase for the file's blocks first: overwriting blocks
    // the card still counts as used lets it move the writes to fresh blocks
    // and keep the old ones as spares. A card that cannot erase is still
    // overwritten and the file removed.
    if (io->f_erase) (void)io->f_erase(io->ctx, path);
    for (int pass = 0; pass < MW_BK_WIPE_PASSES; pass++) {
        if (io->f_wopen(io->ctx, path, &size) != MW_OK) return MW_ERR_IO;
        mw_err_t e = MW_OK;
        for (uint32_t o = 0; o < size;) {
            const uint32_t n = step_of(io, size - o);
            if (pass == 1) memset(io->buf, 0, n);
            else if (io->rng) io->rng(io->ctx, io->buf, n);
            else memset(io->buf, 0xFF, n);
            if (io->f_write(io->ctx, io->buf, n) != MW_OK) { e = MW_ERR_IO; break; }
            o += n;
            prog(io, MW_BK_ST_WIPE, (uint64_t)pass * size + o, (uint64_t)MW_BK_WIPE_PASSES * size);
        }
        if (io->f_close(io->ctx) != MW_OK && e == MW_OK) e = MW_ERR_IO;
        if (e != MW_OK) return e;
    }
    mw_memzero(io->buf, io->buf_len);
    return io->f_remove(io->ctx, path);
}
