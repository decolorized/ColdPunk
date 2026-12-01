// Firmware update from the SD card: the checks without hardware.
// See fw_update.h for the file format.
//
// SPDX-License-Identifier: MIT
#include "fw_update.h"

#include <stdlib.h>
#include <string.h>

#include "../crypto/memzero.h"

#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
#include "esp_heap_caps.h"
#endif

// ~"CPFWINFO" + 8 random bytes. Only the inverted form is kept in this file.
const uint8_t mw_fw_info_magic_inv[16] = {
    0xBC, 0xAF, 0xB9, 0xA8, 0xB6, 0xB1, 0xB9, 0xB0,
    0x5A, 0x13, 0xC4, 0x27, 0x8E, 0x61, 0xF0, 0x3D,
};

typedef char mw_fw_info_size_check[sizeof(mw_fw_info_t) == 80 ? 1 : -1];

void mw_fw_info_seal(mw_fw_info_t* i)
{
    for (int k = 0; k < 16; k++) i->magic[k] = (uint8_t)~mw_fw_info_magic_inv[k];
    i->info_ver = MW_FW_INFO_VER;
    i->end = MW_FW_INFO_END;
}

static bool magic_at(const uint8_t* p)
{
    for (int k = 0; k < 16; k++)
        if ((uint8_t)~p[k] != mw_fw_info_magic_inv[k]) return false;
    return true;
}

static bool str_ok(const char* s, size_t cap)
{
    const char* z = (const char*)memchr(s, 0, cap);
    const size_t n = z ? (size_t)(z - s) : cap;
    if (n == 0 || n == cap) return false;
    for (size_t k = 0; k < n; k++)
        if ((unsigned char)s[k] < 0x20 || (unsigned char)s[k] > 0x7E) return false;
    return true;
}

bool mw_fw_info_valid(const mw_fw_info_t* i)
{
    return magic_at(i->magic) && i->info_ver == MW_FW_INFO_VER &&
           i->end == MW_FW_INFO_END &&
           str_ok(i->version, sizeof i->version) && str_ok(i->board, sizeof i->board) &&
           mw_fw_version_num(i->version) != 0;
}

uint32_t mw_fw_version_num(const char* v)
{
    uint32_t part[3] = { 0, 0, 0 };
    int k = 0, digits = 0;
    if (!v) return 0;
    for (; *v; v++) {
        if (*v >= '0' && *v <= '9') {
            part[k] = part[k] * 10u + (uint32_t)(*v - '0');
            if (part[k] > 255u || ++digits > 3) return 0;
        } else if (*v == '.' && digits && k < 2) {
            k++; digits = 0;
        } else {
            return 0;
        }
    }
    if (k != 2 || !digits) return 0;
    const uint32_t n = part[0] << 16 | part[1] << 8 | part[2];
    return n ? n : 0;
}

// ---- RSA-3072 ------------------------------------------------------------------
#define NL 96   // 32-bit limbs

static uint32_t rd32(const uint8_t* p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void load_le(uint32_t out[NL], const uint8_t* p)
{
    for (int i = 0; i < NL; i++) out[i] = rd32(p + 4 * i);
}

// a >= b
static bool ge(const uint32_t* a, const uint32_t* b)
{
    for (int i = NL - 1; i >= 0; i--)
        if (a[i] != b[i]) return a[i] > b[i];
    return true;
}

static void sub(uint32_t* a, const uint32_t* b)
{
    uint64_t br = 0;
    for (int i = 0; i < NL; i++) {
        const uint64_t d = (uint64_t)a[i] - b[i] - br;
        a[i] = (uint32_t)d;
        br = (d >> 32) & 1u;
    }
}

// r = a * b / R mod n (CIOS). r may be a or b.
static void mont_mul(uint32_t* r, const uint32_t* a, const uint32_t* b,
                     const uint32_t* n, uint32_t md)
{
    uint32_t t[NL + 2];
    memset(t, 0, sizeof t);
    for (int i = 0; i < NL; i++) {
        uint64_t c = 0;
        for (int j = 0; j < NL; j++) {
            c += (uint64_t)t[j] + (uint64_t)a[j] * b[i];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[NL];
        t[NL] = (uint32_t)c;
        t[NL + 1] = (uint32_t)(c >> 32);
        const uint32_t m = t[0] * md;
        c = ((uint64_t)t[0] + (uint64_t)m * n[0]) >> 32;
        for (int j = 1; j < NL; j++) {
            c += (uint64_t)t[j] + (uint64_t)m * n[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[NL];
        t[NL - 1] = (uint32_t)c;
        t[NL] = t[NL + 1] + (uint32_t)(c >> 32);
    }
    if (t[NL] || ge(t, n)) sub(t, n);
    memcpy(r, t, NL * sizeof(uint32_t));
}

static void mgf1_xor(uint8_t* db, size_t len, const uint8_t seed[32])
{
    uint8_t in[36], h[32];
    memcpy(in, seed, 32);
    for (uint32_t c = 0, off = 0; off < len; c++, off += 32) {
        in[32] = (uint8_t)(c >> 24); in[33] = (uint8_t)(c >> 16);
        in[34] = (uint8_t)(c >> 8);  in[35] = (uint8_t)c;
        mw_sha256(in, sizeof in, h);
        for (size_t k = 0; k < 32 && off + k < len; k++) db[off + k] ^= h[k];
    }
}

mw_err_t mw_sbv2_parse(const uint8_t blk[MW_FW_SIG_BLOCK], mw_sbv2_t* out)
{
    if (!blk || !out) return MW_ERR_INVALID_ARG;
    if (blk[0] != 0xE7 || blk[1] != 0x02) return MW_ERR_MAGIC;
    if (rd32(blk + 1196) != mw_crc32(blk, 1196)) return MW_ERR_CHECKSUM;
    memcpy(out->image_digest, blk + 4, 32);
    memcpy(out->key, blk + 36, MW_FW_KEY_LEN);
    memcpy(out->sig, blk + 812, MW_FW_RSA_BYTES);
    mw_sha256(out->key, MW_FW_KEY_LEN, out->key_digest);
    return MW_OK;
}

mw_err_t mw_sbv2_verify(const mw_sbv2_t* b, const uint8_t hash[32])
{
    static uint32_t n[NL], rr[NL], s[NL], x[NL];   // 1.5 KB off the stack
    if (!b || !hash) return MW_ERR_INVALID_ARG;
    load_le(n, b->key);
    load_le(rr, b->key + 388);
    load_le(s, b->sig);
    const uint32_t e = rd32(b->key + 384), md = rd32(b->key + 772);
    // e = 65537 only; n odd, 3072 bits; -n^-1 really is that.
    if (e != 65537u || !(n[0] & 1u) || !(n[NL - 1] & 0x80000000u) ||
        (uint32_t)(n[0] * md) != 0xFFFFFFFFu || ge(rr, n) || ge(s, n))
        return MW_ERR_FORMAT;
    // s^65537 mod n: into Montgomery form, 16 squarings, times s, out again.
    mont_mul(s, s, rr, n, md);
    memcpy(x, s, sizeof x);
    for (int i = 0; i < 16; i++) mont_mul(x, x, x, n, md);
    mont_mul(x, x, s, n, md);
    memset(s, 0, sizeof s);
    s[0] = 1;
    mont_mul(x, x, s, n, md);

    // EMSA-PSS-VERIFY, emBits 3071, emLen 384, hLen = sLen = 32.
    uint8_t em[MW_FW_RSA_BYTES];
    for (int i = 0; i < NL; i++) {
        const uint32_t w = x[NL - 1 - i];
        em[4 * i] = (uint8_t)(w >> 24); em[4 * i + 1] = (uint8_t)(w >> 16);
        em[4 * i + 2] = (uint8_t)(w >> 8); em[4 * i + 3] = (uint8_t)w;
    }
    const size_t db_len = MW_FW_RSA_BYTES - 32 - 1;   // 351
    mw_err_t r = MW_ERR_SIGNATURE;
    if (em[MW_FW_RSA_BYTES - 1] == 0xBC && !(em[0] & 0x80)) {
        uint8_t* db = em;
        const uint8_t* h = em + db_len;
        mgf1_xor(db, db_len, h);
        db[0] &= 0x7F;
        bool ok = true;
        const size_t ps = db_len - 32 - 1;            // 318 zeros, then 0x01
        for (size_t k = 0; k < ps; k++) ok &= db[k] == 0;
        ok &= db[ps] == 0x01;
        if (ok) {
            uint8_t m[8 + 32 + 32], h2[32];
            memset(m, 0, 8);
            memcpy(m + 8, hash, 32);
            memcpy(m + 40, db + ps + 1, 32);
            mw_sha256(m, sizeof m, h2);
            if (mw_ct_equal(h2, h, 32)) r = MW_OK;
        }
    }
    mw_memzero(em, sizeof em);
    return r;
}

// ---- the whole file ------------------------------------------------------------
void mw_fw_verify_init(mw_fw_verify_t* v, size_t total)
{
    memset(v, 0, sizeof *v);
    v->total = total;
    memset(v->sig, 0xFF, sizeof v->sig);
    mw_sha256_init(&v->img);
    mw_sha256_init(&v->file);
}

static size_t contents_len(const mw_fw_verify_t* v)
{
    return v->total >= MW_FW_SECTOR ? v->total - MW_FW_SECTOR : 0;
}

// The info scan over the contents: a window of the last 79 bytes plus up to
// 256 new ones. A start counts once: only where all 80 bytes are in the
// window, and those starts never stay in the kept tail.
static void scan(mw_fw_verify_t* v, const uint8_t* d, size_t len)
{
    const size_t keep = sizeof(mw_fw_info_t) - 1;
    while (len) {
        size_t take = sizeof v->win - v->win_len;
        if (take > len) take = len;
        memcpy(v->win + v->win_len, d, take);
        v->win_len += take; d += take; len -= take;
        for (size_t i = 0; i + sizeof(mw_fw_info_t) <= v->win_len; i++) {
            if (!magic_at(v->win + i)) continue;
            if (++v->found == 1) memcpy(&v->info, v->win + i, sizeof v->info);
        }
        if (v->win_len > keep) {
            memmove(v->win, v->win + v->win_len - keep, keep);
            v->win_len = keep;
        }
    }
}

void mw_fw_verify_feed(mw_fw_verify_t* v, const uint8_t* data, size_t len)
{
    if (!v || !data) return;
    if (len > v->total - v->pos) len = v->total - v->pos;
    mw_sha256_update(&v->file, data, len);
    const size_t cl = contents_len(v);
    while (len) {
        if (v->pos < sizeof v->head) {
            const size_t k = sizeof v->head - v->pos < len ? sizeof v->head - v->pos : len;
            memcpy(v->head + v->pos, data, k);
        }
        if (v->pos < cl) {
            const size_t k = cl - v->pos < len ? cl - v->pos : len;
            mw_sha256_update(&v->img, data, k);
            scan(v, data, k);
            v->pos += k; data += k; len -= k;
        } else {
            const size_t at = v->pos - cl;
            if (at < sizeof v->sig) {
                const size_t k = sizeof v->sig - at < len ? sizeof v->sig - at : len;
                memcpy(v->sig + at, data, k);
            }
            v->pos += len; len = 0;
        }
    }
}

mw_fw_why_t mw_fw_precheck(const uint8_t* head, size_t head_len, size_t total,
                           size_t slot)
{
    // An ESP32-S3 app image (0xE9, chip id 9) of whole 4 KB sectors, at least
    // one of contents and the signature sector.
    if (!head || head_len < 16 || head[0] != 0xE9 || head[12] != 9 || head[13] != 0)
        return MW_FW_NOT_IMAGE;
    if (total < 2 * MW_FW_SECTOR || total % MW_FW_SECTOR) return MW_FW_NOT_IMAGE;
    if (total > slot) return MW_FW_TOO_BIG;              // the signature sector goes too
    return MW_FW_OK;
}

mw_fw_why_t mw_fw_admit(const mw_fw_info_t* img, const mw_fw_self_t* self,
                        bool reinstall)
{
    if (strncmp(img->board, self->board, sizeof img->board) != 0) return MW_FW_OTHER_BOARD;
    if (img->flash_mb != self->flash_mb || (img->ab != 0) != self->ab) return MW_FW_OTHER_LAYOUT;
    // 2026-11-29 (owner): any number of account slots. More are added as
    // decoys at the first start; with fewer the new firmware deletes only
    // slots it finds surely empty (decoy_sure) and keeps the rest, so the
    // count really goes down only as far as that allows. No refusal here:
    // one would tell how many slots hold something.
    if (img->epoch < self->epoch) return MW_FW_EPOCH;
    const uint32_t a = mw_fw_version_num(img->version), b = mw_fw_version_num(self->version);
    if (a < b) return MW_FW_OLDER;
    if (a == b && !reinstall) return MW_FW_SAME;
    return MW_FW_OK;
}

void mw_fw_verify_finish(mw_fw_verify_t* v, const mw_fw_self_t* self,
                         bool reinstall, mw_fw_result_t* out)
{
    uint8_t digest[32];
    static mw_sbv2_t b;
    memset(out, 0, sizeof *out);
    out->len = v->total;
    mw_sha256_final(&v->file, out->file_sha);
    mw_sha256_final(&v->img, digest);
    out->why = MW_FW_NOT_IMAGE;
    if (v->pos != v->total) return;
    out->why = mw_fw_precheck(v->head, sizeof v->head, v->total, self->slot);
    if (out->why != MW_FW_OK) return;
    if (self->nkeys <= 0 || !self->keys) { out->why = MW_FW_NO_KEY; return; }

    // Any block with a key of this device, its hash and its signature.
    bool any = false, known = false, good = false;
    for (int k = 0; k < MW_FW_SIG_MAX && !good; k++) {
        if (mw_sbv2_parse(v->sig + k * MW_FW_SIG_BLOCK, &b) != MW_OK) continue;
        any = true;
        bool mine = false;
        for (int j = 0; j < self->nkeys; j++)
            mine |= mw_ct_equal(b.key_digest, self->keys[j], 32) != 0;
        if (!mine) continue;
        known = true;
        if (mw_ct_equal(b.image_digest, digest, 32) && mw_sbv2_verify(&b, digest) == MW_OK) {
            good = true;
            memcpy(out->key_digest, b.key_digest, 32);
        }
    }
    mw_memzero(&b, sizeof b);
    if (!any)   { out->why = MW_FW_NO_SIG; return; }
    if (!known) { out->why = MW_FW_UNKNOWN_KEY; return; }
    if (!good)  { out->why = MW_FW_BAD_SIG; return; }
    if (v->found != 1 || !mw_fw_info_valid(&v->info)) { out->why = MW_FW_NO_INFO; return; }
    out->info = v->info;
    out->why = mw_fw_admit(&v->info, self, reinstall);
}

void mw_fw_hex_groups(const uint8_t* d, size_t n, char* out, size_t cap)
{
    static const char hx[] = "0123456789ABCDEF";
    size_t o = 0;
    if (!out || !cap) return;
    for (size_t i = 0; i < n; i++) {
        const size_t need = (i && i % 2 == 0) ? 3 : 2;
        if (o + need >= cap) break;
        if (need == 3) out[o++] = ' ';
        out[o++] = hx[d[i] >> 4];
        out[o++] = hx[d[i] & 15];
    }
    out[o] = '\0';
}

// ---- the file into the slot ----------------------------------------------------
// The read buffer and the check (about 8.5 KB) live only while a check or
// an install runs (0.3.23; they were static internal RAM before): PSRAM on
// the device when there is some, else the heap.
typedef struct {
    uint8_t        buf[MW_FW_SECTOR];
    mw_fw_verify_t v;
} fw_work_t;

static fw_work_t* work_new(void)
{
    fw_work_t* w = NULL;
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
    w = (fw_work_t*)heap_caps_malloc(sizeof *w, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!w) w = (fw_work_t*)heap_caps_malloc(sizeof *w, MALLOC_CAP_8BIT);
#else
    w = (fw_work_t*)malloc(sizeof *w);
#endif
    return w;
}

static void work_free(fw_work_t* w)
{
    if (!w) return;
    mw_memzero(w, sizeof *w);
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
    heap_caps_free(w);
#else
    free(w);
#endif
}

static void prog(const mw_fw_io_t* io, int lo, int hi, size_t done, size_t len)
{
    if (io->progress && len) io->progress(io->ctx, lo + (int)((uint64_t)(hi - lo) * done / len));
}

// Reads the whole file through the check (lo..hi: the progress range).
// Optionally writes every piece to the slot as well.
static mw_err_t pass_src(fw_work_t* w, const mw_fw_io_t* io, size_t len, bool write,
                         int lo, int hi)
{
    mw_err_t e = io->src_rewind(io->ctx);
    if (e != MW_OK) return e;
    mw_fw_verify_init(&w->v, len);
    size_t done = 0;
    while (done < len) {
        size_t want = len - done < sizeof w->buf ? len - done : sizeof w->buf, got = 0;
        e = io->src_read(io->ctx, w->buf, want, &got);
        if (e != MW_OK) return e;
        if (got == 0 || got > want) return MW_ERR_IO;          // shorter than it said
        mw_fw_verify_feed(&w->v, w->buf, got);
        if (write && (e = io->dst_write(io->ctx, w->buf, got)) != MW_OK) return e;
        done += got;
        prog(io, lo, hi, done, len);
    }
    return MW_OK;
}

mw_err_t mw_fw_check_file(const mw_fw_io_t* io, size_t len, const mw_fw_self_t* self,
                          bool reinstall, mw_fw_result_t* out)
{
    if (!io || !self || !out) return MW_ERR_INVALID_ARG;
    memset(out, 0, sizeof *out);
    out->len = len;
    // The start first: a file that is no image is not read in full.
    mw_err_t e = io->src_rewind(io->ctx);
    if (e != MW_OK) return e;
    uint8_t head[16];
    size_t got = 0;
    e = io->src_read(io->ctx, head, sizeof head, &got);
    if (e != MW_OK) return e;
    out->why = mw_fw_precheck(head, got, len, self->slot);
    if (out->why != MW_FW_OK) return MW_OK;
    if (self->nkeys <= 0) { out->why = MW_FW_NO_KEY; return MW_OK; }
    fw_work_t* w = work_new();
    if (!w) return MW_ERR_MEMORY;
    e = pass_src(w, io, len, false, 0, 100);
    if (e == MW_OK) mw_fw_verify_finish(&w->v, self, reinstall, out);
    work_free(w);
    return e;
}

mw_err_t mw_fw_install(const mw_fw_io_t* io, size_t len, const mw_fw_self_t* self,
                       bool reinstall, const uint8_t file_sha[32], mw_fw_result_t* out)
{
    if (!io || !self || !out || !file_sha) return MW_ERR_INVALID_ARG;
    memset(out, 0, sizeof *out);
    fw_work_t* w = work_new();
    if (!w) return MW_ERR_MEMORY;
    mw_err_t e = io->dst_begin(io->ctx, len);
    if (e != MW_OK) { io->dst_abort(io->ctx); work_free(w); return e; }
    // The card once more, now into the slot: still the file that was checked?
    e = pass_src(w, io, len, true, 0, 60);
    if (e == MW_OK) {
        mw_fw_verify_finish(&w->v, self, reinstall, out);
        if (out->why != MW_FW_OK || !mw_ct_equal(out->file_sha, file_sha, 32)) e = MW_ERR_CHECKSUM;
    }
    if (e == MW_OK) e = io->dst_finish(io->ctx);
    // What the slot really holds, read back.
    if (e == MW_OK) {
        mw_fw_verify_init(&w->v, len);
        for (size_t off = 0; off < len && e == MW_OK; ) {
            const size_t n = len - off < sizeof w->buf ? len - off : sizeof w->buf;
            e = io->dst_read(io->ctx, off, w->buf, n);
            if (e != MW_OK) break;
            mw_fw_verify_feed(&w->v, w->buf, n);
            off += n;
            prog(io, 60, 100, off, len);
        }
        if (e == MW_OK) {
            mw_fw_verify_finish(&w->v, self, reinstall, out);
            if (out->why != MW_FW_OK || !mw_ct_equal(out->file_sha, file_sha, 32))
                e = MW_ERR_CHECKSUM;
        }
    }
    if (e != MW_OK) {
        if (e == MW_ERR_CHECKSUM && out->why == MW_FW_OK) out->why = MW_FW_BAD_SIG;
        io->dst_abort(io->ctx);
    }
    work_free(w);
    return e;
}
