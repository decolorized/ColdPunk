// The Chrome extension carried by the device (wallet/ext_pack.c): the check
// of the .zip by size and SHA-256, and the .xz inside the firmware unpacked.
// MW_EXT_TEST_ZIP=<file> also checks the real zip of tools/build/pack_ext.py;
// the real .xz is read from src/wallet/ext_data.c (MW_EXT_TEST_DATA=<file>).
#include "test_framework.h"

#include "crypto/hash.h"
#include "wallet/ext_pack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// A reader over a buffer; change_at (when not 0) flips one bit there.
typedef struct { const uint8_t* p; size_t n, at, step, change_at, fail_at; } rd_t;
static mw_err_t rd(void* c, uint8_t* b, size_t cap, size_t* got)
{
    rd_t* r = (rd_t*)c;
    if (r->fail_at && r->at >= r->fail_at) return MW_ERR_IO;
    size_t k = r->n - r->at;
    if (k > cap) k = cap;
    if (r->step && k > r->step) k = r->step;
    memcpy(b, r->p + r->at, k);
    if (r->change_at && r->change_at >= r->at && r->change_at < r->at + k) b[r->change_at - r->at] ^= 1;
    r->at += k;
    *got = k;
    return MW_OK;
}

typedef struct { uint8_t* p; size_t n, room; } cp_t;
static mw_err_t cp(void* c, const uint8_t* b, size_t n)
{
    cp_t* s = (cp_t*)c;
    if (s->n + n > s->room) return MW_ERR_IO;
    memcpy(s->p + s->n, b, n);
    s->n += n;
    return MW_OK;
}

static int last_pm, last_stage;
static void prog(int stage, int pm)
{
    CHECK(pm >= last_pm && pm <= 1000);
    last_pm = pm;
    last_stage = stage;
}

static uint8_t big[100000], got_buf[100000];

MW_TEST(check_and_copy)
{
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7 + (i >> 9));
    uint8_t sha[32];
    mw_sha256(big, sizeof big, sha);
    const size_t steps[] = { 0, 1, 13, 4096 };
    for (int i = 0; i < 4; i++) {
        rd_t r = { big, sizeof big, 0, steps[i], 0, 0 };
        cp_t c = { got_buf, 0, sizeof got_buf };
        memset(got_buf, 0, sizeof got_buf);
        last_pm = 0;
        CHECK_EQ_INT(mw_ext_check(rd, &r, sizeof big, sha, cp, &c, MW_EXT_ST_CARD, prog), MW_OK);
        CHECK_EQ_INT(c.n, sizeof big);
        CHECK(memcmp(got_buf, big, sizeof big) == 0);
        CHECK_EQ_INT(last_pm, 1000);
        CHECK_EQ_INT(last_stage, MW_EXT_ST_CARD);
    }
}

MW_TEST(another_file)
{
    uint8_t sha[32];
    mw_sha256(big, sizeof big, sha);
    for (size_t at = 1; at < sizeof big; at += sizeof big / 97) {
        rd_t r = { big, sizeof big, 0, 0, at, 0 };
        CHECK_EQ_INT(mw_ext_check(rd, &r, sizeof big, sha, NULL, NULL, 0, NULL), MW_ERR_CHECKSUM);
    }
    for (size_t cut = 0; cut < sizeof big; cut += sizeof big / 61) {
        rd_t r = { big, cut, 0, 0, 0, 0 };
        CHECK_EQ_INT(mw_ext_check(rd, &r, sizeof big, sha, NULL, NULL, 0, NULL), MW_ERR_CHECKSUM);
    }
    // Longer than it should be: the extra bytes are never handed on.
    rd_t r = { big, sizeof big, 0, 0, 0, 0 };
    cp_t c = { got_buf, 0, sizeof got_buf };
    mw_sha256(big, sizeof big - 4, sha);
    CHECK_EQ_INT(mw_ext_check(rd, &r, sizeof big - 4, sha, cp, &c, 0, NULL), MW_ERR_CHECKSUM);
    CHECK(c.n <= sizeof big - 4);
}

MW_TEST(errors)
{
    uint8_t sha[32];
    mw_sha256(big, sizeof big, sha);
    rd_t r = { big, sizeof big, 0, 0, 0, 50000 };           // the card is pulled out
    CHECK_EQ_INT(mw_ext_check(rd, &r, sizeof big, sha, NULL, NULL, 0, NULL), MW_ERR_IO);
    rd_t f = { big, sizeof big, 0, 0, 0, 0 };
    cp_t c = { got_buf, 0, 50000 };                         // the target is full
    CHECK_EQ_INT(mw_ext_check(rd, &f, sizeof big, sha, cp, &c, 0, NULL), MW_ERR_IO);
    rd_t z = { big, 0, 0, 0, 0, 0 };
    CHECK_EQ_INT(mw_ext_check(rd, &z, 0, sha, NULL, NULL, 0, NULL), MW_ERR_INVALID_ARG);
}

// An XZ stream of 1000 x "ColdPunk" (python lzma, CRC32, 2 MB dictionary).
static const uint8_t kXz[] = {
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36,
    0x02, 0x00, 0x21, 0x01, 0x12, 0x00, 0x00, 0x00, 0x23, 0xb8, 0x87, 0x2c,
    0xe0, 0x1f, 0x3f, 0x00, 0x30, 0x5d, 0x00, 0x21, 0x9b, 0xc9, 0x86, 0x57,
    0x74, 0x77, 0x76, 0x6f, 0x47, 0xb4, 0x9e, 0xc1, 0xda, 0x07, 0x31, 0x89,
    0x48, 0xdd, 0x03, 0x73, 0x4a, 0x74, 0xde, 0x22, 0x88, 0xcb, 0xdc, 0x9a,
    0x1f, 0xfb, 0x89, 0x30, 0x22, 0x01, 0x8f, 0xe6, 0xea, 0x0e, 0x94, 0x1f,
    0xe2, 0xef, 0x22, 0xed, 0xf0, 0x4b, 0x00, 0x00, 0x13, 0x1b, 0x81, 0x53,
    0x00, 0x01, 0x48, 0xc0, 0x3e, 0x00, 0x00, 0x00, 0x95, 0x3b, 0xbf, 0xd9,
    0x3e, 0x30, 0x0d, 0x8b, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
};
MW_TEST(xz_reader)
{
    const size_t caps[] = { 1, 7, 8, 1000, 9000 };
    for (int i = 0; i < 5; i++) {
        mw_ext_xz_t x;
        CHECK_EQ_INT(mw_ext_xz_open(&x, kXz, sizeof kXz), MW_OK);
        size_t n = 0, got = 0;
        bool same = true;
        while (mw_ext_xz_read(&x, got_buf, caps[i], &got) == MW_OK && got) {
            for (size_t k = 0; k < got; k++) same = same && got_buf[k] == "ColdPunk"[(n + k) % 8];
            n += got;
        }
        CHECK(same && x.end);
        CHECK_EQ_INT(n, 8000);
        mw_ext_xz_close(&x);
    }
    // Cut anywhere or changed anywhere: an error, and always an end.
    uint8_t sha[32], z[sizeof kXz + 1];
    for (size_t k = 0; k < 8000; k++) big[k] = (uint8_t)"ColdPunk"[k % 8];
    mw_sha256(big, 8000, sha);
    for (size_t at = 0; at <= 2 * sizeof kXz + 1; at++) {
        memcpy(z, kXz, sizeof kXz);
        z[sizeof kXz] = 0;
        size_t len = sizeof kXz;
        if (at < sizeof kXz) len = at;
        else if (at < 2 * sizeof kXz) z[at - sizeof kXz] ^= 0x10;
        else len += at - 2 * sizeof kXz;                      // the good one, then a byte more
        mw_ext_xz_t x;
        CHECK_EQ_INT(mw_ext_xz_open(&x, z, len), MW_OK);
        const mw_err_t e = mw_ext_check(mw_ext_xz_read, &x, 8000, sha, NULL, NULL, 0, NULL);
        // Byte 30, the first of the range coder, is not used by a decoder:
        // the bytes that come out are still the right ones.
        const bool ok = at == 2 * sizeof kXz || at == sizeof kXz + 30;
        CHECK(ok ? e == MW_OK : e != MW_OK);
        mw_ext_xz_close(&x);
    }
}

MW_TEST(real_embedded)
{
    const char* p = getenv("MW_EXT_TEST_DATA");
    FILE* f = p ? fopen(p, "r") : NULL;
    if (!f) { printf("  (MW_EXT_TEST_DATA not given: skipped)\n"); return; }
    uint64_t* d = (uint64_t*)malloc(MW_EXT_XZ_SIZE + 8);
    size_t n = 0;
    int c;
    while ((c = fgetc(f)) != EOF && c != '{') { }
    for (unsigned long long v; n * 8 < MW_EXT_XZ_SIZE && fscanf(f, " %llx ,", &v) == 1;) d[n++] = v;
    fclose(f);
    CHECK_EQ_INT(n, (MW_EXT_XZ_SIZE + 7) / 8);
    static const uint8_t sha[32] = MW_EXT_RAW_SHA256;
    mw_ext_xz_t x;
    CHECK_EQ_INT(mw_ext_xz_open(&x, (const uint8_t*)d, MW_EXT_XZ_SIZE), MW_OK);
    CHECK_EQ_INT(mw_ext_check(mw_ext_xz_read, &x, MW_EXT_RAW_SIZE, sha, NULL, NULL, 0, NULL), MW_OK);
    mw_ext_xz_close(&x);
    free(d);
}

// The archive of this firmware, when its file is given.
MW_TEST(real_archive)
{
    const char* p = getenv("MW_EXT_TEST_ZIP");
    FILE* f = p ? fopen(p, "rb") : NULL;
    if (!f) { printf("  (MW_EXT_TEST_ZIP not given: skipped)\n"); return; }
    uint8_t* x = (uint8_t*)malloc(MW_EXT_SIZE + 1);
    const size_t n = fread(x, 1, MW_EXT_SIZE + 1, f);
    fclose(f);
    static const uint8_t sha[32] = MW_EXT_SHA256;
    CHECK(mw_ext_known());
    CHECK_EQ_INT(n, MW_EXT_SIZE);
    rd_t r = { x, n, 0, 0, 0, 0 };
    CHECK_EQ_INT(mw_ext_check(rd, &r, MW_EXT_SIZE, sha, NULL, NULL, 0, NULL), MW_OK);
    free(x);
}

int main(void)
{
    RUN_TEST(check_and_copy);
    RUN_TEST(another_file);
    RUN_TEST(errors);
    RUN_TEST(xz_reader);
    RUN_TEST(real_embedded);
    RUN_TEST(real_archive);
    return mw_test_summary();
}
