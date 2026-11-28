// Firmware update from the SD card (2026-11-28): the image check against
// files signed by the real espsecure (fw_vectors.h, gen_fw_vectors.py), the
// admission rules and the pieces of the file format.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_framework.h"
#include "fw_vectors.h"
#include "wallet/fw_update.h"

// Same bytes as contents() in gen_fw_vectors.py.
static void put_info(uint8_t* at, const char* ver, const char* board)
{
    mw_fw_info_t i;
    memset(&i, 0, sizeof i);
    i.flash_mb = 16; i.ab = 1;
    strcpy(i.version, ver);
    strcpy(i.board, board);
    mw_fw_info_seal(&i);
    memcpy(at, &i, sizeof i);
}

static uint8_t* fwv_contents(int sectors, const size_t* offs, int n,
                             const uint8_t* sig, size_t* len)
{
    const size_t cl = (size_t)sectors * MW_FW_SECTOR;
    *len = cl + MW_FW_SECTOR;
    uint8_t* d = (uint8_t*)malloc(*len);
    for (size_t i = 0; i < cl; i++) d[i] = (uint8_t)((i * 31 + 7) & 0xFF);
    static const uint8_t hdr[16] = { 0xE9, 3, 2, 0x4F, 0, 0, 0, 0, 0xEE, 0, 0, 0, 9, 0, 0, 0 };
    memcpy(d, hdr, 16);
    for (int k = 0; k < n; k++) put_info(d + offs[k], "0.4.0", "TESTBOARD");
    memset(d + cl, 0xFF, MW_FW_SECTOR);
    memcpy(d + cl, sig, MW_FW_SIG_MAX * MW_FW_SIG_BLOCK);
    return d;
}

static uint8_t keys[2][32];

static mw_fw_self_t self_with(int nkeys)
{
    mw_fw_self_t s;
    memset(&s, 0, sizeof s);
    s.version = "0.3.6"; s.board = "TESTBOARD"; s.flash_mb = 16; s.ab = true;
    s.slot = 0x400000;
    memcpy(keys[0], fwv_key_a, 32);
    memcpy(keys[1], fwv_key_b, 32);
    s.keys = (const uint8_t (*)[32])keys;
    s.nkeys = nkeys;
    return s;
}

static mw_fw_verify_t g_v;

static mw_fw_why_t run(const uint8_t* d, size_t len, size_t step,
                       const mw_fw_self_t* s, bool reinstall, mw_fw_result_t* r)
{
    mw_fw_verify_init(&g_v, len);
    for (size_t o = 0; o < len; o += step)
        mw_fw_verify_feed(&g_v, d + o, len - o < step ? len - o : step);
    mw_fw_verify_finish(&g_v, s, reinstall, r);
    return r->why;
}

static const size_t OFF_GOOD[1] = { 0x10F9 };
static const size_t OFF_TWO[2] = { 0x200, 0x1800 };

MW_TEST(test_good_image_in_any_pieces)
{
    size_t len;
    uint8_t* d = fwv_contents(FWV_GOOD_SECTORS, OFF_GOOD, 1, fwv_good_sig, &len);
    const mw_fw_self_t s = self_with(1);
    static const size_t steps[] = { 1, 7, 79, 80, 255, 256, 1000, 4096, 1 << 20 };
    for (size_t k = 0; k < sizeof steps / sizeof steps[0]; k++) {
        mw_fw_result_t r;
        CHECK_EQ_INT(run(d, len, steps[k], &s, false, &r), MW_FW_OK);
        CHECK_EQ_MEM(r.file_sha, fwv_good_sha, 32);
        CHECK_EQ_MEM(r.key_digest, fwv_key_a, 32);
        CHECK_EQ_STR(r.info.version, "0.4.0");
        CHECK_EQ_STR(r.info.board, "TESTBOARD");
    }
    free(d);
}

MW_TEST(test_any_changed_byte_is_refused)
{
    size_t len;
    uint8_t* d = fwv_contents(FWV_GOOD_SECTORS, OFF_GOOD, 1, fwv_good_sig, &len);
    const mw_fw_self_t s = self_with(1);
    const size_t cl = len - MW_FW_SECTOR;
    // contents (start, the info, the end), image digest, modulus, signature
    const struct { size_t at; mw_fw_why_t want; } m[] = {
        { 20, MW_FW_BAD_SIG }, { 0x10F9 + 40, MW_FW_BAD_SIG }, { cl - 1, MW_FW_BAD_SIG },
        { cl + 4, MW_FW_NO_SIG },          // the CRC no longer matches
        { cl + 812 + 100, MW_FW_NO_SIG },
    };
    for (size_t k = 0; k < sizeof m / sizeof m[0]; k++) {
        mw_fw_result_t r;
        d[m[k].at] ^= 0x01;
        CHECK_EQ_INT(run(d, len, 4096, &s, false, &r), m[k].want);
        d[m[k].at] ^= 0x01;
    }
    // A changed signature with a CRC that fits again: the RSA check itself.
    uint8_t* b = d + cl;
    b[812 + 17] ^= 0x40;
    const uint32_t c = mw_crc32(b, 1196);
    b[1196] = (uint8_t)c; b[1197] = (uint8_t)(c >> 8); b[1198] = (uint8_t)(c >> 16); b[1199] = (uint8_t)(c >> 24);
    mw_fw_result_t r;
    CHECK_EQ_INT(run(d, len, 4096, &s, false, &r), MW_FW_BAD_SIG);
    free(d);
}

MW_TEST(test_other_key_and_several_signatures)
{
    size_t len;
    mw_fw_result_t r;
    const mw_fw_self_t a = self_with(1), ab = self_with(2), none = self_with(0);
    uint8_t* d = fwv_contents(FWV_OTHER_KEY_SECTORS, OFF_GOOD, 1, fwv_other_key_sig, &len);
    CHECK_EQ_INT(run(d, len, 4096, &a, false, &r), MW_FW_UNKNOWN_KEY);
    CHECK_EQ_INT(run(d, len, 4096, &ab, false, &r), MW_FW_OK);      // B is accepted too
    CHECK_EQ_MEM(r.key_digest, fwv_key_b, 32);
    CHECK_EQ_INT(run(d, len, 4096, &none, false, &r), MW_FW_NO_KEY);
    free(d);
    // Blocks B, A: the second one is mine.
    d = fwv_contents(FWV_TWO_SIGS_SECTORS, OFF_GOOD, 1, fwv_two_sigs_sig, &len);
    CHECK_EQ_INT(run(d, len, 333, &a, false, &r), MW_FW_OK);
    CHECK_EQ_MEM(r.key_digest, fwv_key_a, 32);
    free(d);
}

MW_TEST(test_info_must_be_there_once)
{
    size_t len;
    mw_fw_result_t r;
    const mw_fw_self_t s = self_with(1);
    uint8_t* d = fwv_contents(FWV_NO_INFO_SECTORS, NULL, 0, fwv_no_info_sig, &len);
    CHECK_EQ_INT(run(d, len, 4096, &s, false, &r), MW_FW_NO_INFO);
    free(d);
    d = fwv_contents(FWV_TWO_INFO_SECTORS, OFF_TWO, 2, fwv_two_info_sig, &len);
    CHECK_EQ_INT(run(d, len, 100, &s, false, &r), MW_FW_NO_INFO);
    free(d);
}

MW_TEST(test_not_an_image)
{
    size_t len;
    mw_fw_result_t r;
    mw_fw_self_t s = self_with(1);
    uint8_t* d = fwv_contents(FWV_GOOD_SECTORS, OFF_GOOD, 1, fwv_good_sig, &len);
    // Cut short, not whole sectors, another chip, too big for the slot.
    mw_fw_verify_init(&g_v, len);
    mw_fw_verify_feed(&g_v, d, len - 1);
    mw_fw_verify_finish(&g_v, &s, false, &r);
    CHECK_EQ_INT(r.why, MW_FW_NOT_IMAGE);
    CHECK_EQ_INT(run(d, len - 100, 4096, &s, false, &r), MW_FW_NOT_IMAGE);
    d[12] = 5;
    CHECK_EQ_INT(run(d, len, 4096, &s, false, &r), MW_FW_NOT_IMAGE);
    d[12] = 9;
    s.slot = len - 1;                  // the signature sector is written too
    CHECK_EQ_INT(run(d, len, 4096, &s, false, &r), MW_FW_TOO_BIG);
    s.slot = len;
    CHECK_EQ_INT(run(d, len, 4096, &s, false, &r), MW_FW_OK);
    CHECK_EQ_INT(mw_fw_precheck(d, 16, len, s.slot), MW_FW_OK);
    CHECK_EQ_INT(mw_fw_precheck(d, 8, len, s.slot), MW_FW_NOT_IMAGE);
    free(d);
}

MW_TEST(test_admission_rules)
{
    mw_fw_self_t s = self_with(1);
    mw_fw_info_t i;
    memset(&i, 0, sizeof i);
    strcpy(i.version, "0.4.0"); strcpy(i.board, "TESTBOARD");
    i.flash_mb = 16; i.ab = 1;
    mw_fw_info_seal(&i);
    CHECK(mw_fw_info_valid(&i));
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OK);
    strcpy(i.board, "OTHER");
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OTHER_BOARD);
    strcpy(i.board, "TESTBOARD");
    i.flash_mb = 8;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OTHER_LAYOUT);
    i.flash_mb = 16; i.ab = 0;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OTHER_LAYOUT);
    i.ab = 1;
    // 2026-11-28: account slots; 0 on either side is not compared.
    i.users = 12; s.users = 24;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OTHER_USERS);
    i.users = 0;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OK);
    i.users = 12; s.users = 0;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OK);
    s.users = 12;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OK);
    s.epoch = 2; i.epoch = 1;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_EPOCH);
    i.epoch = 2;
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OK);
    strcpy(i.version, "0.3.5");
    CHECK_EQ_INT(mw_fw_admit(&i, &s, true), MW_FW_OLDER);
    strcpy(i.version, "0.3.6");
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_SAME);
    CHECK_EQ_INT(mw_fw_admit(&i, &s, true), MW_FW_OK);
    strcpy(i.version, "0.3.10");                       // numbers, not text
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OK);
    strcpy(i.version, "1.0.0");
    CHECK_EQ_INT(mw_fw_admit(&i, &s, false), MW_FW_OK);
}

MW_TEST(test_info_and_version_parsing)
{
    CHECK_EQ_INT(mw_fw_version_num("0.3.6"), 0x000306);
    CHECK_EQ_INT(mw_fw_version_num("1.2.255"), 0x0102FF);
    CHECK_EQ_INT(mw_fw_version_num("1.2.256"), 0);
    CHECK_EQ_INT(mw_fw_version_num("1.2"), 0);
    CHECK_EQ_INT(mw_fw_version_num("1.2.3.4"), 0);
    CHECK_EQ_INT(mw_fw_version_num("1..3"), 0);
    CHECK_EQ_INT(mw_fw_version_num("v1.2.3"), 0);
    CHECK_EQ_INT(mw_fw_version_num("0.0.0"), 0);
    CHECK_EQ_INT(mw_fw_version_num(""), 0);
    mw_fw_info_t i;
    memset(&i, 0, sizeof i);
    strcpy(i.version, "0.4.0"); strcpy(i.board, "B");
    mw_fw_info_seal(&i);
    CHECK(mw_fw_info_valid(&i));
    i.end ^= 1;
    CHECK(!mw_fw_info_valid(&i));
    i.end ^= 1;
    memset(i.board, 'x', sizeof i.board);              // not terminated
    CHECK(!mw_fw_info_valid(&i));
    strcpy(i.board, "B");
    i.info_ver = 2;
    CHECK(!mw_fw_info_valid(&i));
    // This file (and so the firmware) never holds the magic itself.
    uint8_t m[16];
    for (int k = 0; k < 16; k++) m[k] = (uint8_t)~mw_fw_info_magic_inv[k];
    CHECK(memcmp(m, "CPFWINFO", 8) == 0);
}

MW_TEST(test_hex_groups)
{
    const uint8_t d[4] = { 0xAB, 0x12, 0xCD, 0x34 };
    char s[16];
    mw_fw_hex_groups(d, 4, s, sizeof s);
    CHECK_EQ_STR(s, "AB12 CD34");
    char full[80];
    mw_fw_hex_groups(fwv_good_sha, 32, full, sizeof full);
    CHECK_EQ_INT((int)strlen(full), 64 + 15);
    mw_fw_hex_groups(d, 4, s, 6);                      // cut, still terminated
    CHECK_EQ_STR(s, "AB12");
}

// ---- the file into the slot, in RAM ----------------------------------------------
typedef struct {
    const uint8_t* file; size_t len, at;
    const uint8_t* file2;            // what a second read of the card gives
    int    reads;                    // rewinds so far
    uint8_t* slot; size_t slot_len, wpos;
    int    began, finished, aborted;
    long   flip_at;                  // a bit that changes on its way to the slot
    long   fail_write_at, fail_read_at;
    int    last_pct;
} ram_io_t;

static mw_err_t r_rewind(void* c) { ram_io_t* r = (ram_io_t*)c; r->at = 0; r->reads++; return MW_OK; }
static mw_err_t r_read(void* c, uint8_t* b, size_t cap, size_t* got)
{
    ram_io_t* r = (ram_io_t*)c;
    const uint8_t* f = (r->reads > 1 && r->file2) ? r->file2 : r->file;
    if (r->fail_read_at >= 0 && r->at >= (size_t)r->fail_read_at) return MW_ERR_IO;
    size_t n = r->len - r->at < cap ? r->len - r->at : cap;
    if (n > 1000) n = 1000;                       // short reads, as a card may give
    memcpy(b, f + r->at, n); r->at += n; *got = n;
    return MW_OK;
}
static mw_err_t r_begin(void* c, size_t len) { ram_io_t* r = (ram_io_t*)c; r->began++; r->wpos = 0; return len <= r->slot_len ? MW_OK : MW_ERR_RANGE; }
static mw_err_t r_write(void* c, const uint8_t* b, size_t len)
{
    ram_io_t* r = (ram_io_t*)c;
    if (r->fail_write_at >= 0 && r->wpos + len > (size_t)r->fail_write_at) return MW_ERR_IO;
    memcpy(r->slot + r->wpos, b, len);
    if (r->flip_at >= 0 && (size_t)r->flip_at >= r->wpos && (size_t)r->flip_at < r->wpos + len)
        r->slot[r->flip_at] ^= 0x10;
    r->wpos += len;
    return MW_OK;
}
static mw_err_t r_finish(void* c) { ((ram_io_t*)c)->finished++; return MW_OK; }
static mw_err_t r_dread(void* c, size_t off, uint8_t* b, size_t len)
{ ram_io_t* r = (ram_io_t*)c; memcpy(b, r->slot + off, len); return MW_OK; }
static void r_abort(void* c) { ((ram_io_t*)c)->aborted++; }
static void r_prog(void* c, int p) { ram_io_t* r = (ram_io_t*)c; CHECK(p >= r->last_pct || p <= 60); r->last_pct = p; }

static mw_fw_io_t ram_io(ram_io_t* r, const uint8_t* f, size_t len)
{
    memset(r, 0, sizeof *r);
    r->file = f; r->len = len;
    r->slot_len = 0x10000; r->slot = (uint8_t*)calloc(1, r->slot_len);
    r->flip_at = r->fail_write_at = r->fail_read_at = -1;
    const mw_fw_io_t io = { r, r_rewind, r_read, r_begin, r_write, r_finish, r_dread, r_abort, r_prog };
    return io;
}

MW_TEST(test_install_good)
{
    size_t len;
    uint8_t* d = fwv_contents(FWV_GOOD_SECTORS, OFF_GOOD, 1, fwv_good_sig, &len);
    const mw_fw_self_t s = self_with(1);
    ram_io_t r;
    const mw_fw_io_t io = ram_io(&r, d, len);
    mw_fw_result_t a, b;
    CHECK_EQ_INT(mw_fw_check_file(&io, len, &s, false, &a), MW_OK);
    CHECK_EQ_INT(a.why, MW_FW_OK);
    CHECK_EQ_INT(r.began, 0);                     // nothing written by the check
    CHECK_EQ_INT(r.last_pct, 100);
    CHECK_EQ_INT(mw_fw_install(&io, len, &s, false, a.file_sha, &b), MW_OK);
    CHECK_EQ_INT(b.why, MW_FW_OK);
    CHECK_EQ_INT(r.finished, 1);
    CHECK_EQ_INT(r.aborted, 0);
    CHECK_EQ_MEM(r.slot, d, len);                 // the whole file, signature sector too
    CHECK_EQ_STR(b.info.version, "0.4.0");
    free(r.slot); free(d);
}

MW_TEST(test_check_refuses_without_reading_it_all)
{
    size_t len;
    uint8_t* d = fwv_contents(FWV_GOOD_SECTORS, OFF_GOOD, 1, fwv_good_sig, &len);
    mw_fw_self_t s = self_with(1);
    ram_io_t r;
    mw_fw_io_t io = ram_io(&r, d, len);
    mw_fw_result_t a;
    d[0] = 0x00;                                   // not an image: only the start is read
    CHECK_EQ_INT(mw_fw_check_file(&io, len, &s, false, &a), MW_OK);
    CHECK_EQ_INT(a.why, MW_FW_NOT_IMAGE);
    CHECK(r.at <= 1000);
    d[0] = 0xE9;
    s.nkeys = 0;
    CHECK_EQ_INT(mw_fw_check_file(&io, len, &s, false, &a), MW_OK);
    CHECK_EQ_INT(a.why, MW_FW_NO_KEY);
    s.nkeys = 1;
    r.fail_read_at = 5000;                         // the card fails half way
    CHECK_EQ_INT(mw_fw_check_file(&io, len, &s, false, &a), MW_ERR_IO);
    free(r.slot); free(d);
}

MW_TEST(test_install_finds_every_fault)
{
    size_t len;
    uint8_t* d = fwv_contents(FWV_GOOD_SECTORS, OFF_GOOD, 1, fwv_good_sig, &len);
    uint8_t* d2 = (uint8_t*)malloc(len);
    const mw_fw_self_t s = self_with(2);
    ram_io_t r;
    mw_fw_result_t a, b;
    mw_fw_io_t io = ram_io(&r, d, len);
    CHECK_EQ_INT(mw_fw_check_file(&io, len, &s, false, &a), MW_OK);
    CHECK_EQ_INT(a.why, MW_FW_OK);
    free(r.slot);

    // A bit changes on the way into the flash: the read-back finds it.
    io = ram_io(&r, d, len);
    r.flip_at = 0x2345;
    CHECK_EQ_INT(mw_fw_install(&io, len, &s, false, a.file_sha, &b), MW_ERR_CHECKSUM);
    CHECK_EQ_INT(r.aborted, 1);
    CHECK_EQ_INT(r.finished, 1);
    free(r.slot);

    // The card holds another (also well signed) file at the second read.
    uint8_t* o = fwv_contents(FWV_OTHER_KEY_SECTORS, OFF_GOOD, 1, fwv_other_key_sig, &len);
    memcpy(d2, o, len); free(o);
    io = ram_io(&r, d, len);
    r.file2 = d2; r.reads = 1;
    CHECK_EQ_INT(mw_fw_install(&io, len, &s, false, a.file_sha, &b), MW_ERR_CHECKSUM);
    CHECK_EQ_INT(r.aborted, 1);
    CHECK_EQ_INT(r.finished, 0);                   // never made a finished slot
    free(r.slot);

    // A write fails; the card fails.
    io = ram_io(&r, d, len);
    r.fail_write_at = 8192;
    CHECK_EQ_INT(mw_fw_install(&io, len, &s, false, a.file_sha, &b), MW_ERR_IO);
    CHECK_EQ_INT(r.aborted, 1);
    free(r.slot);
    io = ram_io(&r, d, len);
    r.fail_read_at = 9000;
    CHECK_EQ_INT(mw_fw_install(&io, len, &s, false, a.file_sha, &b), MW_ERR_IO);
    CHECK_EQ_INT(r.aborted, 1);
    free(r.slot);

    // The slot is too small.
    io = ram_io(&r, d, len);
    r.slot_len = len - 1;
    CHECK_EQ_INT(mw_fw_install(&io, len, &s, false, a.file_sha, &b), MW_ERR_RANGE);
    CHECK_EQ_INT(r.aborted, 1);
    free(r.slot);
    free(d); free(d2);
}

int main(void)
{
    printf("== test_fw_update ==\n");
    RUN_TEST(test_good_image_in_any_pieces);
    RUN_TEST(test_any_changed_byte_is_refused);
    RUN_TEST(test_other_key_and_several_signatures);
    RUN_TEST(test_info_must_be_there_once);
    RUN_TEST(test_not_an_image);
    RUN_TEST(test_admission_rules);
    RUN_TEST(test_info_and_version_parsing);
    RUN_TEST(test_hex_groups);
    RUN_TEST(test_install_good);
    RUN_TEST(test_check_refuses_without_reading_it_all);
    RUN_TEST(test_install_finds_every_fault);
    return mw_test_summary();
}
