// The Chrome extension carried by the device - see ext_pack.h.
// SPDX-License-Identifier: MIT
#include "ext_pack.h"

#include "../crypto/hash.h"
#include "../hal/psram_static.h"
#include "../transfer/xz.h"

#include <string.h>

#define IN_BUF   (16u * 1024u)

mw_err_t mw_ext_check(mw_ext_read_fn rd, void* rctx, uint32_t size, const uint8_t sha[32],
                      mw_ext_copy_fn copy, void* cctx, int stage, mw_ext_prog_fn prog)
{
    if (!rd || !sha || !size) return MW_ERR_INVALID_ARG;
    static uint8_t* buf;                                // kept, public bytes only
    if (!buf) buf = (uint8_t*)mw_psram_static(IN_BUF);
    mw_sha256_ctx h;
    mw_sha256_init(&h);
    mw_err_t e = MW_OK;
    uint32_t done = 0;
    for (;;) {
        size_t got = 0;
        e = rd(rctx, buf, IN_BUF, &got);
        if (e != MW_OK || !got) break;
        if (got > size - done) { e = MW_ERR_CHECKSUM; break; }
        mw_sha256_update(&h, buf, got);
        if (copy && (e = copy(cctx, buf, got)) != MW_OK) break;
        done += (uint32_t)got;
        if (prog) prog(stage, (int)((uint64_t)done * 1000u / size));
    }
    uint8_t d[32];
    mw_sha256_final(&h, d);
    if (e != MW_OK) return e;
    return done == size && memcmp(d, sha, 32) == 0 ? MW_OK : MW_ERR_CHECKSUM;
}

// ---- xz ------------------------------------------------------------------------
mw_err_t mw_ext_xz_open(mw_ext_xz_t* x, const uint8_t* in, size_t size)
{
    static bool ready;
    if (!ready) { xz_crc32_init(); ready = true; }
    memset(x, 0, sizeof *x);
    x->in = in;
    x->size = size;
    x->dec = xz_dec_init(XZ_DYNALLOC, MW_EXT_DICT_MAX);
    return x->dec ? MW_OK : MW_ERR_MEMORY;
}

mw_err_t mw_ext_xz_read(void* c, uint8_t* buf, size_t cap, size_t* got)
{
    mw_ext_xz_t* x = (mw_ext_xz_t*)c;
    struct xz_buf b = { x->in, x->pos, x->size, buf, 0, cap };
    *got = 0;
    while (!x->end && b.out_pos < cap) {
        // All of the input is there: a decoder that wants more has a cut one
        // (XZ_BUF_ERROR on the second try without progress).
        const enum xz_ret r = xz_dec_run(x->dec, &b);
        if (r == XZ_STREAM_END) {
            x->end = true;
            if (b.in_pos != x->size) return MW_ERR_CHECKSUM;     // something follows
        } else if (r == XZ_MEM_ERROR) {
            return MW_ERR_MEMORY;
        } else if (r != XZ_OK) {
            return MW_ERR_CHECKSUM;
        }
    }
    x->pos = b.in_pos;
    *got = b.out_pos;
    return MW_OK;
}

void mw_ext_xz_close(mw_ext_xz_t* x)
{
    xz_dec_end(x->dec);
    x->dec = NULL;
}

bool     mw_ext_known(void) { return MW_EXT_SIZE != 0; }
bool     mw_ext_embedded(void) { return MW_EXT_EMBED && mw_ext_known(); }
uint32_t mw_ext_write_size(void) { return mw_ext_embedded() ? MW_EXT_RAW_SIZE : MW_EXT_SIZE; }

#if defined(MW_HOST_BUILD)
// The site's emulator and the host tests have no card and no storage chip.
bool           mw_ext_can_store(void) { return true; }
mw_ext_state_t mw_ext_state(void) { return MW_EXT_NONE; }
mw_err_t       mw_ext_find(char* name, size_t cap) { (void)name; (void)cap; return MW_ERR_IO; }
mw_err_t       mw_ext_store(const char* n, mw_ext_prog_fn p) { (void)n; (void)p; return MW_ERR_NOT_SUPPORTED; }
mw_err_t       mw_ext_check_card(const char* n, mw_ext_prog_fn p) { (void)n; (void)p; return MW_ERR_NOT_SUPPORTED; }
mw_err_t       mw_ext_write_card(mw_ext_prog_fn p) { (void)p; return MW_ERR_NOT_SUPPORTED; }
mw_err_t       mw_ext_remove(void) { return MW_OK; }
bool           mw_ext_staged(void) { return false; }
mw_err_t       mw_ext_store_staged(mw_ext_prog_fn p) { (void)p; return MW_ERR_NOT_SUPPORTED; }
#endif
