// PAKE for the wireless links - see pake.h.
//
// SPDX-License-Identifier: MIT
#include "pake.h"
#include "hash.h"
#include "memzero.h"
#include "random.h"
#include "x25519.h"

#include <string.h>

static const char kDsi[] = "ColdPunk-PAKE-1";
static const char kIsk[] = "ColdPunk-PAKE-1 isk";

static void lv(mw_sha512_ctx* h, const void* p, size_t n) {
    uint8_t b = (uint8_t)(n > 255 ? 255 : n);
    mw_sha512_update(h, &b, 1);
    mw_sha512_update(h, (const uint8_t*)p, b);
}

void mw_pake_generator(uint8_t g[32], const char* code, const char* ci,
                       const uint8_t* sid, size_t sid_len) {
    mw_sha512_ctx h;
    uint8_t d[64];
    mw_sha512_init(&h);
    mw_sha512_update(&h, (const uint8_t*)kDsi, sizeof kDsi - 1);
    lv(&h, code, MW_PAKE_CODE_LEN);
    lv(&h, ci, strlen(ci));
    lv(&h, sid, sid_len);
    mw_sha512_final(&h, d);
    mw_x25519_map(g, d);                               // bit 255 of d[31] ignored
    mw_memzero(d, sizeof d);
    mw_memzero(&h, sizeof h);
}

bool mw_pake_share(uint8_t Y[32], const uint8_t y[32], const uint8_t g[32]) {
    mw_x25519(Y, y, g);
    return !mw_ct_is_zero(Y, 32);
}

bool mw_pake_isk(uint8_t isk[32], const uint8_t y[32], const uint8_t Y_peer[32],
                 const uint8_t Y_pc[32], const uint8_t Y_dev[32],
                 const uint8_t* sid, size_t sid_len) {
    uint8_t k[32], d[64];
    mw_x25519(k, y, Y_peer);
    const bool ok = !mw_ct_is_zero(k, 32);
    mw_sha512_ctx h;
    mw_sha512_init(&h);
    mw_sha512_update(&h, (const uint8_t*)kIsk, sizeof kIsk - 1);
    lv(&h, sid, sid_len);
    mw_sha512_update(&h, k, 32);
    mw_sha512_update(&h, Y_pc, 32);
    mw_sha512_update(&h, Y_dev, 32);
    mw_sha512_final(&h, d);
    memcpy(isk, d, 32);
    mw_memzero(k, sizeof k);
    mw_memzero(d, sizeof d);
    mw_memzero(&h, sizeof h);
    if (!ok) mw_memzero(isk, 32);
    return ok;
}

void mw_pake_random_code(char out[MW_PAKE_CODE_LEN + 1], void (*rnd)(void*, size_t)) {
    uint32_t v;
    do {                                               // 4 294 000 000 = 4294 * 10^6: no bias
        uint8_t b[4];
        if (rnd) rnd(b, 4); else mw_random_bytes(b, 4);
        v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
        mw_memzero(b, sizeof b);
    } while (v >= 4294000000u);
    v %= 1000000u;
    for (int i = MW_PAKE_CODE_LEN - 1; i >= 0; --i) { out[i] = (char)('0' + v % 10u); v /= 10u; }
    out[MW_PAKE_CODE_LEN] = 0;
}
