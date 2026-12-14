// Paired PCs, sealed file (see pairs.h).
//
//   file      = iv[12] | tag[16] | AES-256-GCM(key, iv, aad "mw.pairs.v1", plain)
//   plain     = "MWPR" | 1 | n | 0 | 0 | dev_priv[32] | n x (pc_pub[32] | len | name[32])
//   key       = mw_secure_hw_hmac("mw.pairs.key.v1")
//
// SPDX-License-Identifier: MIT
#include "pairs.h"

#include <string.h>

#include "file_store.h"
#include "secure_storage.h"
#include "../crypto/aes_gcm.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"
#include "../crypto/x25519.h"

#define PR_IV   12
#define PR_TAG  16
#define PR_HEAD 40
#define PR_ENT  65
#define PR_AAD  "mw.pairs.v1"
#define PR_MAX  (PR_HEAD + MW_PAIR_MAX * PR_ENT)

static mw_err_t pr_key(uint8_t key[32]) {
    bool bound = false;
    return mw_secure_hw_hmac((const uint8_t*)"mw.pairs.key.v1", 15, key, &bound);
}

mw_err_t mw_pairs_load(mw_pair_table_t* t) {
    memset(t, 0, sizeof *t);
    size_t flen = 0, got = 0;
    if (mw_fstore_size(MW_PAIRS_NAME, &flen) != MW_OK || flen == 0) return MW_OK;
    if (flen < PR_IV + PR_TAG + PR_HEAD || flen > PR_IV + PR_TAG + PR_MAX) return MW_ERR_FORMAT;
    uint8_t f[PR_IV + PR_TAG + PR_MAX], p[PR_MAX], key[32];
    const size_t plen = flen - PR_IV - PR_TAG;
    mw_err_t e = mw_fstore_read(MW_PAIRS_NAME, f, sizeof f, &got);
    if (e == MW_OK && got != flen) e = MW_ERR_FORMAT;
    if (e == MW_OK) e = pr_key(key);
    if (e == MW_OK && mw_aes256_gcm_decrypt(key, f, PR_IV, (const uint8_t*)PR_AAD, sizeof PR_AAD - 1,
                                            f + PR_IV + PR_TAG, plen, f + PR_IV, p) != MW_AES_GCM_OK)
        e = MW_ERR_DECRYPT;
    mw_memzero(key, sizeof key);
    if (e == MW_OK && (memcmp(p, "MWPR", 4) != 0 || p[4] != 1 || p[5] > MW_PAIR_MAX ||
                       plen != PR_HEAD + (size_t)p[5] * PR_ENT))
        e = MW_ERR_FORMAT;
    if (e == MW_OK) {
        memcpy(t->dev_priv, p + 8, 32);
        mw_x25519_base(t->dev_pub, t->dev_priv);
        t->have_key = true;
        for (unsigned i = 0; i < p[5]; ++i) {
            const uint8_t* q = p + PR_HEAD + i * PR_ENT;
            unsigned nl = q[32] > MW_PAIR_NAME_MAX ? MW_PAIR_NAME_MAX : q[32];
            if (!mw_pair_add(t, q, q + 33, nl)) { e = MW_ERR_FORMAT; break; }
        }
    }
    mw_memzero(p, sizeof p);
    mw_memzero(f, sizeof f);
    if (e != MW_OK) mw_memzero(t, sizeof *t);
    return e;
}

mw_err_t mw_pairs_save(const mw_pair_table_t* t) {
    if (!t->have_key || t->n <= 0) {
        return mw_fstore_remove(MW_PAIRS_NAME);         // MW_OK when there is none
    }
    if (t->n > MW_PAIR_MAX) return MW_ERR_RANGE;
    uint8_t p[PR_MAX], f[PR_IV + PR_TAG + PR_MAX], key[32];
    memset(p, 0, sizeof p);
    memcpy(p, "MWPR", 4);
    p[4] = 1;
    p[5] = (uint8_t)t->n;
    memcpy(p + 8, t->dev_priv, 32);
    for (int i = 0; i < t->n; ++i) {
        uint8_t* q = p + PR_HEAD + i * PR_ENT;
        memcpy(q, t->pc[i].pc_pub, 32);
        size_t nl = strlen(t->pc[i].name);
        if (nl > MW_PAIR_NAME_MAX) nl = MW_PAIR_NAME_MAX;
        q[32] = (uint8_t)nl;
        memcpy(q + 33, t->pc[i].name, nl);
    }
    const size_t plen = PR_HEAD + (size_t)t->n * PR_ENT;
    mw_err_t e = pr_key(key);
    if (e == MW_OK) {
        mw_random_bytes(f, PR_IV);
        if (mw_aes256_gcm_encrypt(key, f, PR_IV, (const uint8_t*)PR_AAD, sizeof PR_AAD - 1,
                                  p, plen, f + PR_IV + PR_TAG, f + PR_IV) != MW_AES_GCM_OK)
            e = MW_ERR_FORMAT;
    }
    if (e == MW_OK) e = mw_fstore_write(MW_PAIRS_NAME, f, PR_IV + PR_TAG + plen);
    mw_memzero(key, sizeof key);
    mw_memzero(p, sizeof p);
    mw_memzero(f, sizeof f);
    return e;
}
