// Device ID and authenticity challenge - see device_id.h.
// SPDX-License-Identifier: MIT
#include "device_id.h"
#include "secure_storage.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"

#include <string.h>

static const char HEXD[] = "0123456789ABCDEF";

static bool g_id_ok;
static char g_id[MW_DEVICE_ID_STR];

// SHA-256(out_tag || HMAC(eFuse, msg)). Refuses an unbound (public) key.
static mw_err_t hw_answer(const uint8_t* msg, size_t len, const char* out_tag,
                          uint8_t out[32]) {
    uint8_t mac[32];
    bool bound = false;
    mw_err_t e = mw_secure_hw_hmac(msg, len, mac, &bound);
    if (e == MW_OK && !bound) e = MW_ERR_NOT_SUPPORTED;
    if (e == MW_OK) {
        mw_sha256_ctx c;
        mw_sha256_init(&c);
        mw_sha256_update(&c, (const uint8_t*)out_tag, strlen(out_tag));
        mw_sha256_update(&c, mac, sizeof mac);
        mw_sha256_final(&c, out);
        mw_memzero(&c, sizeof c);
    }
    mw_memzero(mac, sizeof mac);
    return e;
}

mw_err_t mw_device_id(char out[MW_DEVICE_ID_STR]) {
    if (!out) return MW_ERR_INVALID_ARG;
    if (!g_id_ok) {
        static const uint8_t msg[] = { 'm','w','.','d','e','v','i','d','.','v','1', 0 };
        uint8_t h[32];
        mw_err_t e = hw_answer(msg, sizeof msg, "mw.devid.out", h);
        if (e != MW_OK) { out[0] = 0; return e; }
        int k = 0;
        for (int i = 0; i < 4; ++i) {
            if (i == 2) g_id[k++] = '-';
            g_id[k++] = HEXD[h[i] >> 4];
            g_id[k++] = HEXD[h[i] & 15];
        }
        g_id[k] = 0;
        g_id_ok = true;
        mw_memzero(h, sizeof h);
    }
    memcpy(out, g_id, MW_DEVICE_ID_STR);
    return MW_OK;
}

mw_err_t mw_device_challenge(const char* phrase, uint8_t raw[MW_DEVICE_CHAL_BYTES],
                             char text[MW_DEVICE_CHAL_STR]) {
    static const char TAG[] = "mw.devid.chal.v1";
    uint8_t msg[sizeof TAG - 1 + 1 + 32], h[32];
    if (!phrase) phrase = "";
    if (text) text[0] = 0;
    memcpy(msg, TAG, sizeof TAG - 1);
    msg[sizeof TAG - 1] = 0;
    mw_sha256((const uint8_t*)phrase, strlen(phrase), msg + sizeof TAG);
    mw_err_t e = hw_answer(msg, sizeof msg, "mw.devid.chal.out", h);
    mw_memzero(msg, sizeof msg);
    if (e != MW_OK) return e;
    if (raw) memcpy(raw, h, MW_DEVICE_CHAL_BYTES);
    if (text) {
        int k = 0;
        for (int i = 0; i < MW_DEVICE_CHAL_BYTES; ++i) {
            if (i && (i % 2) == 0) text[k++] = ' ';
            text[k++] = HEXD[h[i] >> 4];
            text[k++] = HEXD[h[i] & 15];
        }
        text[k] = 0;
    }
    mw_memzero(h, sizeof h);
    return MW_OK;
}
