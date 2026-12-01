// Device ID and authenticity challenge (device_id.h, 0.3.21).
// SPDX-License-Identifier: MIT

#include "test_framework.h"

#include "crypto/hash.h"
#include "wallet/device_id.h"
#include "wallet/secure_storage.h"

#include <string.h>

void mw_host_store_set_dir(const char* dir);
void mw_host_store_reset(void);

#define STORE_DIR "./.mw_test_devid_store"

static bool hexgroups(const char* s, int groups, char sep) {
    for (int g = 0; g < groups; ++g) {
        for (int i = 0; i < 4; ++i, ++s)
            if (!((*s >= '0' && *s <= '9') || (*s >= 'A' && *s <= 'F'))) return false;
        if (g + 1 < groups) { if (*s != sep) return false; ++s; }
    }
    return *s == 0;
}

MW_TEST(test_no_id_without_efuse_key)
{
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    char id[MW_DEVICE_ID_STR];
    char txt[MW_DEVICE_CHAL_STR];
    // Not provisioned: the public fallback key must not give an "ID".
    CHECK_EQ_INT(mw_device_id(id), MW_ERR_NOT_SUPPORTED);
    CHECK_EQ_INT(mw_device_challenge("x", NULL, txt), MW_ERR_NOT_SUPPORTED);
    CHECK_EQ_INT(txt[0], 0);
}

MW_TEST(test_id_and_challenge)
{
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);

    char id[MW_DEVICE_ID_STR], id2[MW_DEVICE_ID_STR];
    CHECK_EQ_INT(mw_device_id(id), MW_OK);
    CHECK(hexgroups(id, 2, '-'));
    CHECK_EQ_INT(mw_device_id(id2), MW_OK);
    CHECK(strcmp(id, id2) == 0);

    char a[MW_DEVICE_CHAL_STR], b[MW_DEVICE_CHAL_STR], c[MW_DEVICE_CHAL_STR];
    uint8_t ra[MW_DEVICE_CHAL_BYTES];
    CHECK_EQ_INT(mw_device_challenge("hello", ra, a), MW_OK);
    CHECK(hexgroups(a, 8, ' '));
    CHECK_EQ_INT(mw_device_challenge("hello", NULL, b), MW_OK);
    CHECK(strcmp(a, b) == 0);                       // stable
    CHECK_EQ_INT(mw_device_challenge("hellp", NULL, c), MW_OK);
    CHECK(strcmp(a, c) != 0);                       // phrase matters
    CHECK_EQ_INT(mw_device_challenge("", NULL, c), MW_OK);   // empty is fine
    CHECK_EQ_INT(mw_device_challenge(NULL, NULL, b), MW_OK);
    CHECK(strcmp(b, c) == 0);

    // The answer is not the raw eFuse HMAC of anything the caller chose:
    // not of the phrase, nor of the tagged message.
    uint8_t mac[32], msg[17 + 32];
    bool bound = false;
    CHECK_EQ_INT(mw_secure_hw_hmac((const uint8_t*)"hello", 5, mac, &bound), MW_OK);
    CHECK(bound);
    CHECK(memcmp(mac, ra, sizeof ra) != 0);
    memcpy(msg, "mw.devid.chal.v1", 16);
    msg[16] = 0;
    mw_sha256((const uint8_t*)"hello", 5, msg + 17);
    CHECK_EQ_INT(mw_secure_hw_hmac(msg, sizeof msg, mac, &bound), MW_OK);
    CHECK(memcmp(mac, ra, sizeof ra) != 0);
    // ... but SHA-256("mw.devid.chal.out" || that HMAC).
    {
        mw_sha256_ctx x;
        uint8_t h[32];
        mw_sha256_init(&x);
        mw_sha256_update(&x, (const uint8_t*)"mw.devid.chal.out", 17);
        mw_sha256_update(&x, mac, 32);
        mw_sha256_final(&x, h);
        CHECK(memcmp(h, ra, sizeof ra) == 0);
    }
}

int main(void)
{
    RUN_TEST(test_no_id_without_efuse_key);
    RUN_TEST(test_id_and_challenge);
    mw_host_store_reset();
    return mw_test_summary();
}
