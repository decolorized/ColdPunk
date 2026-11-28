// 2026-11: an opened passphrase wallet remembered until the device locks
// (RAM only), forgotten by "Close Wallet", the lock and the wallet's deletion.
#include "test_framework.h"

#include "crypto/memzero.h"
#include "monero/keys.h"
#include "monero/mnemonic.h"
#include "wallet/file_store.h"
#include "wallet/secure_storage.h"
#include "wallet/wallet_store.h"

#include <string.h>

void mw_host_store_set_dir(const char* dir);
void mw_host_store_reset(void);

#define STORE_DIR "./.mw_test_pp_ram"

static const uint8_t USER_KEY[32] = { 9, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                                      12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                                      23, 24, 25, 26, 27, 28 };

MW_TEST(test_pp_remembered_until_lock)
{
    uint8_t seed[32];
    uint32_t id = 0, id2 = 0;
    mw_account_keys_t pp, k;
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);
    CHECK_EQ_INT(mw_secure_user_key_set(USER_KEY), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_fstore_init(), MW_OK);
    for (int i = 0; i < 32; ++i) seed[i] = (uint8_t)(0x40 + i);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "correct horse", &pp), MW_OK);
    CHECK_EQ_INT(mw_wallet_create_pp("pp", MW_SEED_MONERO_LEGACY, seed, 32, 0, "correct horse",
                                     &pp, &id), MW_OK);
    memset(seed, 0x31, sizeof seed);
    CHECK_EQ_INT(mw_wallet_create_pp("plain", MW_SEED_MONERO_LEGACY, seed, 32, 0, "", NULL,
                                     &id2), MW_OK);

    CHECK(!mw_wallet_pp_ram_get(id, &k));
    CHECK_EQ_INT(mw_wallet_open_pp(id, "correct horse", &k), MW_OK);
    CHECK_EQ_INT(mw_wallet_pp_ram_set(id, &k), MW_OK);
    memset(&k, 0, sizeof k);
    CHECK(mw_wallet_pp_ram_get(id, &k));
    CHECK_EQ_MEM(k.pub.spend.b, pp.pub.spend.b, 32);
    CHECK_EQ_MEM(k.sec.view.b, pp.sec.view.b, 32);
    CHECK_EQ_MEM(k.pub.view.b, pp.pub.view.b, 32);
    CHECK(!mw_wallet_pp_ram_get(id2, &k));
    // "Close Wallet".
    mw_wallet_pp_ram_forget(id);
    CHECK(!mw_wallet_pp_ram_get(id, &k));
    // The lock (the store is closed).
    CHECK_EQ_INT(mw_wallet_pp_ram_set(id, &pp), MW_OK);
    mw_wallet_store_close();
    CHECK(!mw_wallet_pp_ram_get(id, &k));
    // The wallet's deletion.
    CHECK_EQ_INT(mw_wallet_pp_ram_set(id, &pp), MW_OK);
    CHECK_EQ_INT(mw_wallet_delete(id), MW_OK);
    CHECK(!mw_wallet_pp_ram_get(id, &k));
    // More wallets than slots: the oldest goes, the newest stay.
    for (uint32_t i = 1; i <= MW_PP_RAM_SLOTS + 1; i++)
        CHECK_EQ_INT(mw_wallet_pp_ram_set(100 + i, &pp), MW_OK);
    CHECK(!mw_wallet_pp_ram_get(101, &k));
    CHECK(mw_wallet_pp_ram_get(100 + MW_PP_RAM_SLOTS + 1, &k));
    mw_wallet_pp_ram_forget(0);
    CHECK(!mw_wallet_pp_ram_get(102, &k));
    mw_memzero(&k, sizeof k);
    mw_memzero(&pp, sizeof pp);
}

int main(void)
{
    RUN_TEST(test_pp_remembered_until_lock);
    return mw_test_summary();
}
