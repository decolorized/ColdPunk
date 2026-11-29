// 2026-11-28: a PIN in place of the passphrase - the PIN record of every
// wallet (directory version 4), the wrong-PIN count and "forget".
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

#define STORE_DIR "./.mw_test_pp_pin"

static const uint8_t USER_KEY[32] = { 9, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                                      12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                                      23, 24, 25, 26, 27, 28 };

static uint8_t g_seed[32];
static mw_account_keys_t g_pp;

static void fresh_store(void)
{
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);
    CHECK_EQ_INT(mw_secure_user_key_set(USER_KEY), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_fstore_init(), MW_OK);
}

// A wallet with the passphrase "correct horse" and one without.
static void two_wallets(uint32_t* with_pp, uint32_t* plain)
{
    uint8_t seed2[32];
    for (int i = 0; i < 32; ++i) g_seed[i] = (uint8_t)(0x40 + i);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, g_seed, 32, "correct horse", &g_pp),
                 MW_OK);
    CHECK_EQ_INT(mw_wallet_create_pp("pp", MW_SEED_MONERO_LEGACY, g_seed, 32, 0,
                                     "correct horse", &g_pp, with_pp), MW_OK);
    memset(seed2, 0x31, sizeof seed2);
    CHECK_EQ_INT(mw_wallet_create_pp("plain", MW_SEED_MONERO_LEGACY, seed2, 32, 0, "", NULL,
                                     plain), MW_OK);
}

MW_TEST(test_pin_rules)
{
    CHECK(!mw_pin_valid(NULL));
    CHECK(!mw_pin_valid(""));
    CHECK(!mw_pin_valid("123"));
    CHECK(mw_pin_valid("1234"));
    CHECK(mw_pin_valid("0000000000000000"));            // 16
    CHECK(!mw_pin_valid("00000000000000000"));          // 17
    CHECK(!mw_pin_valid("12a4"));
    CHECK(!mw_pin_valid("12 34"));
    CHECK(!mw_pin_valid("-1234"));
}

MW_TEST(test_pin_opens_passphrase_wallet)
{
    uint32_t id = 0, id2 = 0;
    mw_account_keys_t k;
    uint8_t left = 0;
    fresh_store();
    two_wallets(&id, &id2);

    // Every wallet has a PIN record of the same look from the start.
    {
        const wallet_entry_t* a = mw_wallet_get(id);
        const wallet_entry_t* b = mw_wallet_get(id2);
        static const uint8_t z[MW_PIN_REC_LEN - 4] = {0};
        CHECK(a && b);
        CHECK_EQ_INT(a->pin_rec[0], 1);
        CHECK_EQ_INT(b->pin_rec[0], 1);
        CHECK(memcmp(a->pin_rec + 4, z, sizeof z) != 0);
        CHECK(memcmp(b->pin_rec + 4, z, sizeof z) != 0);
    }
    // No PIN yet: a wrong PIN (counted).
    CHECK_EQ_INT(mw_wallet_open_pin(id, "4711", &k, &left), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, MW_PIN_TRIES - 1);

    CHECK_EQ_INT(mw_wallet_pin_set(id, "123", &g_pp), MW_ERR_INVALID_ARG);
    CHECK_EQ_INT(mw_wallet_pin_set(id, "4711", &g_pp), MW_OK);
    CHECK_EQ_INT(mw_wallet_get(id)->pin_rec[1], 0);     // a new PIN: count 0
    memset(&k, 0, sizeof k);
    CHECK_EQ_INT(mw_wallet_open_pin(id, "4711", &k, &left), MW_OK);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    CHECK_EQ_MEM(k.sec.spend.b, g_pp.sec.spend.b, 32);
    CHECK_EQ_MEM(k.sec.view.b, g_pp.sec.view.b, 32);
    CHECK_EQ_MEM(k.pub.view.b, g_pp.pub.view.b, 32);
    CHECK_EQ_INT(mw_wallet_get(id)->pin_rec[1], 0);
    // The passphrase keeps working.
    CHECK_EQ_INT(mw_wallet_open_pp(id, "correct horse", &k), MW_OK);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    // The PIN of one wallet does not open another one.
    CHECK_EQ_INT(mw_wallet_open_pin(id2, "4711", &k, &left), MW_ERR_DECRYPT);
    {
        static const uint8_t zero[sizeof k] = {0};
        CHECK_EQ_MEM(&k, zero, sizeof k);
    }
    // It survives a reload of the directory (a lock, a restart).
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_wallet_open_pin(id, "4711", &k, &left), MW_OK);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    mw_memzero(&k, sizeof k);
}

MW_TEST(test_three_wrong_pins_erase)
{
    uint32_t id = 0, id2 = 0;
    mw_account_keys_t k;
    uint8_t left = 0;
    fresh_store();
    two_wallets(&id, &id2);
    CHECK_EQ_INT(mw_wallet_pin_set(id, "20262026", &g_pp), MW_OK);

    CHECK_EQ_INT(mw_wallet_open_pin(id, "11111111", &k, &left), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, 2);
    // A right PIN in between resets the count.
    CHECK_EQ_INT(mw_wallet_open_pin(id, "20262026", &k, &left), MW_OK);
    CHECK_EQ_INT(mw_wallet_get(id)->pin_rec[1], 0);
    CHECK_EQ_INT(mw_wallet_open_pin(id, "11111111", &k, &left), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, 2);
    // Not a PIN at all: counted too, nothing derived.
    CHECK_EQ_INT(mw_wallet_open_pin(id, "12", &k, &left), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, 1);
    // The count is kept in the directory (a restart does not reset it).
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_wallet_get(id)->pin_rec[1], 2);
    CHECK_EQ_INT(mw_wallet_open_pin(id, "33333333", &k, &left), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, 0);
    // Gone: the right PIN no longer opens, the passphrase does.
    CHECK_EQ_INT(mw_wallet_open_pin(id, "20262026", &k, &left), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_wallet_open_pp(id, "correct horse", &k), MW_OK);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    // A new PIN can be set.
    CHECK_EQ_INT(mw_wallet_pin_set(id, "5678", &k), MW_OK);
    CHECK_EQ_INT(mw_wallet_open_pin(id, "5678", &k, &left), MW_OK);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    // A wallet without a PIN counts and erases in the same way.
    for (int i = 0; i < MW_PIN_TRIES; i++)
        CHECK_EQ_INT(mw_wallet_open_pin(id2, "5555", &k, &left), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, 0);
    CHECK_EQ_INT(mw_wallet_get(id2)->pin_rec[0], 1);
    CHECK_EQ_INT(mw_wallet_get(id2)->pin_rec[1], 0);
    mw_memzero(&k, sizeof k);
}

MW_TEST(test_forget_and_delete)
{
    uint32_t id = 0, id2 = 0;
    mw_account_keys_t k;
    fresh_store();
    two_wallets(&id, &id2);
    CHECK_EQ_INT(mw_wallet_pin_set(id, "987654", &g_pp), MW_OK);
    uint8_t before[MW_PIN_REC_LEN];
    memcpy(before, mw_wallet_get(id)->pin_rec, sizeof before);
    CHECK_EQ_INT(mw_wallet_pin_forget(id), MW_OK);
    CHECK(memcmp(before, mw_wallet_get(id)->pin_rec, sizeof before) != 0);
    CHECK_EQ_INT(mw_wallet_get(id)->pin_rec[0], 1);
    CHECK_EQ_INT(mw_wallet_open_pin(id, "987654", &k, NULL), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_wallet_open_pp(id, "correct horse", &k), MW_OK);
    // A view-only key set cannot be given a PIN.
    k.view_only = true;
    CHECK_EQ_INT(mw_wallet_pin_set(id, "1234", &k), MW_ERR_INVALID_ARG);
    CHECK_EQ_INT(mw_wallet_delete(id), MW_OK);
    CHECK_EQ_INT(mw_wallet_open_pin(id, "987654", &k, NULL), MW_ERR_INVALID_ARG);
    mw_memzero(&k, sizeof k);
}

// One entry: the PIN or the passphrase, whichever it is.
MW_TEST(test_one_entry_pin_or_passphrase)
{
    uint32_t id = 0, id2 = 0, idd = 0;
    mw_account_keys_t k, pk;
    uint8_t left = 0, seed[32];
    bool by_pin = true;
    fresh_store();
    two_wallets(&id, &id2);
    CHECK_EQ_INT(mw_wallet_pin_set(id, "4711", &g_pp), MW_OK);
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "4711", &k, &left, &by_pin), MW_OK);
    CHECK(by_pin);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "correct horse", &k, &left, &by_pin), MW_OK);
    CHECK(!by_pin);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    // Text is not counted, a wrong PIN is.
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "wrong horse", &k, &left, &by_pin), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, MW_PIN_TRIES);
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "1111", &k, &left, &by_pin), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, MW_PIN_TRIES - 1);
    // The passphrase resets the count.
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "correct horse", &k, &left, &by_pin), MW_OK);
    CHECK_EQ_INT(mw_wallet_get(id)->pin_rec[1], 0);
    for (int i = 0; i < MW_PIN_TRIES; i++)
        CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "2222", &k, &left, &by_pin), MW_ERR_DECRYPT);
    CHECK_EQ_INT(left, 0);
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "4711", &k, &left, &by_pin), MW_ERR_DECRYPT);

    // A passphrase of digits opens, and does not count, also with a PIN set.
    memset(seed, 0x52, sizeof seed);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "24681357", &pk), MW_OK);
    CHECK_EQ_INT(mw_wallet_create_pp("digits", MW_SEED_MONERO_LEGACY, seed, 32, 0, "24681357",
                                     &pk, &idd), MW_OK);
    CHECK_EQ_INT(mw_wallet_pin_set(idd, "9999", &pk), MW_OK);
    for (int i = 0; i < MW_PIN_TRIES + 1; i++) {
        CHECK_EQ_INT(mw_wallet_open_pp_or_pin(idd, "24681357", &k, &left, &by_pin), MW_OK);
        CHECK(!by_pin);
        CHECK_EQ_INT(left, MW_PIN_TRIES);
    }
    CHECK_EQ_MEM(k.pub.spend.b, pk.pub.spend.b, 32);
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(idd, "9999", &k, &left, &by_pin), MW_OK);
    CHECK(by_pin);
    mw_memzero(&k, sizeof k);
    mw_memzero(&pk, sizeof pk);
}

// Changing the PIN: set, opened with it, set a new one (also from the keys
// the PIN gave), the old one no longer opens.
MW_TEST(test_change_pin)
{
    uint32_t id = 0, id2 = 0;
    mw_account_keys_t k;
    uint8_t left = 0;
    bool by_pin = false;
    fresh_store();
    two_wallets(&id, &id2);
    CHECK_EQ_INT(mw_wallet_pin_set(id, "1234", &g_pp), MW_OK);
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "1234", &k, &left, &by_pin), MW_OK);
    CHECK(by_pin);
    CHECK(!k.view_only);
    CHECK_EQ_INT(mw_wallet_pin_set(id, "5678", &k), MW_OK);
    CHECK_EQ_INT(mw_wallet_pin_set(id, "5678", &k), MW_OK);      // the same again
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "1234", &k, &left, &by_pin), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_wallet_open_pp_or_pin(id, "5678", &k, &left, &by_pin), MW_OK);
    CHECK(by_pin);
    CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
    mw_memzero(&k, sizeof k);
}

mw_err_t mw_host_wallet_store_write_v3(bool padded);
mw_err_t mw_wallet_store_upgrade(void);

// A version 3 directory (0.3.5..0.3.6), as it is and padded to the current
// size: read, every wallet gets a PIN record, written as version 4.
MW_TEST(test_v3_directory_upgrade)
{
    for (int padded = 0; padded < 2; padded++) {
        uint32_t id = 0, id2 = 0;
        mw_account_keys_t k;
        fresh_store();
        two_wallets(&id, &id2);
        CHECK_EQ_INT(mw_host_wallet_store_write_v3(padded != 0), MW_OK);
        {
            const wallet_entry_t* a = mw_wallet_get(id);
            CHECK(a != NULL);
            if (a) CHECK_EQ_INT(a->pin_rec[0], 0);         // none in version 3
        }
        CHECK_EQ_INT(mw_wallet_open_pp(id, "correct horse", &k), MW_OK);
        CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
        CHECK_EQ_INT(mw_wallet_store_upgrade(), MW_OK);
        CHECK_EQ_INT(mw_wallet_get(id)->pin_rec[0], 1);
        CHECK_EQ_INT(mw_wallet_get(id2)->pin_rec[0], 1);
        // Written as version 4: reloaded with the records.
        uint8_t keep[MW_PIN_REC_LEN];
        memcpy(keep, mw_wallet_get(id2)->pin_rec, sizeof keep);
        mw_wallet_store_close();
        CHECK_EQ_MEM(mw_wallet_get(id2)->pin_rec, keep, sizeof keep);
        CHECK_EQ_INT(mw_wallet_pin_set(id, "2468", &k), MW_OK);
        CHECK_EQ_INT(mw_wallet_open_pin(id, "2468", &k, NULL), MW_OK);
        CHECK_EQ_MEM(k.pub.spend.b, g_pp.pub.spend.b, 32);
        mw_memzero(&k, sizeof k);
    }
}

int main(void)
{
    RUN_TEST(test_pin_rules);
    RUN_TEST(test_pin_opens_passphrase_wallet);
    RUN_TEST(test_three_wrong_pins_erase);
    RUN_TEST(test_forget_and_delete);
    RUN_TEST(test_one_entry_pin_or_passphrase);
    RUN_TEST(test_change_pin);
    RUN_TEST(test_v3_directory_upgrade);
    return mw_test_summary();
}
