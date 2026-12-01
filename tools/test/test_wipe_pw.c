// Wipe password (device_auth.h, 0.3.21).
// SPDX-License-Identifier: MIT

#include "test_framework.h"

#include "crypto/memzero.h"
#include "wallet/device_auth.h"
#include "wallet/secure_storage.h"
#include "wallet/wallet_store.h"
#include "hal/hal.h"
#include "config/app_config.h"

#include <string.h>

void mw_host_store_set_dir(const char* dir);
void mw_host_store_reset(void);
void mw_settings_test_set_display(int has_touch, int width, int height);
void mw_host_advance_ms(uint32_t ms);
mw_err_t mw_store_blob_read(const char* key, void* out, size_t cap, size_t* len_out);

#define STORE_DIR "./.mw_test_wipepw_store"
#define PW   "owner-password-1"
#define PW2  "second-account-2"
#define WIPE "wipe-everything-9"

static int g_duress, g_wiped;
static void duress_hook(void) { g_duress++; }
static void wipe_hook(void)   { g_wiped++; }

static void fresh(void)
{
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    mw_settings_test_set_display(1, 240, 320);
    mw_secure_user_key_clear();
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_erase(), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
    g_duress = g_wiped = 0;
    mw_device_auth_set_duress_hook(duress_hook);
    mw_device_auth_set_wipe_hook(wipe_hook);
    CHECK_EQ_INT(mw_device_auth_set(PW), MW_OK);
}

static void relogin(const char* pw)
{
    mw_device_auth_forget();
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_verify(pw), MW_OK);
}

static void tag_bytes(uint8_t out[16])
{
    uint8_t b[MW_DEVICE_AUTH_REC_LEN];
    size_t len = 0;
    memset(out, 0, 16);
    CHECK_EQ_INT(mw_store_blob_read("devauth", b, sizeof b, &len), MW_OK);
    CHECK_EQ_INT((int)len, MW_DEVICE_AUTH_REC_LEN);
    memcpy(out, b + 176, 16);
}

MW_TEST(test_wipe_pw_set_and_typed)
{
    fresh();
    uint8_t t0[16], t1[16];
    tag_bytes(t0);
    CHECK(!mw_ct_is_zero(t0, 16));                    // random filler from the start
    // Re-login rewrites the record: the filler stays the same.
    relogin(PW);
    tag_bytes(t1);
    CHECK(memcmp(t0, t1, 16) == 0);

    CHECK_EQ_INT(mw_device_auth_wipe_set("not-my-password", WIPE), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, "short"), MW_ERR_INVALID_ARG);
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, MW_RESET_PHRASE), MW_ERR_INVALID_ARG);
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, PW), MW_ERR_EXISTS);   // an account's
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, WIPE), MW_OK);
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, WIPE), MW_OK);        // again: fine
    tag_bytes(t1);
    CHECK(memcmp(t0, t1, 16) != 0);

    // The owner still logs in; a wrong password is still just wrong.
    relogin(PW);
    mw_device_auth_forget();
    const uint8_t f0 = mw_device_auth_failed_attempts();
    CHECK_EQ_INT(mw_device_auth_verify("something-else"), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_duress, 0);
    CHECK_EQ_INT(mw_device_auth_failed_attempts(), f0 + 1);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);

    // The wipe password runs the duress hook, never logs in.
    CHECK_EQ_INT(mw_device_auth_verify(WIPE), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_duress, 1);
    CHECK_EQ_INT(g_wiped, 0);
    CHECK(!mw_secure_user_key_present());

    // Without a duress hook the wipe hook runs.
    mw_device_auth_set_duress_hook(NULL);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    CHECK_EQ_INT(mw_device_auth_verify(WIPE), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_wiped, 1);
    mw_device_auth_set_duress_hook(duress_hook);
}

MW_TEST(test_wipe_pw_never_an_account)
{
    fresh();
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, WIPE), MW_OK);
    // Neither a new account nor a changed password may take it.
    CHECK_EQ_INT(mw_device_auth_add_user(WIPE, "B"), MW_ERR_EXISTS);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    CHECK_EQ_INT(mw_device_auth_change(PW, WIPE), MW_ERR_EXISTS);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    CHECK_EQ_INT(mw_device_auth_add_user(PW2, "B"), MW_OK);
    // ... and the wipe password may not become an existing account's.
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, PW2), MW_ERR_EXISTS);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);

    // Any account may set it (one per device), after its own password.
    relogin(PW2);
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, "other-wipe-pass"), MW_ERR_DECRYPT);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW2, "other-wipe-pass"), MW_OK);
    mw_device_auth_forget();
    CHECK_EQ_INT(mw_device_auth_verify(WIPE), MW_ERR_DECRYPT);       // replaced
    CHECK_EQ_INT(g_duress, 0);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    CHECK_EQ_INT(mw_device_auth_verify("other-wipe-pass"), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_duress, 1);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    relogin(PW2);
}

MW_TEST(test_wipe_pw_clear_and_change)
{
    fresh();
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, WIPE), MW_OK);
    // A password change keeps the record's parameters: still recognised.
    CHECK_EQ_INT(mw_device_auth_change(PW, PW2), MW_OK);
    mw_device_auth_forget();
    CHECK_EQ_INT(mw_device_auth_verify(WIPE), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_duress, 1);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    relogin(PW2);
    CHECK_EQ_INT(mw_device_auth_wipe_clear("wrong-password"), MW_ERR_DECRYPT);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    CHECK_EQ_INT(mw_device_auth_wipe_clear(PW2), MW_OK);
    mw_device_auth_forget();
    CHECK_EQ_INT(mw_device_auth_verify(WIPE), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_duress, 1);                         // just wrong now
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    // Now free for an account.
    relogin(PW2);
    CHECK_EQ_INT(mw_device_auth_add_user(WIPE, "C"), MW_OK);
}

MW_TEST(test_wipe_pw_needs_login)
{
    fresh();
    mw_device_auth_forget();
    CHECK_EQ_INT(mw_device_auth_wipe_set(PW, WIPE), MW_ERR_NOT_SUPPORTED);
    CHECK_EQ_INT(mw_device_auth_wipe_clear(PW), MW_ERR_NOT_SUPPORTED);
}

MW_TEST(test_wipe_limit)
{
    fresh();
    CHECK_EQ_INT(mw_device_auth_wipe_limit(), MW_PW_WIPE_AT);
    CHECK_EQ_INT(mw_device_auth_set_wipe_limit(2), MW_ERR_INVALID_ARG);
    CHECK_EQ_INT(mw_device_auth_set_wipe_limit(MW_PW_LIMIT_MAX + 1), MW_ERR_INVALID_ARG);
    CHECK_EQ_INT(mw_device_auth_set_wipe_limit(3), MW_OK);
    // Kept in the record across a restart.
    mw_device_auth_forget();
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_wipe_limit(), 3);
    CHECK_EQ_INT(mw_device_auth_set_wipe_limit(10), MW_ERR_NOT_SUPPORTED);   // nobody logged in
    CHECK_EQ_INT(mw_device_auth_attempts_left(), 3);
    CHECK_EQ_INT(mw_device_auth_verify("wrong-one-xx"), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_device_auth_verify("wrong-two-xx"), MW_ERR_DECRYPT);
    CHECK(!mw_device_auth_child_pin_due());        // no number gate on small limits
    CHECK_EQ_INT(mw_device_auth_attempts_left(), 1);
    CHECK_EQ_INT(g_wiped, 0);
    CHECK_EQ_INT(mw_device_auth_verify("wrong-three-x"), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_wiped, 1);                      // the 3rd wipes
    CHECK(mw_device_auth_wipe_due());
    // A power cut at that point: the next start wipes before any check.
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
    mw_device_auth_wipe_check();
    CHECK_EQ_INT(g_wiped, 2);

    // A large limit keeps the number gate for its last attempts.
    fresh();
    CHECK_EQ_INT(mw_device_auth_set_wipe_limit(20), MW_OK);
    mw_device_auth_forget();
    for (int i = 0; i < 20 - (MW_PW_WIPE_AT - MW_PW_CHILD_AT); i++) {
        CHECK(!mw_device_auth_child_pin_due());
        mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
        CHECK_EQ_INT(mw_device_auth_verify("nope-nope-nope"), MW_ERR_DECRYPT);
    }
    CHECK(mw_device_auth_child_pin_due());
    CHECK_EQ_INT(mw_device_auth_attempts_left(), MW_PW_WIPE_AT - MW_PW_CHILD_AT);
    mw_host_advance_ms(mw_device_auth_lockout_ms() + 1u);
    CHECK_EQ_INT(mw_device_auth_verify(PW), MW_OK);  // a login clears the count
    CHECK_EQ_INT(mw_device_auth_attempts_left(), 20);
}

int main(void)
{
    RUN_TEST(test_wipe_pw_set_and_typed);
    RUN_TEST(test_wipe_pw_never_an_account);
    RUN_TEST(test_wipe_pw_clear_and_change);
    RUN_TEST(test_wipe_pw_needs_login);
    RUN_TEST(test_wipe_limit);
    mw_device_auth_set_duress_hook(NULL);
    mw_device_auth_set_wipe_hook(NULL);
    mw_secure_user_key_clear();
    mw_host_store_reset();
    return mw_test_summary();
}
