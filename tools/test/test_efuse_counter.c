// eFuse counter of wrong-password series (efuse_counter.h, 0.3.28), with the
// real device_auth.c and the host store; the eFuse field is emulated
// (efuse_counter_host.c).
// SPDX-License-Identifier: MIT

#include "test_framework.h"

#include "crypto/memzero.h"
#include "wallet/device_auth.h"
#include "wallet/efuse_counter.h"
#include "wallet/secure_storage.h"
#include "wallet/wallet_store.h"
#include "wallet/file_store.h"
#include "hal/hal.h"
#include "config/app_config.h"

#include <string.h>

void mw_host_store_set_dir(const char* dir);
void mw_host_store_reset(void);
void mw_settings_test_set_display(int has_touch, int width, int height);
void mw_host_advance_ms(uint32_t ms);
mw_err_t mw_store_blob_erase(const char* key);
mw_err_t mw_store_blob_write(const char* key, const void* data, size_t len);
mw_err_t mw_store_blob_read(const char* key, void* out, size_t cap, size_t* len_out);

#define STORE_DIR "./.mw_test_efc_store"
#define PW   "owner-password-1"
#define BAD  "not-the-password"
#define SECURED (MW_EFC_HW_SB | MW_EFC_HW_FE)

static int g_wiped;
static void wipe_hook(void) { g_wiped++; }

static void fresh(int count, unsigned flags)
{
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    mw_settings_test_set_display(1, 240, 320);
    mw_secure_user_key_clear();
    mw_efc_host_set(0, 0);               // no counter while the account is made
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_erase(), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
    g_wiped = 0;
    mw_device_auth_set_wipe_hook(wipe_hook);
    mw_device_auth_set_duress_hook(wipe_hook);
    CHECK_EQ_INT(mw_device_auth_set(PW), MW_OK);
    mw_efc_host_set(count, flags);
    mw_efc_attempt_ok();                 // as if enabled at this count ("seen")
}

// Power cycle: RAM and RTC memory gone (key, series, lockout timers),
// storage stays.
static void reboot(void)
{
    mw_device_auth_forget();
    mw_secure_user_key_clear();
    mw_efc_host_power_cycle();
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
}

// Restart (esp_restart, crash, watchdog, EN): RAM gone, RTC memory kept.
static void restart(void)
{
    mw_device_auth_forget();
    mw_secure_user_key_clear();
    mw_efc_host_reboot();
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
}

// A flash dump: the password record as it is now, written back later.
static uint8_t g_dump[256];
static size_t  g_dump_len;
static void dump_take(void)
{
    CHECK_EQ_INT(mw_store_blob_read("devauth", g_dump, sizeof g_dump, &g_dump_len), MW_OK);
}
static void dump_restore(void)
{
    CHECK_EQ_INT(mw_store_blob_write("devauth", g_dump, g_dump_len), MW_OK);
}

// A wrong password, waiting out any delay first.
static mw_err_t wrong(void)
{
    mw_host_advance_ms(9u * 60u * 60u * 1000u);
    return mw_device_auth_verify(BAD);
}
static mw_err_t right(void)
{
    mw_host_advance_ms(9u * 60u * 60u * 1000u);
    return mw_device_auth_verify(PW);
}

MW_TEST(test_efc_offered_only_when_secured)
{
    unsigned why = 0;
    fresh(0, 0);
    CHECK_EQ_INT(mw_efc_state(&why), MW_EFC_UNAVAILABLE);
    CHECK(why & MW_EFC_WHY_NO_SB);
    CHECK(why & MW_EFC_WHY_NO_FE);
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_ERR_NOT_SUPPORTED);
    CHECK_EQ_INT(mw_efc_host_burns(), 0);

    mw_efc_host_set(0, MW_EFC_HW_SB);
    CHECK_EQ_INT(mw_efc_state(&why), MW_EFC_UNAVAILABLE);
    CHECK(why == MW_EFC_WHY_NO_FE);

    mw_efc_host_set(0, SECURED | MW_EFC_HW_ARB);
    CHECK_EQ_INT(mw_efc_state(&why), MW_EFC_UNAVAILABLE);
    CHECK(why == MW_EFC_WHY_ARB);
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_ERR_NOT_SUPPORTED);

    mw_efc_host_set(0, SECURED | MW_EFC_HW_WRDIS);
    CHECK_EQ_INT(mw_efc_state(&why), MW_EFC_UNAVAILABLE);
    CHECK(why == MW_EFC_WHY_WRDIS);

    // Bits already there (anti-rollback used it once, or an earlier enable):
    // counted as on, never offered again.
    mw_efc_host_set(3, SECURED);
    CHECK_EQ_INT(mw_efc_state(&why), MW_EFC_ACTIVE);
    CHECK(why == MW_EFC_WHY_USED);
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_ERR_NOT_SUPPORTED);

    mw_efc_host_set(0, SECURED);
    CHECK_EQ_INT(mw_efc_state(&why), MW_EFC_OFFERED);
    CHECK_EQ_INT(why, 0);
    CHECK_EQ_INT(mw_efc_left(), -1);
}

MW_TEST(test_efc_enable_needs_password_and_power)
{
    fresh(0, SECURED);
    mw_efc_host_power(false);
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_ERR_RANGE);
    CHECK_EQ_INT(mw_device_auth_failed_attempts(), 0);    // not even checked
    mw_efc_host_power(true);
    CHECK_EQ_INT(mw_device_auth_efc_enable(BAD), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 0);
    mw_efc_host_fail_burns(1);
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_ERR_IO);
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_OFFERED);
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 1);
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_ACTIVE);
    CHECK_EQ_INT(mw_efc_left(), MW_EFC_SERIES);
    CHECK(!mw_efc_must_turn_off());
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_ERR_NOT_SUPPORTED);  // once
}

MW_TEST(test_efc_correct_logins_burn_nothing)
{
    fresh(1, SECURED);
    for (int i = 0; i < 20; ++i) {
        reboot();
        CHECK(!mw_efc_next_burns(mw_device_auth_failed_attempts()));
        CHECK_EQ_INT(right(), MW_OK);
    }
    CHECK_EQ_INT(mw_efc_count(), 1);
    CHECK_EQ_INT(mw_efc_host_burns(), 0);
}

MW_TEST(test_efc_one_bit_per_series)
{
    fresh(1, SECURED);
    reboot();
    // Typo, then the right password: one bit, burned right after the wrong
    // check.
    CHECK(!mw_efc_next_burns(mw_device_auth_failed_attempts()));
    CHECK(mw_efc_attempt_needs_power());
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 2);
    CHECK(!mw_efc_next_burns(mw_device_auth_failed_attempts()));   // paid
    CHECK(!mw_efc_attempt_needs_power());
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 2);
    CHECK_EQ_INT(mw_efc_left(), MW_EFC_SERIES - 1);
    CHECK_EQ_INT(mw_efc_series_fails(), 0);

    // Five wrong in a row and then right: still one bit.
    reboot();
    for (int i = 0; i < 5; ++i) CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 3);
    CHECK_EQ_INT(mw_efc_series_fails(), 5);
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 3);

    // A correct re-check inside the session also ends the series.
    CHECK_EQ_INT(mw_device_auth_check(BAD), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_device_auth_check(PW), MW_OK);
    mw_device_auth_forget();
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);                 // new bit
    CHECK_EQ_INT(mw_efc_count(), 4);
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);                 // same series
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 4);
}

MW_TEST(test_efc_series_survives_restart)
{
    fresh(1, SECURED);
    reboot();
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 2);
    // Restarts keep the series in RTC memory: nothing more is burned.
    for (int i = 0; i < 3; ++i) {
        restart();
        CHECK(!mw_efc_next_burns(mw_device_auth_failed_attempts()));
        CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    }
    CHECK_EQ_INT(mw_efc_count(), 2);
    restart();
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 2);
}

MW_TEST(test_efc_power_cut_starts_a_new_series)
{
    fresh(1, SECURED);
    reboot();
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 2);
    // Power cut, counter in flash still > 0: the first attempt burns before
    // the check, then the series is paid.
    reboot();
    CHECK(mw_efc_next_burns(mw_device_auth_failed_attempts()));
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 3);
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 3);
    reboot();
    CHECK_EQ_INT(right(), MW_OK);                          // burns before
    CHECK_EQ_INT(mw_efc_count(), 4);
}

MW_TEST(test_efc_flash_rollback_costs_bits)
{
    // An attacker writes back a dump with a clean counter (taken right after
    // the owner's login) after every guess and cuts the power: every guess
    // burns a bit, before the check from the second one on ("seen").
    fresh(1, SECURED);
    reboot();
    CHECK_EQ_INT(right(), MW_OK);
    dump_take();
    for (int round = 0; round < 4; ++round) {
        reboot();
        dump_restore();
        reboot();
        CHECK_EQ_INT(mw_device_auth_failed_attempts(), 0);
        CHECK(mw_efc_next_burns(0) == (round > 0));
        CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
        CHECK_EQ_INT(mw_efc_count(), 2 + round);
    }
    // Even the right password costs a bit now, until it is typed once.
    reboot();
    dump_restore();
    reboot();
    CHECK(mw_efc_next_burns(0));
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 6);
    reboot();
    CHECK(!mw_efc_next_burns(0));
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 6);
}

MW_TEST(test_efc_rollback_inside_series_keeps_limit)
{
    // Inside a paid series (restarts only, no power cut) the flash counter is
    // written back after every guess: the series' own count in RTC memory
    // still reaches the wipe limit.
    fresh(1, SECURED);
    CHECK_EQ_INT(mw_device_auth_set_wipe_limit(MW_PW_LIMIT_MIN), MW_OK);
    reboot();
    CHECK_EQ_INT(right(), MW_OK);
    dump_take();
    int tries = 0;
    while (g_wiped == 0 && tries < 20) {
        (void)wrong();
        tries++;
        restart();
        dump_restore();
        restart();
    }
    CHECK_EQ_INT(g_wiped, 1);
    CHECK_EQ_INT(tries, MW_PW_LIMIT_MIN);
    CHECK_EQ_INT(mw_efc_count(), 2);
}

MW_TEST(test_efc_seen_missing_burns_before)
{
    // No "seen" record (deleted, or another chip's): no clean start.
    fresh(1, SECURED);
    CHECK_EQ_INT(mw_store_blob_erase("efcseen"), MW_OK);
    reboot();
    CHECK(mw_efc_next_burns(0));
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 2);
    reboot();
    CHECK(!mw_efc_next_burns(0));                          // written again
    // A forged series in RTC memory (no HMAC) is not a series.
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 3);
}

MW_TEST(test_efc_new_password_drops_series)
{
    fresh(1, SECURED);
    reboot();
    for (int i = 0; i < 4; ++i) CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_series_fails(), 4);
    // Factory reset and a new password: the old series must not count.
    CHECK_EQ_INT(mw_device_auth_erase(), MW_OK);
    CHECK_EQ_INT(mw_efc_series_fails(), 0);
    (void)mw_store_blob_erase("wallets");                  // the rest of the reset
    CHECK_EQ_INT(mw_fstore_wipe_all(), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_set(PW), MW_OK);
    mw_device_auth_forget();
    CHECK_EQ_INT(mw_device_auth_failed_attempts(), 0);
    CHECK(!mw_efc_next_burns(0));
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 2);
}

MW_TEST(test_efc_no_check_without_the_bit)
{
    fresh(1, SECURED);
    reboot();
    // Clean start but no power: not even checked (a wrong one must burn).
    mw_efc_host_power(false);
    CHECK_EQ_INT(right(), MW_ERR_RANGE);
    CHECK_EQ_INT(mw_device_auth_failed_attempts(), 0);
    mw_efc_host_power(true);
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_count(), 2);
    reboot();
    const uint8_t f = mw_device_auth_failed_attempts();
    mw_efc_host_power(false);
    // Even the right password is not checked: the bit comes first.
    CHECK_EQ_INT(right(), MW_ERR_RANGE);
    CHECK_EQ_INT(mw_device_auth_failed_attempts(), f);
    CHECK(!mw_secure_user_key_present());
    mw_efc_host_power(true);
    mw_efc_host_fail_burns(1);
    CHECK_EQ_INT(right(), MW_ERR_IO);
    CHECK_EQ_INT(mw_device_auth_failed_attempts(), f);
    CHECK_EQ_INT(mw_efc_count(), 2);
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), 3);
}

MW_TEST(test_efc_used_up_wipes)
{
    fresh(MW_EFC_BITS - 2, SECURED);                       // one series left
    CHECK_EQ_INT(mw_efc_left(), 1);
    reboot();
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);                 // the last bit
    CHECK_EQ_INT(mw_efc_left(), 0);
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(g_wiped, 0);
    reboot();
    // A new series, no bit left: erased, whatever the password.
    CHECK_EQ_INT(right(), MW_ERR_ABORTED);
    CHECK_EQ_INT(g_wiped, 1);
    CHECK(mw_device_auth_wipe_due());                      // repeated at start
    CHECK(!mw_secure_user_key_present());
    CHECK_EQ_INT(mw_efc_count(), MW_EFC_BITS - 1);         // the off bit stays

    // Clean start with no bit left: the wrong check erases.
    fresh(MW_EFC_BITS - 1, SECURED);
    reboot();
    CHECK_EQ_INT(wrong(), MW_ERR_ABORTED);
    CHECK_EQ_INT(g_wiped, 1);
    CHECK(mw_device_auth_wipe_due());
}

MW_TEST(test_efc_forced_off_when_few_left)
{
    fresh(MW_EFC_BITS - 1 - MW_EFC_FORCE_LEFT - 1, SECURED);  // 6 left
    reboot();
    CHECK_EQ_INT(right(), MW_OK);
    CHECK(!mw_efc_must_turn_off());
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(right(), MW_OK);                          // 5 left now
    CHECK_EQ_INT(mw_efc_left(), MW_EFC_FORCE_LEFT);
    CHECK(mw_efc_must_turn_off());

    mw_efc_host_power(false);
    CHECK_EQ_INT(mw_device_auth_efc_off(PW), MW_ERR_RANGE);
    mw_efc_host_power(true);
    CHECK_EQ_INT(mw_device_auth_efc_off(BAD), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_ACTIVE);
    CHECK_EQ_INT(mw_device_auth_efc_off(PW), MW_OK);
    CHECK_EQ_INT(mw_efc_count(), MW_EFC_BITS);
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_OFF);
    CHECK(!mw_efc_must_turn_off());
    CHECK_EQ_INT(mw_device_auth_efc_enable(PW), MW_ERR_NOT_SUPPORTED);

    // Off: wrong passwords burn nothing any more; a factory reset cannot
    // bring it back (the field is full).
    const int burns = mw_efc_host_burns();
    reboot();
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_host_burns(), burns);
    fresh(MW_EFC_BITS, SECURED);
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_OFF);
}

MW_TEST(test_efc_antirollback_detected_later)
{
    // On, then someone flashes a bootloader without the marker (or an app
    // with a secure_version): no more burns, and off is forced.
    fresh(4, SECURED | MW_EFC_HW_ARB);
    reboot();
    CHECK(mw_efc_must_turn_off());                         // 10 left, but ARB
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK(!mw_efc_next_burns(mw_device_auth_failed_attempts()));
    CHECK_EQ_INT(wrong(), MW_ERR_DECRYPT);
    CHECK_EQ_INT(right(), MW_OK);
    CHECK_EQ_INT(mw_efc_host_burns(), 0);
    CHECK(mw_efc_must_turn_off());
    // Off under anti-rollback: a record bound to the chip, no burn (the
    // bootloader could refuse the app with more bits). No power needed.
    mw_efc_host_power(false);
    CHECK_EQ_INT(mw_device_auth_efc_off(BAD), MW_ERR_DECRYPT);
    CHECK_EQ_INT(mw_device_auth_efc_off(PW), MW_OK);
    CHECK_EQ_INT(mw_efc_host_burns(), 0);
    CHECK_EQ_INT(mw_efc_count(), 4);
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_OFF);
    CHECK(!mw_efc_must_turn_off());
    reboot();
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_OFF);
    // Another chip's record (or a forged one) does not count.
    CHECK_EQ_INT(mw_store_blob_erase("efcoff"), MW_OK);
    CHECK_EQ_INT(mw_efc_state(NULL), MW_EFC_ACTIVE);
    CHECK(mw_efc_must_turn_off());
}

int main(void)
{
    RUN_TEST(test_efc_offered_only_when_secured);
    RUN_TEST(test_efc_enable_needs_password_and_power);
    RUN_TEST(test_efc_correct_logins_burn_nothing);
    RUN_TEST(test_efc_one_bit_per_series);
    RUN_TEST(test_efc_series_survives_restart);
    RUN_TEST(test_efc_power_cut_starts_a_new_series);
    RUN_TEST(test_efc_flash_rollback_costs_bits);
    RUN_TEST(test_efc_rollback_inside_series_keeps_limit);
    RUN_TEST(test_efc_seen_missing_burns_before);
    RUN_TEST(test_efc_new_password_drops_series);
    RUN_TEST(test_efc_no_check_without_the_bit);
    RUN_TEST(test_efc_used_up_wipes);
    RUN_TEST(test_efc_forced_off_when_few_left);
    RUN_TEST(test_efc_antirollback_detected_later);
    mw_device_auth_set_duress_hook(NULL);
    mw_device_auth_set_wipe_hook(NULL);
    mw_secure_user_key_clear();
    mw_host_store_reset();
    return mw_test_summary();
}
