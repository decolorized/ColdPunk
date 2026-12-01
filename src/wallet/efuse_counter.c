// eFuse counter of wrong-password series - see efuse_counter.h.
//
// One step (one eFuse bit) per series of wrong passwords
//   A series starts with a wrong password and ends with a correct one (login
//   or a re-check inside a session) or with a power-off. The first attempt
//   after a correct password, or after a start with a clean counter, is free:
//   an owner who types the password right never burns anything. Every later
//   attempt of a series needs the series' bit, burned BEFORE that attempt is
//   counted and checked, so cutting the power during the check saves
//   nothing.
//
//   "Paid" lives in RAM only. A restart (and writing an old flash dump back
//   always needs one) starts a new series: with failed attempts on the
//   counter, the first attempt after a start burns a bit. So an old dump
//   with a clean counter gives one free guess per restore and restart, and
//   every further guess costs a bit; without this option a dump gives
//   MW_PW_FREE_TRIES quick guesses (and the rest of the limit with delays)
//   per restore.
//
// When the bits run out
//   A series that needs a bit when all 14 are used erases the device the way
//   the attempt limit does (device_auth.c sets the counter to the limit, so a
//   power cut before the erase repeats it at the next start).
//
// Off for good
//   After a login with MW_EFC_FORCE_LEFT series or fewer left the shell does
//   not go on until the owner turns the counter off (password again). Off
//   burns every remaining bit: SECURE_VERSION full = off, which no flash
//   content can undo, and since enabling needs an empty field it can never
//   be enabled again on this chip.
//
// Anti-rollback (ESP-IDF, the same eFuse field)
//   A bootloader with CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK refuses every app
//   whose secure_version is below the burned count; the Arduino app has 0.
//   So with bits burned such a bootloader would refuse this firmware, and
//   such a bootloader would also burn bits itself. Therefore:
//   - enabling needs no anti-rollback signal (mw_efc_hw_flags, see
//     efuse_counter_esp32.cpp) and an empty field;
//   - with the signal while the counter is on, nothing is burned any more,
//     and after the next login the owner must turn it off; that writes a
//     record bound to the chip ("efcoff", HMAC with the eFuse key) instead
//     of burning, since burning more bits could make the bootloader refuse
//     the app. A factory reset removes that record: then the same question
//     comes again after the next login, as long as the signal is there.
//
// SPDX-License-Identifier: MIT
#include "efuse_counter.h"
#include "secure_storage.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../hal/log.h"

#include <string.h>

mw_err_t mw_store_blob_write(const char* key, const void* data, size_t len);
mw_err_t mw_store_blob_read(const char* key, void* out, size_t cap, size_t* len_out);

#define OFF_KEY   "efcoff"
#define OFF_LEN   20
static const char OFF_TAG[] = "mw.efc.off.v1";

static bool g_paid;            // this series has its bit (RAM only)

static bool off_tag(uint8_t out[16]) {
    uint8_t mac[32];
    bool bound = false;
    const bool ok = mw_secure_hw_hmac((const uint8_t*)OFF_TAG, sizeof(OFF_TAG) - 1, mac, &bound) == MW_OK
                    && bound;
    if (ok) memcpy(out, mac, 16);
    mw_memzero(mac, sizeof mac);
    return ok;
}

static bool off_record_valid(void) {
    uint8_t b[OFF_LEN + 4], t[16];
    size_t len = 0;
    if (mw_store_blob_read(OFF_KEY, b, sizeof b, &len) != MW_OK || len != OFF_LEN) return false;
    if (memcmp(b, "MWEO", 4) != 0 || !off_tag(t)) return false;
    const bool ok = mw_ct_equal(b + 4, t, 16) != 0;
    mw_memzero(t, sizeof t);
    return ok;
}

static mw_err_t off_record_write(void) {
    uint8_t b[OFF_LEN];
    memcpy(b, "MWEO", 4);
    if (!off_tag(b + 4)) return MW_ERR_NOT_SUPPORTED;
    const mw_err_t e = mw_store_blob_write(OFF_KEY, b, sizeof b);
    mw_memzero(b, sizeof b);
    return e;
}

int mw_efc_count(void) {
    const int c = mw_efc_hw_count();
    return (c < 0 || c > MW_EFC_BITS) ? -1 : c;
}

bool mw_efc_arb(void) {
    return (mw_efc_hw_flags() & MW_EFC_HW_ARB) != 0;
}

bool mw_efc_power_ok(void) {
    return mw_efc_hw_power_ok();
}

mw_efc_state_t mw_efc_state(unsigned* why) {
    unsigned w = 0;
    const int c = mw_efc_count();
    const unsigned f = mw_efc_hw_flags();
    if (c < 0) w |= MW_EFC_WHY_HW;
    if (!(f & MW_EFC_HW_SB))  w |= MW_EFC_WHY_NO_SB;
    if (!(f & MW_EFC_HW_FE))  w |= MW_EFC_WHY_NO_FE;
    if (f & MW_EFC_HW_ARB)    w |= MW_EFC_WHY_ARB;
    if (f & MW_EFC_HW_WRDIS)  w |= MW_EFC_WHY_WRDIS;
    if (c > 0)                w |= MW_EFC_WHY_USED;
    if (why) *why = w;
    if (c < 0) return MW_EFC_UNAVAILABLE;
    if (c >= MW_EFC_BITS) return MW_EFC_OFF;
    if (c > 0) return off_record_valid() ? MW_EFC_OFF : MW_EFC_ACTIVE;
    return w ? MW_EFC_UNAVAILABLE : MW_EFC_OFFERED;
}

int mw_efc_left(void) {
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE) return -1;
    const int c = mw_efc_count();
    const int left = (MW_EFC_BITS - 1) - c;          // bits c+1 .. 15
    return left < 0 ? 0 : left;
}

bool mw_efc_next_burns(uint8_t fails) {
    return fails > 0 && !g_paid && !mw_efc_arb() && mw_efc_state(NULL) == MW_EFC_ACTIVE;
}

bool mw_efc_must_turn_off(void) {
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE) return false;
    return mw_efc_arb() || mw_efc_left() <= MW_EFC_FORCE_LEFT;
}

mw_err_t mw_efc_before_attempt(uint8_t fails) {
    if (fails == 0 || g_paid) return MW_OK;
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE) return MW_OK;
    if (mw_efc_arb()) {
        // Burning now could make an anti-rollback bootloader refuse this
        // firmware; the owner is asked to turn the counter off after the
        // next login.
        MW_LOGE("efc", "anti-rollback signal: eFuse counter not advanced");
        return MW_OK;
    }
    const int c = mw_efc_count();
    if (c >= MW_EFC_BITS - 1) {
        MW_LOGE("efc", "no eFuse series left");
        return MW_ERR_TOO_MANY;
    }
    if (!mw_efc_power_ok()) {
        MW_LOGE("efc", "power too low for an eFuse burn: attempt not checked");
        return MW_ERR_RANGE;
    }
    const mw_err_t e = mw_efc_hw_burn(1);
    const int c2 = mw_efc_count();
    if (c2 < c + 1) {
        MW_LOGE("efc", "eFuse burn failed (%s): attempt not checked", mw_err_str(e));
        return MW_ERR_IO;
    }
    g_paid = true;
    MW_LOGI("efc", "new series of wrong passwords: eFuse step %d of %d", c2 - 1, MW_EFC_SERIES);
    return MW_OK;
}

void mw_efc_attempt_ok(void) {
    g_paid = false;
}

mw_err_t mw_efc_enable(void) {
    if (mw_efc_state(NULL) != MW_EFC_OFFERED) return MW_ERR_NOT_SUPPORTED;
    if (!mw_efc_power_ok()) return MW_ERR_RANGE;
    (void)mw_efc_hw_burn(1);
    if (mw_efc_count() != 1) {
        MW_LOGE("efc", "enable: eFuse burn failed");
        return MW_ERR_IO;
    }
    g_paid = false;
    MW_LOGI("efc", "eFuse counter enabled (%d series)", MW_EFC_SERIES);
    return MW_OK;
}

mw_err_t mw_efc_turn_off(void) {
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE) return MW_ERR_NOT_SUPPORTED;
    if (mw_efc_arb()) {
        const mw_err_t e = off_record_write();
        if (e == MW_OK) MW_LOGI("efc", "eFuse counter off (anti-rollback: record, no burn)");
        return e == MW_OK ? MW_OK : MW_ERR_IO;
    }
    if (!mw_efc_power_ok()) return MW_ERR_RANGE;
    const int c = mw_efc_count();
    (void)mw_efc_hw_burn(MW_EFC_BITS - c);
    if (mw_efc_count() != MW_EFC_BITS) {
        MW_LOGE("efc", "turn off: eFuse burn failed");
        return MW_ERR_IO;
    }
    MW_LOGI("efc", "eFuse counter off for good");
    return MW_OK;
}
