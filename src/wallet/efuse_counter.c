// eFuse counter of wrong-password series - see efuse_counter.h.
//
// One step (one eFuse bit) per series of wrong passwords (0.3.37 rules,
// owner's choice 2026-12-11: "series in RTC memory")
//   A series starts with a wrong password and ends with a correct one (login
//   or a re-check inside a session) or with a power-off. A correct password
//   never burns anything.
//
//   * Clean start (no failed attempts, see "seen" below): the attempt is
//     checked; if it is wrong, the series' bit is burned right after the
//     check (before anything shows on the screen) and the series is open.
//   * The series is kept in RTC memory (RTC_NOINIT, efuse_counter_esp32.cpp):
//     the eFuse count it was paid at, its wrong attempts, and an HMAC with
//     the eFuse key over both. RTC memory survives a restart, a crash, a
//     watchdog and the EN button, but not a power cut. While the record is
//     valid and its count equals the eFuse count, further attempts burn
//     nothing; they only count toward the wipe limit.
//   * Without a valid record (power cut, or the start of a series after a
//     restart with failed attempts on the counter) an attempt after a wrong
//     one burns the bit BEFORE it is counted and checked, as in 0.3.28.
//   * The record also keeps the series' wrong attempts: device_auth.c takes
//     the larger of that and the flash counter, so writing an old flash dump
//     back does not reset the wipe limit inside a series. The record's
//     attempt count is raised before each check, like the flash counter.
//
//   "seen" (record "efcseen", HMAC with the eFuse key): the eFuse count at
//   the last correct password. If the eFuse count is ahead of it, there were
//   wrong-password series since then; with a clean flash counter that means
//   an old flash dump was written back. Then the clean-start rule does not
//   apply: every attempt outside a valid series burns before the check. A
//   missing or foreign record counts the same way (a factory reset or a new
//   password writes it, so do enabling and every correct password).
//
//   So, per chip: at most MW_EFC_SERIES series, each at most the wipe limit
//   of wrong attempts (about 14 x 49 with the default limit of 50). The one
//   gap left: on a clean start, cutting the power in the milliseconds
//   between the end of a wrong check and the burn, and writing the flash
//   back, would save that bit; this needs to read the result from the
//   supply current in time, and a single miss burns a bit and closes the
//   clean start until the next correct password.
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

#define SEEN_KEY  "efcseen"
#define SEEN_LEN  21                    // "MWES" + count + tag[16]
static const char SEEN_TAG[]   = "mw.efc.seen.v1";
static const char SERIES_TAG[] = "mw.efc.series.v1";
#define SERIES_MAGIC 0x53434645u        // "EFCS"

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

// First 16 bytes of HMAC(eFuse key, tag || data). false: the key cannot be
// used (not provisioned, or not bound to the chip).
static bool chip_tag(const char* tag, const uint8_t* data, size_t len, uint8_t out[16]) {
    uint8_t msg[48], mac[32];
    const size_t tl = strlen(tag);
    if (tl + len > sizeof msg) return false;
    memcpy(msg, tag, tl);
    memcpy(msg + tl, data, len);
    bool bound = false;
    const bool ok = mw_secure_hw_hmac(msg, tl + len, mac, &bound) == MW_OK && bound;
    if (ok) memcpy(out, mac, 16);
    mw_memzero(mac, sizeof mac);
    mw_memzero(msg, sizeof msg);
    return ok;
}

// ---- "seen": the eFuse count at the last correct password -------------------
// -1: no valid record.
static int seen_read(void) {
    uint8_t b[SEEN_LEN + 4], t[16];
    size_t len = 0;
    if (mw_store_blob_read(SEEN_KEY, b, sizeof b, &len) != MW_OK || len != SEEN_LEN) return -1;
    if (memcmp(b, "MWES", 4) != 0 || !chip_tag(SEEN_TAG, b + 4, 1, t)) return -1;
    const int v = mw_ct_equal(b + 5, t, 16) ? (int)b[4] : -1;
    mw_memzero(t, sizeof t);
    return v;
}

static void seen_write(int count) {
    if (count < 0 || count > MW_EFC_BITS || seen_read() == count) return;
    uint8_t b[SEEN_LEN];
    memcpy(b, "MWES", 4);
    b[4] = (uint8_t)count;
    if (chip_tag(SEEN_TAG, b + 4, 1, b + 5)) {
        if (mw_store_blob_write(SEEN_KEY, b, sizeof b) != MW_OK)
            MW_LOGE("efc", "eFuse count at login not saved");
    }
    mw_memzero(b, sizeof b);
}

// ---- the series, in RTC memory ----------------------------------------------
// Layout (MW_EFC_RTC_LEN): magic u32 | count u8 | fails u8 | 0 0 | tag[16]
// over magic..fails.
static void series_clear(void) {
    uint8_t b[MW_EFC_RTC_LEN];
    memset(b, 0, sizeof b);
    mw_efc_hw_rtc_write(b);
}

static void series_write(int count, uint8_t fails) {
    uint8_t b[MW_EFC_RTC_LEN];
    memset(b, 0, sizeof b);
    b[0] = (uint8_t)SERIES_MAGIC; b[1] = (uint8_t)(SERIES_MAGIC >> 8);
    b[2] = (uint8_t)(SERIES_MAGIC >> 16); b[3] = (uint8_t)(SERIES_MAGIC >> 24);
    b[4] = (uint8_t)count;
    b[5] = fails;
    if (!chip_tag(SERIES_TAG, b, 8, b + 8)) memset(b, 0, sizeof b);   // no key: no series
    mw_efc_hw_rtc_write(b);
    mw_memzero(b, sizeof b);
}

// A valid series paid at the current eFuse count: true, *fails = its wrong
// attempts.
static bool series_get(uint8_t* fails) {
    uint8_t b[MW_EFC_RTC_LEN], t[16];
    mw_efc_hw_rtc_read(b);
    const uint32_t magic = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    bool ok = magic == SERIES_MAGIC && b[6] == 0 && b[7] == 0 &&
              (int)b[4] == mw_efc_count() && chip_tag(SERIES_TAG, b, 8, t) &&
              mw_ct_equal(b + 8, t, 16);
    if (ok && fails) *fails = b[5];
    mw_memzero(t, sizeof t);
    mw_memzero(b, sizeof b);
    return ok;
}

// Counting and burning apply: active and no anti-rollback signal.
static bool counting(void) {
    return mw_efc_state(NULL) == MW_EFC_ACTIVE && !mw_efc_arb();
}

// Outside a valid series: does an attempt need its bit BEFORE the check?
static bool burn_before(uint8_t fails) {
    return fails > 0 || seen_read() != mw_efc_count();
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
    if (!counting() || series_get(NULL)) return false;
    return burn_before(fails);
}

bool mw_efc_attempt_needs_power(void) {
    return counting() && !series_get(NULL);
}

bool mw_efc_must_turn_off(void) {
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE) return false;
    return mw_efc_arb() || mw_efc_left() <= MW_EFC_FORCE_LEFT;
}

uint8_t mw_efc_series_fails(void) {
    uint8_t f = 0;
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE || !series_get(&f)) return 0;
    return f;
}

// Burns the next series bit and opens the series with `fails` attempts.
static mw_err_t burn_series(uint8_t fails) {
    const int c = mw_efc_count();
    if (c >= MW_EFC_BITS - 1) {
        // 0.3.36: not logged - the caller erases the device masked as a
        // storage fault (audit 2026-12-11, C1).
        return MW_ERR_TOO_MANY;
    }
    if (!mw_efc_power_ok()) {
        MW_LOGE("efc", "power too low for an eFuse burn: attempt not checked");
        return MW_ERR_RANGE;
    }
    const mw_err_t e = mw_efc_hw_burn(1);
    const int c2 = mw_efc_count();
    if (c2 < c + 1) {
        MW_LOGE("efc", "eFuse burn failed (%s)", mw_err_str(e));
        return MW_ERR_IO;
    }
    series_write(c2, fails);
    MW_LOGI("efc", "new series of wrong passwords: eFuse step %d of %d", c2 - 1, MW_EFC_SERIES);
    return MW_OK;
}

mw_err_t mw_efc_before_attempt(uint8_t* fails) {
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE) return MW_OK;
    if (mw_efc_arb()) {
        // Burning now could make an anti-rollback bootloader refuse this
        // firmware; the owner is asked to turn the counter off after the
        // next login.
        if (*fails > 0) MW_LOGE("efc", "anti-rollback signal: eFuse counter not advanced");
        return MW_OK;
    }
    uint8_t sf = 0;
    if (series_get(&sf)) {                   // paid: nothing burned
        if (sf > *fails) *fails = sf;
        return MW_OK;
    }
    if (burn_before(*fails)) return burn_series(*fails);
    // Clean start: a wrong result burns right after the check, so the power
    // for it has to be there now.
    if (!mw_efc_power_ok()) {
        MW_LOGE("efc", "power too low for an eFuse burn: attempt not checked");
        return MW_ERR_RANGE;
    }
    return MW_OK;
}

void mw_efc_attempt_counted(uint8_t fails) {
    if (!counting()) return;
    uint8_t sf = 0;
    if (series_get(&sf) && sf != fails) series_write(mw_efc_count(), fails);
}

mw_err_t mw_efc_attempt_wrong(uint8_t fails) {
    if (!counting() || series_get(NULL)) return MW_OK;
    return burn_series(fails);
}

void mw_efc_attempt_ok(void) {
    if (mw_efc_hw_count() < 0) return;      // host builds without a chip
    series_clear();
    if (mw_efc_state(NULL) == MW_EFC_ACTIVE) seen_write(mw_efc_count());
}

void mw_efc_series_drop(void) {
    series_clear();
}

mw_err_t mw_efc_enable(void) {
    if (mw_efc_state(NULL) != MW_EFC_OFFERED) return MW_ERR_NOT_SUPPORTED;
    if (!mw_efc_power_ok()) return MW_ERR_RANGE;
    (void)mw_efc_hw_burn(1);
    if (mw_efc_count() != 1) {
        MW_LOGE("efc", "enable: eFuse burn failed");
        return MW_ERR_IO;
    }
    series_clear();
    seen_write(1);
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
