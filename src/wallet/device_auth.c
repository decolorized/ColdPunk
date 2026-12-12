// Device password - see device_auth.h.
//
// Record "devauth" (NVS blob), version 2, REC_LEN bytes:
//
//     0    4   magic "MWDA"
//     4    1   version (2; version 1 records are still read, see below)
//     5    4   rounds  (current password)
//     9   16   salt
//     25  32   verifier
//     57   1   failed attempts            (same offset as in version 1)
//     58   1   flags: bit0 hw_bound   - the derivation used the eFuse key
//                     bit1 changing   - a password change is in progress
//                     bit2 p_hw_bound - same as bit0, for the pending one
//                     bit7 the current parameters are still version 1
//     59   4   pending rounds             -
//     63  16   pending salt                |  only meaningful while
//     79  32   pending verifier            |  "changing" is set; zero
//     111 32   wrap_new = new_key ^ H(old_key, "wrap.new")   |  otherwise
//     143 32   wrap_old = old_key ^ H(new_key, "wrap.old")  /
//     175  1   0 (the lifetime counter of v9..v0.2, no longer used)
//     176 16   wipe tag (0.3.21): HMAC(key of the wipe password, WIPE_TAG)
//              or random bytes when none is set - see "Wipe password"
//              (zero in records of older firmware: none set)
//     192  1   wrong passwords before the wipe (0.3.22): MW_PW_LIMIT_MIN..
//              MW_PW_LIMIT_MAX, 0 = MW_PW_WIPE_AT (older records; v0.3.0
//              kept an account mark in 176..192, unused since 0.3.1)
//
// Derivation (version 2)
//   PBKDF2-HMAC-SHA256, MW_DEVICE_PW_ROUNDS rounds in total. The PBKDF2 work is split into MW_DEVICE_PW_HW_STEPS chunks; between the
//   chunks and at the end the running state goes through the eFuse HMAC
//   peripheral (mw_secure_hw_hmac). Every guess therefore needs the chip
//   MW_DEVICE_PW_HW_STEPS times: a dump of NVS (verifier included) can no
//   longer be attacked on a GPU, only on the device, at the device's speed
//   and behind its attempt counter (audit, "verifier offline").
//
// Version 1 records (20000 rounds, no eFuse binding) are still accepted; the
// first successful unlock upgrades them, and an unbound record is upgraded
// the same way once the eFuse key has been provisioned.
//
// Atomic change (audit, "смена пароля не атомарна")
//   1. the record is written with the new parameters as "pending" and both
//      keys wrapped under each other (wrap_new / wrap_old);
//   2. the wallets are re-sealed (mw_wallet_store_rekey is idempotent);
//   3. the record is written with the new parameters as current.
//   A power loss between 1 and 3 leaves "changing" set. At the next unlock
//   either password is accepted: it opens one key, the wrap gives the other,
//   the re-key is resumed and the change completed. Nothing is ever sealed
//   under a key whose password the record does not know.
//
// Wrong passwords (v0.3; 0.3.22: the wipe limit is the record's, see wipe_at())
//   One counter for the device, shared by every account, counted before the
//   check (cutting the power at the right moment saves nothing). Any correct
//   password clears it (v0.3.1). Delay: none up to MW_PW_FREE_TRIES, then
//   MW_PW_FIRST_DELAY_MS doubling up to MW_PW_MAX_DELAY_MS - but at most
//   MW_PW_DELAY_AFTER_LOGIN_MS once an account has logged in since power-on.
//   The delay runs again in full after a reboot. 0.3.28/0.3.37: with the
//   eFuse counter on (efuse_counter.c) a series of wrong passwords burns one
//   eFuse bit (right after the first wrong check, or before the first
//   attempt after a power cut); the series lives in RTC memory and its own
//   attempt count keeps the wipe limit when the flash is rolled back; no bit
//   left erases the device. At MW_PW_WIPE_AT wrong
//   passwords in a row the wipe hook erases everything; a counter left at
//   that value (power cut during the last check or the wipe) wipes at the
//   next start.
//
// Users (v9)
//   The record's salt and round count are the KDF parameters of EVERY user;
//   its verifier belongs to the first user only. Any other password derives
//   its key with the same parameters and is a user exactly when a sealed
//   directory file named after that key exists (wallet_store.h). So a
//   password costs one derivation however many users there are, and no list
//   of users exists anywhere. A password change and the record upgrade keep
//   the salt and the round count, since the other users' keys depend on
//   them. The failed-attempt counter is the device's, shared by all users.
//
// Wipe password (0.3.21)
//   One per device, set by any account after re-typing its own password. Its
//   key is derived with the record's parameters like every user's, so the
//   login derives it anyway: a wrong password costs nothing more, and
//   checking the wipe password is one HMAC. Only a 16-byte tag of that key
//   is stored, in the record; without a wipe password the same 16 bytes are
//   random, chosen once and kept, so a dump does not tell whether one is set.
//   It can never equal an account password (both ways: set_wipe() refuses a
//   taken password, key_for_new() refuses the wipe password). Typed at the
//   login it runs the duress hook (the shell erases everything) instead of
//   counting a wrong attempt.
//
// SPDX-License-Identifier: MIT
#include "device_auth.h"
#include "secure_storage.h"
#include "wallet_store.h"
#include "efuse_counter.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"
#include "../hal/hal.h"
#include "../hal/log.h"

#include <string.h>

// Platform blob API (secure_storage.cpp / secure_storage_host.c).
mw_err_t mw_store_blob_write(const char* key, const void* data, size_t len);
mw_err_t mw_store_blob_read(const char* key, void* out, size_t cap, size_t* len_out);
mw_err_t mw_store_blob_erase(const char* key);

#define REC_KEY      "devauth"
#define REC_VERSION  2
#define REC_LEN_V1   58
#define REC_LEN      MW_DEVICE_AUTH_REC_LEN
#define REC_LEN_V2A  175                 // version 2 before v9
#define REC_LEN_V9   177                 // v9..v0.2 (lifetime counter, no tag)
#define SALT_LEN     16
#define VERIFIER_LEN 32
#define WIPE_OFF     176
#define WIPE_TAG_LEN 16

#define FLAG_HW        0x01
#define FLAG_CHANGING  0x02
#define FLAG_P_HW      0x04
#define FLAG_CUR_V1    0x80

static const char SALT_TAG_V1[] = "mw.device.pw.v1";
static const char SALT_TAG_V2[] = "mw.device.pw.v2";
static const char VERIFY_TAG[]  = "mw.device.verify";
static const char WIPE_TAG[]    = "mw.device.wipe.v1";

typedef struct {
    uint32_t rounds;
    uint8_t  version;                    // derivation version (1 or 2)
    bool     hw_bound;
    uint8_t  salt[SALT_LEN];
    uint8_t  verifier[VERIFIER_LEN];
} params_t;

typedef struct {
    bool     present;
    params_t cur;
    uint8_t  fails;
    bool     changing;
    params_t pend;
    uint8_t  wrap_new[32];
    uint8_t  wrap_old[32];
    uint8_t  wipe_tag[WIPE_TAG_LEN];     // see "Wipe password"
    uint8_t  limit;                      // byte 192; 0 = MW_PW_WIPE_AT
} rec_t;

static rec_t    g_rec;
static bool     g_loaded;
static bool     g_corrupt;               // a record exists but cannot be used
static uint32_t g_next_allowed_ms;       // mw_millis() value; 0 = no lockout
// The RAM record is newer than storage: the last write of it failed. Retried
// at the next verify() and at forget(), never from a getter.
static bool     g_save_pending;
// Who is logged in: the first user (record verifier) or another one.
static bool     g_session_primary;
static bool     g_minimal;           // recovery mode: open the account only

void mw_device_auth_minimal(bool on) { g_minimal = on; }
// An account has logged in since power-on: the delay is at most
// MW_PW_DELAY_AFTER_LOGIN_MS. RAM only, so a device taken away and switched
// off is back to the long delays.
static bool     g_logged_since_boot;
static mw_device_auth_wipe_fn g_wipe_fn;
static mw_device_auth_wipe_fn g_duress_fn;

// ---------------------------------------------------------------------------
static void put_u32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get_u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void clear_pending(void) {
    g_rec.changing = false;
    mw_memzero(&g_rec.pend, sizeof g_rec.pend);
    mw_memzero(g_rec.wrap_new, sizeof g_rec.wrap_new);
    mw_memzero(g_rec.wrap_old, sizeof g_rec.wrap_old);
}

static mw_err_t rec_save(void) {
    uint8_t b[REC_LEN];
    memset(b, 0, sizeof b);
    b[0] = 'M'; b[1] = 'W'; b[2] = 'D'; b[3] = 'A';
    b[4] = REC_VERSION;
    put_u32(b + 5, g_rec.cur.rounds);
    memcpy(b + 9, g_rec.cur.salt, SALT_LEN);
    memcpy(b + 25, g_rec.cur.verifier, VERIFIER_LEN);
    b[57] = g_rec.fails;
    b[58] = (uint8_t)((g_rec.cur.hw_bound ? FLAG_HW : 0) |
                      (g_rec.changing ? FLAG_CHANGING : 0) |
                      (g_rec.changing && g_rec.pend.hw_bound ? FLAG_P_HW : 0) |
                      (g_rec.cur.version == 1 ? FLAG_CUR_V1 : 0));
    if (g_rec.changing) {
        put_u32(b + 59, g_rec.pend.rounds);
        memcpy(b + 63, g_rec.pend.salt, SALT_LEN);
        memcpy(b + 79, g_rec.pend.verifier, VERIFIER_LEN);
        memcpy(b + 111, g_rec.wrap_new, 32);
        memcpy(b + 143, g_rec.wrap_old, 32);
    }
    b[175] = 0;
    memcpy(b + WIPE_OFF, g_rec.wipe_tag, WIPE_TAG_LEN);
    b[WIPE_OFF + WIPE_TAG_LEN] = g_rec.limit;
    mw_err_t e = mw_store_blob_write(REC_KEY, b, sizeof b);
    mw_memzero(b, sizeof b);
    return e;
}

static bool magic_ok(const uint8_t* b) {
    return b[0] == 'M' && b[1] == 'W' && b[2] == 'D' && b[3] == 'A';
}

// MW_OK with present=false when there is no record at all; MW_ERR_FORMAT /
// MW_ERR_VERSION when one exists but cannot be interpreted (g_corrupt).
static mw_err_t rec_load(void) {
    uint8_t b[REC_LEN];
    size_t  len = 0;
    mw_err_t e = MW_OK;
    memset(&g_rec, 0, sizeof g_rec);
    g_corrupt = false;
    if (mw_store_blob_read(REC_KEY, b, sizeof b, &len) != MW_OK) return MW_OK; // none
    if (len < 5 || !magic_ok(b)) {
        e = MW_ERR_FORMAT;
    } else if (b[4] == 1 && len == REC_LEN_V1) {
        g_rec.cur.version = 1;
        g_rec.cur.rounds  = get_u32(b + 5);
        memcpy(g_rec.cur.salt, b + 9, SALT_LEN);
        memcpy(g_rec.cur.verifier, b + 25, VERIFIER_LEN);
        g_rec.fails = b[57];
    } else if (b[4] == REC_VERSION &&
               (len == REC_LEN || len == REC_LEN_V9 || len == REC_LEN_V2A)) {
        const uint8_t fl   = b[58];
        g_rec.cur.version  = (fl & FLAG_CUR_V1) ? 1 : 2;
        g_rec.cur.hw_bound = (fl & FLAG_HW) != 0;
        g_rec.cur.rounds   = get_u32(b + 5);
        memcpy(g_rec.cur.salt, b + 9, SALT_LEN);
        memcpy(g_rec.cur.verifier, b + 25, VERIFIER_LEN);
        g_rec.fails    = b[57];
        if (len == REC_LEN) {
            memcpy(g_rec.wipe_tag, b + WIPE_OFF, WIPE_TAG_LEN);
            const uint8_t lim = b[WIPE_OFF + WIPE_TAG_LEN];
            // An out-of-range value (the account mark of v0.3.0) reads as
            // the default.
            g_rec.limit = (lim >= MW_PW_LIMIT_MIN && lim <= MW_PW_LIMIT_MAX) ? lim : 0;
        }
        g_rec.changing = (fl & FLAG_CHANGING) != 0;
        if (g_rec.changing) {
            g_rec.pend.version  = 2;
            g_rec.pend.hw_bound = (fl & FLAG_P_HW) != 0;
            g_rec.pend.rounds   = get_u32(b + 59);
            memcpy(g_rec.pend.salt, b + 63, SALT_LEN);
            memcpy(g_rec.pend.verifier, b + 79, VERIFIER_LEN);
            memcpy(g_rec.wrap_new, b + 111, 32);
            memcpy(g_rec.wrap_old, b + 143, 32);
            if (g_rec.pend.rounds == 0) e = MW_ERR_FORMAT;
        }
    } else {
        e = (b[4] > REC_VERSION) ? MW_ERR_VERSION : MW_ERR_FORMAT;
    }
    if (e == MW_OK && g_rec.cur.rounds == 0) e = MW_ERR_FORMAT;
    mw_memzero(b, sizeof b);
    if (e != MW_OK) {
        mw_memzero(&g_rec, sizeof g_rec);
        g_corrupt = true;
        return e;
    }
    g_rec.present = true;
    // No wipe tag yet (older firmware, version 1): random filler, written
    // with the next save of the record and kept from then on.
    if (mw_ct_is_zero(g_rec.wipe_tag, WIPE_TAG_LEN)) mw_random_bytes(g_rec.wipe_tag, WIPE_TAG_LEN);
    return MW_OK;
}

// The wipe tag a key would have.
static void wipe_tag_of(const uint8_t key[32], uint8_t tag[WIPE_TAG_LEN]) {
    uint8_t h[32];
    mw_hmac_sha256(key, 32, (const uint8_t*)WIPE_TAG, sizeof(WIPE_TAG) - 1, h);
    memcpy(tag, h, WIPE_TAG_LEN);
    mw_memzero(h, sizeof h);
}
static bool is_wipe_key(const uint8_t key[32]) {
    uint8_t tag[WIPE_TAG_LEN];
    if (!g_rec.present || mw_ct_is_zero(key, 32)) return false;
    wipe_tag_of(key, tag);
    const bool hit = mw_ct_equal(tag, g_rec.wipe_tag, WIPE_TAG_LEN) != 0;
    mw_memzero(tag, sizeof tag);
    return hit;
}

// Remembers whether the RAM record still has to reach storage. One log line
// per change of that state, so a dead NVS does not flood the console.
static void note_save(mw_err_t e) {
    const bool pending = (e != MW_OK);
    if (pending && !g_save_pending) {
        MW_LOGE("auth", "password record not saved (%s), will retry", mw_err_str(e));
    } else if (!pending && g_save_pending) {
        MW_LOGI("auth", "password record saved");
    }
    g_save_pending = pending;
}

static mw_err_t rec_commit(void) {
    const mw_err_t e = rec_save();
    note_save(e);
    return e;
}

static void retry_pending(void) {
    if (g_save_pending) (void)rec_commit();
}

_Static_assert(MW_PW_WIPE_AT > MW_PW_FREE_TRIES && MW_PW_WIPE_AT < 255, "MW_PW_WIPE_AT");
_Static_assert(MW_PW_CHILD_AT <= MW_PW_WIPE_AT, "MW_PW_CHILD_AT");

uint32_t mw_device_pw_delay_for(uint8_t fails, bool logged) {
    if (fails <= MW_PW_FREE_TRIES) return 0;
    unsigned shift = (unsigned)fails - (MW_PW_FREE_TRIES + 1);          // 11 -> 0
    uint64_t ms = (shift >= 30) ? (uint64_t)MW_PW_MAX_DELAY_MS
                                : (uint64_t)MW_PW_FIRST_DELAY_MS << shift;
    if (ms > MW_PW_MAX_DELAY_MS) ms = MW_PW_MAX_DELAY_MS;
    if (logged && ms > MW_PW_DELAY_AFTER_LOGIN_MS) ms = MW_PW_DELAY_AFTER_LOGIN_MS;
    return (uint32_t)ms;
}

static uint32_t delay_now(void) {
    return mw_device_pw_delay_for(g_rec.fails, g_logged_since_boot);
}

static void arm_lockout(void) {
    uint32_t d = delay_now();
    g_next_allowed_ms = d ? (mw_millis() + d) : 0;
    if (g_next_allowed_ms == 0 && d) g_next_allowed_ms = 1;   // never confuse with "none"
}

// An attempt is counted and stored BEFORE the (slow, power-visible) check:
// cutting the power once the result shows on the supply line no longer
// saves an attempt. Returns the counters before, for attempt_back().
typedef struct { uint8_t fails; } attempt_t;
static attempt_t attempt_begin(void) {
    const attempt_t a = { g_rec.fails };
    if (g_rec.fails < 255) g_rec.fails++;
    (void)rec_commit();
    mw_efc_attempt_counted(g_rec.fails);    // 0.3.37: the series in RTC too
    return a;
}
// Not a wrong password (eFuse unavailable, I/O): the attempt is given back.
static void attempt_back(attempt_t a) {
    g_rec.fails = a.fails;
    (void)rec_commit();
    mw_efc_attempt_counted(g_rec.fails);
}

// 0.3.22: wrong passwords before the wipe, chosen in Settings (record byte
// 192), and where the random-number gate starts: as many before the end as
// with the default (MW_PW_WIPE_AT - MW_PW_CHILD_AT), only for limits of
// MW_PW_CHILD_MIN_LIMIT and more (with a few attempts the warning asks).
static int wipe_at(void) { return g_rec.limit ? g_rec.limit : MW_PW_WIPE_AT; }
static int child_at(void) {
    const int n = wipe_at();
    return n >= MW_PW_CHILD_MIN_LIMIT ? n - (MW_PW_WIPE_AT - MW_PW_CHILD_AT) : 256;
}

// Erases everything once the counter has reached wipe_at().
static void wipe_if_due(void) {
    if (g_rec.present && g_rec.fails >= wipe_at() && g_wipe_fn) {
        // 0.3.36: no log line - the wipe is masked as a storage fault and
        // the hook silences the log itself (audit 2026-12-11, C1).
        g_wipe_fn();
    }
}

// A wrong password: the attempt stays counted.
static void attempt_wrong(void) {
    arm_lockout();
    wipe_if_due();
}

// A correct password - a login or a re-check inside a session - clears the
// counter (v0.3.1: the attacker is assumed to know no password at all).
static void attempt_ok(attempt_t a, bool unlock) {
    (void)a;
    if (unlock) g_logged_since_boot = true;
    if (g_rec.fails) MW_LOGI("auth", "failed-attempt counter cleared");
    g_rec.fails = 0;
    mw_efc_attempt_ok();                  // 0.3.28: the eFuse series is over
    g_next_allowed_ms = 0;
    (void)rec_commit();
}
// A "taken" answer costs a guess too.
static void attempt_failed_now(void) {
    if (g_rec.fails < 255) g_rec.fails++;
    (void)rec_commit();
    mw_efc_attempt_counted(g_rec.fails);
    attempt_wrong();
}

bool mw_device_pw_weak(const char* pw) {
    if (!pw || !pw[0]) return true;
    const size_t n = strlen(pw);
    bool digits = true, same = true, up = true, down = true;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = (unsigned char)pw[i];
        if (c < '0' || c > '9') digits = false;
        if (i > 0) {
            const unsigned char p = (unsigned char)pw[i - 1];
            if (c != p) same = false;
            if (c != p + 1) up = false;
            if (c + 1 != p) down = false;
        }
    }
    return digits || same || (n > 1 && (up || down));
}

bool mw_device_pw_is_reset_phrase(const char* pw) {
    return pw && strcmp(pw, MW_RESET_PHRASE) == 0;
}

static bool password_ok(const char* pw) {
    if (!pw) return false;
    size_t n = strlen(pw);
    return n >= MW_DEVICE_PW_MIN && n <= MW_DEVICE_PW_MAX && !mw_device_pw_is_reset_phrase(pw);
}

// ---------------------------------------------------------------------------
// Progress (the derivation takes seconds on the device)
// ---------------------------------------------------------------------------
static mw_device_auth_progress_fn g_prog_fn;
static void*                      g_prog_ctx;
static int                        g_prog_stage;
static uint64_t                   g_prog_done, g_prog_total;
static int                        g_prog_last = -1;

void mw_device_auth_set_progress(mw_device_auth_progress_fn fn, void* ctx) {
    g_prog_fn  = fn;
    g_prog_ctx = ctx;
}

static void prog_report(void) {
    if (!g_prog_fn) return;
    int pm = g_prog_total ? (int)(g_prog_done * 1000u / g_prog_total) : 0;
    if (pm > 1000) pm = 1000;
    if (pm == g_prog_last) return;           // the screen only redraws on a change
    g_prog_last = pm;
    g_prog_fn(g_prog_stage, pm, g_prog_ctx);
}

// Starts a stage whose work is `total` PBKDF2 iterations.
static void prog_stage(int stage, uint64_t total) {
    g_prog_stage = stage;
    g_prog_done  = 0;
    g_prog_total = total;
    g_prog_last  = -1;
    prog_report();
}

static void prog_tick(uint32_t iterations, void* ctx) {
    (void)ctx;
    g_prog_done += iterations;
    prog_report();
}

// The work after a successful check (MW_AUTH_STAGE_OPEN), in steps.
#define OPEN_STEPS 5
static void open_step(int k) {
    g_prog_stage = MW_AUTH_STAGE_OPEN;
    g_prog_total = OPEN_STEPS;
    g_prog_done  = (uint64_t)k;
    g_prog_last  = -1;
    prog_report();
}

// Decoy files written while an account is set up or opened: the open stage
// moves with them (from `lo` to `hi` permille).
static int g_ws_lo, g_ws_hi;
static void ws_prog_cb(uint32_t done, uint32_t total, void* ctx) {
    (void)ctx;
    if (!g_prog_fn || !total) return;
    g_prog_stage = MW_AUTH_STAGE_OPEN;
    g_prog_total = 1000;
    g_prog_done  = (uint64_t)(g_ws_lo + (int)((uint64_t)(g_ws_hi - g_ws_lo) * done / total));
    prog_report();
}
static void ws_prog_on(int lo, int hi) {
    g_ws_lo = lo;
    g_ws_hi = hi;
    mw_wallet_store_set_progress(ws_prog_cb, NULL);
}
static void ws_prog_off(void) { mw_wallet_store_set_progress(NULL, NULL); }

static void prog_finish(void) {
    g_prog_done = g_prog_total;
    prog_report();
}

// ---------------------------------------------------------------------------
// Derivation
// ---------------------------------------------------------------------------
// One pass through the eFuse HMAC: out = HW(tag || step || state).
// Parameters made before the eFuse key existed (hw_bound false) keep using
// the public bring-up constant of mw_secure_hw_hmac() even after the key
// has been provisioned, so such a record still opens and can be upgraded.
static const char HW_FALLBACK_KEY[] = "mw.hw.hmac.fallback (eFuse not provisioned)";

static mw_err_t hw_step(const char* tag, uint8_t step, const uint8_t state[32],
                        bool want_bound, uint8_t out[32]) {
    uint8_t msg[24 + 1 + 32];
    const size_t tl = strlen(tag);
    mw_err_t e = MW_OK;
    if (tl > 24) return MW_ERR_INVALID_ARG;
    memcpy(msg, tag, tl);
    msg[tl] = step;
    memcpy(msg + tl + 1, state, 32);
    if (want_bound) {
        bool bound = false;
        e = mw_secure_hw_hmac(msg, tl + 1 + 32, out, &bound);
        if (e == MW_OK && !bound) e = MW_ERR_NOT_SUPPORTED;   // eFuse key gone
    } else {
        mw_hmac_sha256((const uint8_t*)HW_FALLBACK_KEY, sizeof HW_FALLBACK_KEY - 1,
                       msg, tl + 1 + 32, out);
    }
    mw_memzero(msg, sizeof msg);
    return e;
}

// pw_key[32] and the verifier from the password and a parameter set.
//   MW_ERR_NOT_SUPPORTED  the parameters need the eFuse key and it is not
//                         available (or the other way round)
static mw_err_t derive(const char* pw, const params_t* p,
                       uint8_t pw_key[32], uint8_t verifier[VERIFIER_LEN]) {
    uint8_t out[64];
    mw_err_t e = MW_OK;
    const uint64_t prog_base = g_prog_done;
    mw_pbkdf2_set_progress(g_prog_fn ? prog_tick : NULL, NULL);

    if (p->version == 1) {
        uint8_t full_salt[SALT_LEN + sizeof(SALT_TAG_V1) - 1];
        memcpy(full_salt, p->salt, SALT_LEN);
        memcpy(full_salt + SALT_LEN, SALT_TAG_V1, sizeof(SALT_TAG_V1) - 1);
        mw_pbkdf2_sha512((const uint8_t*)pw, strlen(pw), full_salt, sizeof full_salt,
                         p->rounds, out, sizeof out);
        mw_memzero(full_salt, sizeof full_salt);
        g_prog_done = prog_base + p->rounds;          // the ticks miss the tail
        prog_report();
    } else {
        // PBKDF2-HMAC-SHA256: on the 32-bit Xtensa core SHA-256 is several
        // times faster than SHA-512 per round, so the same unlock time buys
        // far more rounds.
        uint8_t salt[SALT_LEN + sizeof(SALT_TAG_V2) - 1 + 1];
        uint8_t state[32], next_pw[32 + 32], h[32];
        const unsigned steps = MW_DEVICE_PW_HW_STEPS;
        uint32_t per = p->rounds / steps;
        if (per == 0) per = 1;

        memcpy(salt, p->salt, SALT_LEN);
        memcpy(salt + SALT_LEN, SALT_TAG_V2, sizeof(SALT_TAG_V2) - 1);
        salt[sizeof salt - 1] = 0;
        mw_pbkdf2_sha256((const uint8_t*)pw, strlen(pw), salt, sizeof salt, per,
                         state, sizeof state);
        g_prog_done = prog_base + per;                // exact after each chunk
        prog_report();
        for (unsigned i = 1; i < steps; ++i) {
            e = hw_step("mw.pw.hw", (uint8_t)i, state, p->hw_bound, h);
            if (e != MW_OK) break;
            // ~1/8 of the work per chunk: let lower-priority tasks on this
            // core (idle, Arduino loop) run between the chunks.
            mw_delay_ms(1);
            memcpy(next_pw, state, 32);
            memcpy(next_pw + 32, h, 32);
            salt[sizeof salt - 1] = (uint8_t)i;
            mw_pbkdf2_sha256(next_pw, sizeof next_pw, salt, sizeof salt, per,
                             state, sizeof state);
            g_prog_done = prog_base + (uint64_t)per * (i + 1);
            prog_report();
        }
        if (e == MW_OK) e = hw_step("mw.pw.hw.final", 0, state, p->hw_bound, h);
        if (e == MW_OK) mw_hmac_sha512(h, sizeof h, state, sizeof state, out);
        mw_memzero(state, sizeof state);
        mw_memzero(next_pw, sizeof next_pw);
        mw_memzero(h, sizeof h);
        mw_memzero(salt, sizeof salt);
    }
    mw_pbkdf2_set_progress(NULL, NULL);
    if (e == MW_OK) {
        memcpy(pw_key, out, 32);
        mw_hmac_sha256(out + 32, 32, (const uint8_t*)VERIFY_TAG, sizeof(VERIFY_TAG) - 1,
                       verifier);
    }
    mw_memzero(out, sizeof out);
    return e;
}

// Whether the eFuse key is usable right now.
static mw_err_t hw_available(bool* bound) {
    uint8_t probe[32];
    mw_err_t e = mw_secure_hw_hmac((const uint8_t*)"probe", 5, probe, bound);
    mw_memzero(probe, sizeof probe);
    return e;
}

// Version-2 parameters for `pw`; *key receives its user key. Bound to the
// chip whenever the eFuse key is provisioned. An existing version-2 record
// keeps its salt and round count (every user's key depends on them); a
// first record, or one of version 1, gets a fresh salt / the current count.
static mw_err_t new_params(const char* pw, params_t* p, uint8_t key[32]) {
    bool bound = false;
    memset(p, 0, sizeof *p);
    mw_err_t e = hw_available(&bound);
    if (e != MW_OK) return e;
    p->version  = 2;
    p->hw_bound = bound;
    if (g_rec.present && g_rec.cur.version == 2) {
        p->rounds = g_rec.cur.rounds;
        memcpy(p->salt, g_rec.cur.salt, SALT_LEN);
    } else {
        p->rounds = MW_DEVICE_PW_ROUNDS;
        if (g_rec.present) memcpy(p->salt, g_rec.cur.salt, SALT_LEN);
        else               mw_random_bytes(p->salt, SALT_LEN);
    }
    return derive(pw, p, key, p->verifier);
}

// Other users may exist only on a record of version 2 bound to the chip;
// they can log in while a change of the first user's password is pending
// (it keeps the salt and the rounds), but none is added meanwhile.
static bool users_login_possible(void) {
    return g_rec.present && g_rec.cur.version == 2 && g_rec.cur.hw_bound;
}
static bool users_possible(void) {
    return users_login_possible() && !g_rec.changing;
}

// wrap = key ^ HMAC-SHA256(other, tag); the same call unwraps.
static void wrap_key(const uint8_t key[32], const uint8_t other[32], const char* tag,
                     uint8_t out[32]) {
    uint8_t m[32];
    mw_hmac_sha256(other, 32, (const uint8_t*)tag, strlen(tag), m);
    for (int i = 0; i < 32; ++i) out[i] = (uint8_t)(key[i] ^ m[i]);
    mw_memzero(m, sizeof m);
}

// ---------------------------------------------------------------------------
mw_err_t mw_device_auth_init(void) {
    mw_err_t e = rec_load();
    g_loaded = true;
    g_save_pending = false;                 // RAM == storage again
    g_logged_since_boot = false;            // a start: nobody has logged in
    if (e != MW_OK) {
        MW_LOGE("auth", "password record unreadable (%s)", mw_err_str(e));
        return e;
    }
    arm_lockout();
    return MW_OK;
}

static mw_err_t ensure_loaded(void) {
    if (!g_loaded) return mw_device_auth_init();
    return g_corrupt ? MW_ERR_FORMAT : MW_OK;
}

mw_device_auth_state_t mw_device_auth_state(void) {
    (void)ensure_loaded();
    if (g_corrupt) return MW_AUTH_CORRUPT;
    if (g_rec.present) return MW_AUTH_SET;
    // No record at all, but user data: the record was lost (worn NVS page,
    // partial erase). Creating a password now would derive a different key
    // and orphan every wallet.
    if (mw_wallet_store_any_data()) return MW_AUTH_CORRUPT;
    return MW_AUTH_NONE;
}

bool mw_device_auth_is_set(void) {
    // A damaged record counts as "set": nothing may offer to create a new
    // password over it. Callers that care ask mw_device_auth_state().
    return mw_device_auth_state() != MW_AUTH_NONE;
}

mw_err_t mw_device_auth_set(const char* password) {
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    if (g_rec.present) return MW_ERR_NOT_SUPPORTED;
    if (!password_ok(password)) return MW_ERR_INVALID_ARG;
    if (mw_device_auth_state() != MW_AUTH_NONE) {
        MW_LOGE("auth", "no password record but the wallet store is not empty: "
                        "refusing to create a new password");
        return MW_ERR_FORMAT;
    }

    uint8_t key[32];
    rec_t rec;
    memset(&rec, 0, sizeof rec);
    prog_stage(MW_AUTH_STAGE_NEW, MW_DEVICE_PW_ROUNDS);
    e = new_params(password, &rec.cur, key);
    prog_finish();
    if (e != MW_OK) { mw_memzero(key, sizeof key); return e; }
    rec.present = true;
    mw_random_bytes(rec.wipe_tag, WIPE_TAG_LEN);      // no wipe password
    g_rec = rec;
    mw_memzero(&rec, sizeof rec);

    e = rec_save();
    if (e == MW_OK) e = mw_secure_user_key_set(key);
    if (e == MW_OK) {
        mw_wallet_store_close();
        // The account's files and the decoys next to it (about 1.8 MB on
        // a fresh device): its own stage, moving with every decoy.
        ws_prog_on(0, 1000);
        (void)mw_wallet_store_user_create(key, "Main");   // MW_ERR_EXISTS cannot happen
        (void)mw_wallet_store_mark_primary();
        (void)mw_wallet_store_decoys_ensure();
        ws_prog_off();
        g_session_primary = true;
    }
    if (e != MW_OK) {
        memset(&g_rec, 0, sizeof g_rec);
        (void)mw_store_blob_erase(REC_KEY);
    }
    mw_memzero(key, sizeof key);
    g_next_allowed_ms = 0;
    g_save_pending    = false;
    if (e == MW_OK) mw_efc_attempt_ok();     // 0.3.37: series over, "seen" written
    return e;
}

uint32_t mw_device_auth_lockout_ms(void) {
    if (ensure_loaded() != MW_OK) return 0;
    if (g_next_allowed_ms == 0) return 0;
    int32_t left = (int32_t)(g_next_allowed_ms - mw_millis());
    if (left <= 0) { g_next_allowed_ms = 0; return 0; }
    return (uint32_t)left;
}

uint8_t mw_device_auth_failed_attempts(void) {
    if (ensure_loaded() != MW_OK) return 0;
    return g_rec.fails;
}

int mw_device_auth_attempts_left(void) {
    if (ensure_loaded() != MW_OK) return MW_PW_WIPE_AT;
    return g_rec.fails >= wipe_at() ? 0 : wipe_at() - g_rec.fails;
}

bool mw_device_auth_child_pin_due(void) {
    return ensure_loaded() == MW_OK && g_rec.present && g_rec.fails >= child_at();
}

void mw_device_auth_set_wipe_hook(mw_device_auth_wipe_fn fn) {
    g_wipe_fn = fn;
}

bool mw_device_auth_wipe_due(void) {
    return ensure_loaded() == MW_OK && g_rec.present && g_rec.fails >= wipe_at();
}

int mw_device_auth_wipe_limit(void) {
    return ensure_loaded() == MW_OK ? wipe_at() : MW_PW_WIPE_AT;
}

mw_err_t mw_device_auth_set_wipe_limit(int n) {
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    if (!g_rec.present || !mw_secure_user_key_present()) return MW_ERR_NOT_SUPPORTED;
    if (n < MW_PW_LIMIT_MIN || n > MW_PW_LIMIT_MAX) return MW_ERR_INVALID_ARG;
    // Never at or below the attempts already used (a login clears them, so
    // inside a session this is normally 0).
    if (n <= g_rec.fails) return MW_ERR_INVALID_ARG;
    const uint8_t old = g_rec.limit;
    g_rec.limit = (uint8_t)n;
    e = rec_commit();
    if (e != MW_OK) g_rec.limit = old;
    else MW_LOGI("auth", "wipe after %d wrong passwords", n);
    return e;
}

void mw_device_auth_wipe_check(void) {
    if (ensure_loaded() == MW_OK) wipe_if_due();
}

bool mw_device_auth_save_pending(void) {
    return g_save_pending;
}

// Makes `next` (whose key is new_key) the current password, re-keying the
// wallets from old_key. With `resume` the pending record is already in
// storage (an interrupted change being completed).
static mw_err_t switch_password(const params_t* next, const uint8_t old_key[32],
                                const uint8_t new_key[32], bool resume) {
    mw_err_t e;
    if (!resume) {
        g_rec.pend     = *next;
        g_rec.changing = true;
        wrap_key(new_key, old_key, "wrap.new", g_rec.wrap_new);
        wrap_key(old_key, new_key, "wrap.old", g_rec.wrap_old);
        e = rec_save();                       // step 1: both keys recoverable
        if (e != MW_OK) {
            clear_pending();
            (void)mw_secure_user_key_set(old_key);
            return e;
        }
    }

    prog_stage(MW_AUTH_STAGE_REKEY, 1);
    e = mw_wallet_store_rekey(old_key, new_key);   // step 2, idempotent
    prog_finish();
    if (e != MW_OK && mw_wallet_store_rekey_committed()) {
        // The wallets already belong to new_key: the record stays "changing"
        // (both keys recoverable) and the next unlock finishes the change.
        MW_LOGE("auth", "password change committed but not finished (%s): "
                        "completed at the next unlock", mw_err_str(e));
        mw_secure_user_key_clear();
        mw_wallet_store_close();
        return e;
    }
    if (e != MW_OK) {
        // The re-key put everything back under old_key itself; drop the
        // pending part.
        clear_pending();
        (void)rec_commit();
        (void)mw_secure_user_key_set(old_key);
        // The passwords were checked, so a record that does not unseal is
        // damaged or foreign - not a wrong password.
        return (e == MW_ERR_DECRYPT) ? MW_ERR_FORMAT : e;
    }

    g_rec.cur = g_rec.pend;                        // step 3
    clear_pending();
    if (rec_commit() != MW_OK) {
        // The wallets are under new_key and storage still says "changing"
        // with both keys recoverable: the next unlock (either password)
        // finishes the job, and retry_pending() tries the write again.
        MW_LOGE("auth", "password change: final record write failed, will complete later");
    }
    return mw_secure_user_key_set(new_key);
}

// Checks `password` against the record. On success *key holds the key of
// the current password (after completing an interrupted change, if any).
// `cand` (may be NULL) receives the key the password derives with the
// current parameters, also when it is not the first user's: the key another
// user would have.
static mw_err_t check(const char* password, uint8_t key[32], uint8_t cand[32]) {
    uint8_t ver[VERIFIER_LEN], other[32];
    prog_stage(MW_AUTH_STAGE_CHECK,
               (uint64_t)g_rec.cur.rounds + (g_rec.changing ? g_rec.pend.rounds : 0));
    mw_err_t e = derive(password, &g_rec.cur, key, ver);
    if (cand) {
        if (e == MW_OK) memcpy(cand, key, 32);
        else            memset(cand, 0, 32);
    }
    bool ok = (e == MW_OK) && mw_ct_equal(ver, g_rec.cur.verifier, VERIFIER_LEN) != 0;

    if (g_rec.changing) {
        params_t next = g_rec.pend;
        if (ok) {
            // The old password: the new key comes out of wrap_new.
            wrap_key(g_rec.wrap_new, key, "wrap.new", other);
            MW_LOGI("auth", "completing an interrupted password change");
            e = switch_password(&next, key, other, true);
            memcpy(key, other, 32);
        } else if (derive(password, &next, key, ver) == MW_OK &&
                   mw_ct_equal(ver, next.verifier, VERIFIER_LEN)) {
            ok = true;
            wrap_key(g_rec.wrap_old, key, "wrap.old", other);
            MW_LOGI("auth", "completing an interrupted password change");
            e = switch_password(&next, other, key, true);
        }
        mw_memzero(&next, sizeof next);
    }
    mw_memzero(ver, sizeof ver);
    mw_memzero(other, sizeof other);
    if (!ok) {
        mw_memzero(key, 32);
        return (e == MW_OK) ? MW_ERR_DECRYPT : e;
    }
    if (e != MW_OK) mw_memzero(key, 32);
    return e;
}

// Brings an old record up to the current derivation (version 2, current
// round count, eFuse binding once available). Best effort: the unlock that
// triggered it has already succeeded, and on failure the old record stays.
static void maybe_upgrade(const char* password, const uint8_t key[32]) {
    bool bound = false;
    if (hw_available(&bound) != MW_OK) return;
    // Not the round count of a version-2 record: the other users' keys
    // depend on it (see the top of this file).
    const bool stale = g_rec.cur.version < 2 || (bound && !g_rec.cur.hw_bound);
    if (!stale) return;

    params_t next;
    uint8_t  new_key[32];
    prog_stage(MW_AUTH_STAGE_UPGRADE, MW_DEVICE_PW_ROUNDS);
    if (new_params(password, &next, new_key) == MW_OK) {
        MW_LOGI("auth", "upgrading the password record (v%u, %u rounds%s -> v2, %u rounds%s)",
                (unsigned)g_rec.cur.version, (unsigned)g_rec.cur.rounds,
                g_rec.cur.hw_bound ? ", eFuse" : "", (unsigned)next.rounds,
                next.hw_bound ? ", eFuse" : "");
        if (switch_password(&next, key, new_key, false) != MW_OK)
            MW_LOGE("auth", "password record upgrade failed; the old one stays valid");
    }
    mw_memzero(&next, sizeof next);
    mw_memzero(new_key, sizeof new_key);
}

// eFuse counter: no series left. Erased like at the attempt limit; the
// counter is stored at the limit first, so a power cut repeats it at the
// start. 0.3.36: no log line (masked wipe, see wipe_if_due).
static void efc_used_up(void) {
    if (g_rec.fails < wipe_at()) g_rec.fails = (uint8_t)wipe_at();
    (void)rec_commit();
    wipe_if_due();
}

mw_err_t mw_device_auth_verify(const char* password) {
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    retry_pending();
    if (!g_rec.present) return MW_ERR_NOT_SUPPORTED;
    // An empty submission (a stray Enter) is not an attempt. Any non-empty
    // string is: the 4..64 rule of set()/change() is not applied here.
    if (!password || !password[0]) return MW_ERR_INVALID_ARG;
    if (mw_device_auth_lockout_ms() > 0) return MW_ERR_ABORTED;

    if (g_rec.fails >= wipe_at()) { wipe_if_due(); return MW_ERR_ABORTED; }
    // 0.3.28/0.3.37: the eFuse counter (efuse_counter.h). Outside a series
    // kept in RTC memory, an attempt after a wrong one takes the series'
    // eFuse bit first, before it is counted and checked; without the bit
    // nothing is checked. Inside one, its attempt count raises ours (a flash
    // dump written back does not reset the wipe limit).
    uint8_t f = g_rec.fails;
    e = mw_efc_before_attempt(&f);
    if (e == MW_ERR_TOO_MANY) { efc_used_up(); return MW_ERR_ABORTED; }
    if (e != MW_OK) return e;
    if (f > g_rec.fails) {
        g_rec.fails = f;
        (void)rec_commit();
        if (g_rec.fails >= wipe_at()) { wipe_if_due(); return MW_ERR_ABORTED; }
        arm_lockout();
        if (mw_device_auth_lockout_ms() > 0) return MW_ERR_ABORTED;
    }
    // Counted before the check; a success may clear it again below.
    const attempt_t before = attempt_begin();

    uint8_t key[32], cand[32], newer[32];
    bool primary = true;
    const uint32_t t0 = mw_millis();
    e = check(password, key, cand);
    if (e == MW_ERR_DECRYPT && users_login_possible() && !mw_ct_is_zero(cand, 32)) {
        // Not the first user: another user when its directory exists. A
        // directory left "superseded" by an interrupted change hands over
        // the new key, under which the change is finished below.
        uint8_t info = 0;
        const mw_err_t pe = mw_wallet_store_user_probe(cand, &info, newer);
        if (pe == MW_OK) {
            if (info & MW_USER_SUPERSEDED) {
                (void)mw_secure_user_key_set(cand);
                mw_wallet_store_close();
                if (mw_wallet_store_rekey(cand, newer) == MW_OK) memcpy(cand, newer, 32);
                mw_secure_user_key_clear();
                mw_wallet_store_close();
            }
            if (info & MW_USER_PRIMARY) {
                // The first user's directory left behind by its own password
                // change: only the record's (new) password opens it.
                e = MW_ERR_DECRYPT;
            } else {
                primary = false;
                memcpy(key, cand, 32);
                e = MW_OK;
            }
        } else if (pe != MW_ERR_DECRYPT) {
            e = pe;                       // storage fault: not a wrong password
        }
    }
    // 0.3.21: not an account; the wipe password? (One HMAC of the key the
    // check derived anyway.) The hook erases everything and restarts.
    if (e == MW_ERR_DECRYPT && is_wipe_key(cand)) {
        mw_memzero(cand, sizeof cand);
        mw_memzero(newer, sizeof newer);
        mw_memzero(key, sizeof key);
        // 0.3.36: nothing logged - the hook silences the log before it
        // erases (the masked wipe must not show on UART0 / USB).
        if (g_duress_fn)    g_duress_fn();
        else if (g_wipe_fn) g_wipe_fn();
        // No hook (tests): reported like a wrong password.
        attempt_wrong();
        return MW_ERR_DECRYPT;
    }
    mw_memzero(cand, sizeof cand);
    mw_memzero(newer, sizeof newer);
    // For tuning MW_DEVICE_PW_ROUNDS on a given board (UART only: "[auth]"
    // lines never leave the device over USB).
    MW_LOGD("auth", "password check took %u ms (%u rounds)",
            (unsigned)(mw_millis() - t0), (unsigned)g_rec.cur.rounds);
    if (e == MW_ERR_DECRYPT) {
        mw_memzero(key, sizeof key);
        // 0.3.37: a wrong password outside a series burns its bit now.
        if (mw_efc_attempt_wrong(g_rec.fails) == MW_ERR_TOO_MANY) {
            efc_used_up();
            return MW_ERR_ABORTED;
        }
        attempt_wrong();
        return MW_ERR_DECRYPT;
    }
    if (e != MW_OK) {
        // Not a wrong password (eFuse unavailable, re-key failure): give the
        // attempt back.
        mw_memzero(key, sizeof key);
        attempt_back(before);
        return e;
    }

    e = mw_secure_user_key_set(key);
    if (e != MW_OK) { mw_memzero(key, sizeof key); return e; }
    mw_wallet_store_close();
    g_session_primary = primary;

    // What follows the check is shown as its own stage (0.3.2: it ran
    // without a progress before and looked like a hang).
    const uint32_t t1 = mw_millis();
    open_step(0);
    if (g_minimal) {
        MW_LOGE("auth", "recovery mode: account opened without any storage changes");
        attempt_ok(before, true);
        open_step(OPEN_STEPS);
        mw_memzero(key, sizeof key);
        return MW_OK;
    }
    if (primary) {
        // Firmware before v9 kept the directory in NVS: move it first, the
        // upgrade below re-keys the user's files.
        if (mw_wallet_store_migrate_legacy() != MW_OK)
            MW_LOGE("auth", "wallet directory not moved; will retry at the next unlock");
        (void)mw_wallet_store_mark_primary();
        maybe_upgrade(password, key);
    }
    open_step(1);
    if (mw_wallet_store_resume() != MW_OK)
        MW_LOGE("auth", "interrupted password change not finished; will retry");
    open_step(2);
    // Older formats of this account (v9.1 directory, per-wallet key image
    // files) to the current one.
    if (mw_wallet_store_upgrade() != MW_OK)
        MW_LOGE("auth", "account storage not converted; will retry at the next unlock");
    open_step(3);
    ws_prog_on(600, 800);
    (void)mw_wallet_store_decoys_ensure();
    ws_prog_off();
    open_step(4);
    // The counter was raised before the check, so it is always written
    // again. The unlock itself never depends on the
    // write: refusing it would lock the owner out; a failed write is
    // retried (retry_pending).
    attempt_ok(before, true);
    open_step(OPEN_STEPS);
    MW_LOGD("auth", "account opened in %u ms after the check", (unsigned)(mw_millis() - t1));
    mw_memzero(key, sizeof key);
    return MW_OK;
}

// Checks that `password` is the logged-in user's (re-authentication for a
// password change or for deleting the user). Counted like an unlock.
// *key receives the user's key.
static mw_err_t session_check(const char* password, uint8_t key[32]) {
    uint8_t cur[32], cand[32];
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    retry_pending();
    if (!g_rec.present) return MW_ERR_NOT_SUPPORTED;
    if (!password || !password[0]) return MW_ERR_INVALID_ARG;
    if (mw_secure_user_key_copy(cur) != MW_OK) return MW_ERR_NOT_SUPPORTED;
    if (mw_device_auth_lockout_ms() > 0 || g_rec.fails >= wipe_at()) {
        mw_memzero(cur, sizeof cur);
        wipe_if_due();
        return MW_ERR_ABORTED;
    }
    const attempt_t before = attempt_begin();

    e = check(password, key, cand);
    if (g_session_primary) {
        if (e == MW_OK && !mw_ct_equal(key, cur, 32)) e = MW_ERR_DECRYPT;
    } else if (e == MW_OK || e == MW_ERR_DECRYPT) {
        // Another user's password (even the first user's) is not this one.
        e = (!mw_ct_is_zero(cand, 32) && mw_ct_equal(cand, cur, 32)) ? MW_OK : MW_ERR_DECRYPT;
        if (e == MW_OK) memcpy(key, cand, 32);
    }
    // check() may have finished an interrupted change of the first user and
    // installed its key (and loaded its directory): the session key stays
    // what it was, and its directory is read again from storage.
    (void)mw_secure_user_key_set(cur);
    mw_wallet_store_close();
    mw_memzero(cur, sizeof cur);
    mw_memzero(cand, sizeof cand);
    if (e == MW_ERR_DECRYPT) {
        mw_memzero(key, 32);
        attempt_wrong();
        return e;
    }
    if (e != MW_OK) {
        mw_memzero(key, 32);
        attempt_back(before);
        return e;
    }
    attempt_ok(before, false);
    return MW_OK;
}

// The key `password` would have with the current parameters, and whether
// it is taken: the first user's password or an existing directory.
static mw_err_t key_for_new(const char* password, uint8_t key[32], params_t* next) {
    uint8_t ver[VERIFIER_LEN];
    mw_err_t e;
    if (next) {
        e = new_params(password, next, key);
        memcpy(ver, next->verifier, VERIFIER_LEN);
    } else {
        e = derive(password, &g_rec.cur, key, ver);
    }
    if (e == MW_OK && g_rec.present && mw_ct_equal(ver, g_rec.cur.verifier, VERIFIER_LEN))
        e = MW_ERR_EXISTS;
    if (e == MW_OK && is_wipe_key(key)) e = MW_ERR_EXISTS;   // 0.3.21
    if (e == MW_OK) {
        const mw_err_t pe = mw_wallet_store_user_probe(key, NULL, NULL);
        if (pe == MW_OK)                e = MW_ERR_EXISTS;
        else if (pe != MW_ERR_DECRYPT)  e = pe;      // storage fault
    }
    // "Taken" tells that some user has this password: as much as a login
    // guess, so it costs a guess (counter and delay).
    if (e == MW_ERR_EXISTS) attempt_failed_now();
    mw_memzero(ver, sizeof ver);
    if (e != MW_OK) mw_memzero(key, 32);
    return e;
}

mw_err_t mw_device_auth_change(const char* old_password, const char* new_password) {
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    if (!g_rec.present) return MW_ERR_NOT_SUPPORTED;
    if (!password_ok(new_password)) return MW_ERR_INVALID_ARG;
    if (!mw_secure_user_key_present()) {
        // Not logged in (tests, or a caller outside the shell): log in first.
        e = mw_device_auth_verify(old_password);
        if (e != MW_OK) return e;
    }

    uint8_t old_key[32], new_key[32];
    params_t next;
    memset(&next, 0, sizeof next);
    prog_stage(MW_AUTH_STAGE_NEW, (uint64_t)g_rec.cur.rounds * 2u);
    e = session_check(old_password, old_key);
    if (e == MW_OK) {
        if (g_session_primary) {
            e = key_for_new(new_password, new_key, &next);
            if (e == MW_OK) e = switch_password(&next, old_key, new_key, false);
        } else {
            e = key_for_new(new_password, new_key, NULL);
            if (e == MW_OK) {
                prog_stage(MW_AUTH_STAGE_REKEY, 1);
                e = mw_wallet_store_rekey(old_key, new_key);
                prog_finish();
                if (e == MW_ERR_DECRYPT) e = MW_ERR_FORMAT;
            }
        }
    }
    mw_memzero(old_key, sizeof old_key);
    mw_memzero(new_key, sizeof new_key);
    mw_memzero(&next, sizeof next);
    return e;
}

mw_err_t mw_device_auth_add_user(const char* password, const char* name) {
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    if (!mw_secure_user_key_present()) return MW_ERR_NOT_SUPPORTED;
    if (!users_possible()) return MW_ERR_NOT_SUPPORTED;
    if (!password_ok(password)) return MW_ERR_INVALID_ARG;
    if (mw_device_auth_lockout_ms() > 0) return MW_ERR_ABORTED;
    if (!mw_wallet_store_slot_free()) return MW_ERR_TOO_MANY;

    uint8_t key[32];
    prog_stage(MW_AUTH_STAGE_NEW, g_rec.cur.rounds);
    e = key_for_new(password, key, NULL);
    prog_finish();
    if (e == MW_OK) e = mw_wallet_store_user_create(key, name);
    mw_memzero(key, sizeof key);
    if (e == MW_OK) MW_LOGI("auth", "user added");
    return e;
}

mw_err_t mw_device_auth_delete_user(const char* password) {
    uint8_t key[32];
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    if (g_rec.changing) return MW_ERR_NOT_SUPPORTED;
    prog_stage(MW_AUTH_STAGE_CHECK, g_rec.cur.rounds);
    e = session_check(password, key);
    mw_memzero(key, sizeof key);
    if (e != MW_OK) return e;
    ws_prog_on(0, 1000);
    e = mw_wallet_store_user_destroy();
    ws_prog_off();
    if (e != MW_OK) return e;
    if (g_session_primary) {
        // The record stays (its salt and round count are every user's), but
        // no password matches its verifier any more.
        mw_random_bytes(g_rec.cur.verifier, VERIFIER_LEN);
        e = rec_commit();
    }
    MW_LOGI("auth", "user deleted");
    mw_device_auth_forget();
    return e;
}

mw_err_t mw_device_auth_check(const char* password) {
    uint8_t key[32];
    const mw_err_t e = session_check(password, key);
    mw_memzero(key, sizeof key);
    return e;
}

// ---- eFuse counter (0.3.28, efuse_counter.h) --------------------------------
// Both burn eFuse bits for good: the logged-in account's password first,
// checked and counted like mw_device_auth_check().
mw_err_t mw_device_auth_efc_enable(const char* password) {
    uint8_t key[32];
    if (mw_efc_state(NULL) != MW_EFC_OFFERED) return MW_ERR_NOT_SUPPORTED;
    if (!mw_efc_power_ok()) return MW_ERR_RANGE;
    mw_err_t e = session_check(password, key);
    mw_memzero(key, sizeof key);
    if (e == MW_OK) e = mw_efc_enable();
    return e;
}

mw_err_t mw_device_auth_efc_off(const char* password) {
    uint8_t key[32];
    if (mw_efc_state(NULL) != MW_EFC_ACTIVE) return MW_ERR_NOT_SUPPORTED;
    if (!mw_efc_arb() && !mw_efc_power_ok()) return MW_ERR_RANGE;
    mw_err_t e = session_check(password, key);
    mw_memzero(key, sizeof key);
    if (e == MW_OK) e = mw_efc_turn_off();
    return e;
}

// ---- wipe password (0.3.21, see the top of this file) ----------------------
mw_err_t mw_device_auth_wipe_set(const char* password, const char* wipe_pw) {
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    if (!mw_secure_user_key_present() || !users_possible()) return MW_ERR_NOT_SUPPORTED;
    if (!password_ok(wipe_pw) || mw_device_pw_is_reset_phrase(wipe_pw)) return MW_ERR_INVALID_ARG;
    uint8_t key[32];
    prog_stage(MW_AUTH_STAGE_NEW, (uint64_t)g_rec.cur.rounds * 2u);
    e = session_check(password, key);
    mw_memzero(key, sizeof key);
    if (e == MW_OK) {
        // The same wipe password again is fine; any account's is taken.
        uint8_t ver[VERIFIER_LEN];
        e = derive(wipe_pw, &g_rec.cur, key, ver);
        if (e == MW_OK && !is_wipe_key(key)) {
            if (mw_ct_equal(ver, g_rec.cur.verifier, VERIFIER_LEN)) {
                e = MW_ERR_EXISTS;
            } else {
                const mw_err_t pe = mw_wallet_store_user_probe(key, NULL, NULL);
                if (pe == MW_OK)               e = MW_ERR_EXISTS;
                else if (pe != MW_ERR_DECRYPT) e = pe;
            }
            if (e == MW_ERR_EXISTS) attempt_failed_now();   // as in key_for_new()
        }
        mw_memzero(ver, sizeof ver);
    }
    prog_finish();
    if (e == MW_OK) {
        uint8_t old[WIPE_TAG_LEN];
        memcpy(old, g_rec.wipe_tag, WIPE_TAG_LEN);
        wipe_tag_of(key, g_rec.wipe_tag);
        e = rec_commit();
        if (e != MW_OK) memcpy(g_rec.wipe_tag, old, WIPE_TAG_LEN);
        mw_memzero(old, sizeof old);
        // 0.3.36: not logged (whether a wipe password exists stays hidden).
    }
    mw_memzero(key, sizeof key);
    return e;
}

mw_err_t mw_device_auth_wipe_clear(const char* password) {
    mw_err_t e = ensure_loaded();
    if (e != MW_OK) return e;
    if (!mw_secure_user_key_present() || !g_rec.present) return MW_ERR_NOT_SUPPORTED;
    uint8_t key[32];
    prog_stage(MW_AUTH_STAGE_CHECK, g_rec.cur.rounds);
    e = session_check(password, key);
    prog_finish();
    mw_memzero(key, sizeof key);
    if (e != MW_OK) return e;
    // New random filler: looks the same as "never set".
    mw_random_bytes(g_rec.wipe_tag, WIPE_TAG_LEN);
    e = rec_commit();
    // 0.3.36: not logged (whether a wipe password exists stays hidden).
    return e;
}

void mw_device_auth_set_duress_hook(mw_device_auth_wipe_fn fn) { g_duress_fn = fn; }

bool mw_device_auth_users_possible(void) {
    return ensure_loaded() == MW_OK && users_possible();
}

void mw_device_auth_forget(void) {
    retry_pending();
    mw_secure_user_key_clear();
    mw_wallet_store_close();
    g_session_primary = false;
}

mw_err_t mw_device_auth_erase(void) {
    mw_secure_user_key_clear();
    mw_wallet_store_close();
    g_session_primary = false;
    memset(&g_rec, 0, sizeof g_rec);
    g_next_allowed_ms = 0;
    g_save_pending    = false;
    g_logged_since_boot = false;
    g_corrupt = false;
    g_loaded = true;
    mw_efc_series_drop();                    // 0.3.37
    mw_err_t e = mw_store_blob_erase(REC_KEY);
    return (e == MW_OK || e == MW_ERR_IO) ? MW_OK : e;   // "not found" is fine
}
