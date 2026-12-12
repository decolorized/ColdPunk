// ============================================================================
// eFuse counter of wrong-password series (0.3.28, owner's request
// 2026-12-01). Optional, OFF by default. See efuse_counter.c for the rules
// and tools/docs/efuse_counter.md for the owner's description.
//
// What it closes: the failed-attempt counter lives in flash (devauth record),
// so whoever has a raw dump of the flash (a backup on SD, a cable dump) can
// write it back and get a fresh counter. eFuse bits cannot be written back.
//
// Where: the 16-bit SECURE_VERSION field of eFuse BLOCK0 - the only field of
// the ESP32-S3 whose bits can be burned one by one (BLOCK1..10 are RS-coded,
// written once). ESP-IDF anti-rollback uses the same field, so the two can
// never be on together (build scripts, a compile-time #error, and the checks
// below). Key blocks are never touched.
//
// Bits (unary, counted with popcount like ESP-IDF):
//   0        never enabled
//   1        enabled (the enable burns this one: it cannot be undone by
//            writing old flash back)
//   2..15    one bit per series of wrong passwords (MW_EFC_SERIES = 14)
//   16       turned off for good (turning off burns everything that is left)
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_EFUSE_COUNTER_H
#define MW_EFUSE_COUNTER_H

#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MW_EFC_BITS        16      // SECURE_VERSION on the ESP32-S3
#define MW_EFC_SERIES      14      // bits 2..15
#define MW_EFC_FORCE_LEFT  5       // after a login with this many left or
                                   // fewer the owner must turn it off
#define MW_EFC_MIN_BATTERY 30      // % for a burn without USB

typedef enum {
    MW_EFC_UNAVAILABLE = 0,   // cannot be enabled (see the MW_EFC_WHY_* bits)
    MW_EFC_OFFERED,           // can be enabled
    MW_EFC_ACTIVE,            // counting
    MW_EFC_OFF                // turned off; never again on this chip
} mw_efc_state_t;

// Why it cannot be enabled (bits; several can be set).
#define MW_EFC_WHY_NO_SB  0x01    // Secure Boot is off
#define MW_EFC_WHY_NO_FE  0x02    // flash encryption is off
#define MW_EFC_WHY_ARB    0x04    // anti-rollback is (or may be) active
#define MW_EFC_WHY_USED   0x08    // SECURE_VERSION is not empty
#define MW_EFC_WHY_WRDIS  0x10    // SECURE_VERSION is write-protected
#define MW_EFC_WHY_HW     0x20    // eFuse not readable (host without a chip)

mw_efc_state_t mw_efc_state(unsigned* why);
// Series left before the device erases itself; -1 when not active.
int  mw_efc_left(void);
// Burned bits (0..16), -1 when unreadable.
int  mw_efc_count(void);
// The anti-rollback signal (efuse_counter_esp32.cpp: the bootloader's
// marker, the app's secure_version). While it is set nothing is burned.
bool mw_efc_arb(void);
// Power is good enough for a burn (USB, or the battery at MW_EFC_MIN_BATTERY,
// or a board without a fuel gauge).
bool mw_efc_power_ok(void);
// The next password attempt (with `fails` wrong ones before it) will burn a
// bit BEFORE the check (no valid series, and failed attempts or a flash
// rollback seen): the shell says so and asks the on-screen code.
bool mw_efc_next_burns(uint8_t fails);
// The next attempt may burn (before or right after the check): it needs the
// power for a burn (mw_efc_power_ok), or it is not checked at all.
bool mw_efc_attempt_needs_power(void);
// Wrong attempts of the series kept in RTC memory (0 without one).
uint8_t mw_efc_series_fails(void);
// After a correct login: active and (MW_EFC_FORCE_LEFT or fewer left, or the
// anti-rollback signal): the owner has to turn it off, no way around.
bool mw_efc_must_turn_off(void);

// ---- device_auth.c ----------------------------------------------------------
// Before a login attempt is counted and checked. *fails: the flash counter;
// raised to the series' count from RTC memory when that is larger. MW_OK: go on.
//   MW_ERR_TOO_MANY  no series left: the caller erases the device
//   MW_ERR_RANGE     a bit may be due and the power is too low: nothing checked
//   MW_ERR_IO        a bit was due and the burn failed: nothing checked
mw_err_t mw_efc_before_attempt(uint8_t* fails);
// The attempt is counted (flash counter now `fails`): the series in RTC
// memory gets the same count, before the check.
void     mw_efc_attempt_counted(uint8_t fails);
// The password was wrong: without a valid series its bit is burned now and
// the series opened. MW_ERR_TOO_MANY: no series left (erase); other errors:
// the bit could not be burned (the next attempt burns before the check).
mw_err_t mw_efc_attempt_wrong(uint8_t fails);
// A correct password (login or re-check) or a new password: the series is
// over and the eFuse count is remembered as "seen".
void     mw_efc_attempt_ok(void);
// The password record is gone (factory reset): the series is dropped.
void     mw_efc_series_drop(void);
// Enabling / turning off; the caller has checked the password already
// (mw_device_auth_efc_enable / _off). MW_ERR_NOT_SUPPORTED: not in a state
// that allows it; MW_ERR_RANGE: power; MW_ERR_IO: burn or record failed.
mw_err_t mw_efc_enable(void);
mw_err_t mw_efc_turn_off(void);

// ---- platform (efuse_counter_esp32.cpp / efuse_counter_host.c) ------------
#define MW_EFC_HW_SB     0x01
#define MW_EFC_HW_FE     0x02
#define MW_EFC_HW_WRDIS  0x04
#define MW_EFC_HW_ARB    0x08
int      mw_efc_hw_count(void);          // popcount of SECURE_VERSION, -1 error
mw_err_t mw_efc_hw_burn(int n);          // burn the next n zero bits
unsigned mw_efc_hw_flags(void);          // MW_EFC_HW_*
bool     mw_efc_hw_power_ok(void);
// RTC_NOINIT memory for the series (survives restarts, not a power cut).
#define MW_EFC_RTC_LEN   24
void     mw_efc_hw_rtc_read(uint8_t out[MW_EFC_RTC_LEN]);
void     mw_efc_hw_rtc_write(const uint8_t in[MW_EFC_RTC_LEN]);

#ifdef MW_HOST_BUILD
// Tests: the emulated chip.
void mw_efc_host_set(int count, unsigned flags);
void mw_efc_host_power(bool ok);
void mw_efc_host_fail_burns(int n);      // the next n burns fail
int  mw_efc_host_burns(void);            // burn calls so far
void mw_efc_host_reboot(void);           // restart: RTC memory kept
void mw_efc_host_power_cycle(void);      // power cut: RTC memory lost
#endif

#ifdef __cplusplus
}
#endif
#endif
