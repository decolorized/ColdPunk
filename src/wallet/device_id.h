// ============================================================================
// Device ID and authenticity challenge (0.3.21, 2026-12-01).
//
// Shown before the login, so it may only depend on what the chip itself
// holds: the eFuse HMAC key (secure_storage.h). Nothing of any account, its
// password or its wallets goes in.
//
//   ID         HMAC(eFuse, "mw.devid.v1" 0x00) -> SHA-256("mw.devid.out" ||
//              mac) -> first 4 bytes as "XXXX-XXXX". Same on every boot and
//              after a factory reset; different on every chip.
//   challenge  HMAC(eFuse, "mw.devid.chal.v1" 0x00 || SHA-256(phrase)) ->
//              SHA-256("mw.devid.chal.out" || mac) -> first 16 bytes as eight
//              groups of four hex digits. Any phrase, also an empty one.
//              The owner writes down the answers to a few private phrases;
//              a device that gives the same answers later holds the same
//              eFuse key, i.e. it is the same chip (not a look-alike).
//
// Why this is safe to offer to anyone holding the device:
//   - The messages start with their own tags ("mw.devid..."), different
//     from every other use of the eFuse key (password KDF "mw.pw.hw...",
//     passphrase KDF, decoy tags "mw.decoy.v1", sealing labels, which are
//     plain strings without a 0x00). The answer is never the raw HMAC of a
//     message another part of the firmware uses, so the oracle gives no help
//     with guessing a password off the device or with forging a decoy.
//   - The output goes through SHA-256 once more: even the HMAC value of the
//     challenge message itself never leaves the device.
//   - The phrase is hashed first, so any length is fine and nothing of it
//     is kept.
//
// MW_ERR_NOT_SUPPORTED when the eFuse key is not provisioned (bring-up):
// a public fallback key would make the ID the same on every board.
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_DEVICE_ID_H
#define MW_DEVICE_ID_H

#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MW_DEVICE_ID_STR       10   // "XXXX-XXXX" + NUL
#define MW_DEVICE_CHAL_BYTES   16
#define MW_DEVICE_CHAL_STR     40   // 8 groups of 4 hex digits, 7 spaces, NUL
#define MW_DEVICE_CHAL_MAX_IN  256  // longest phrase the UI takes

// "XXXX-XXXX" (upper-case hex). The result is cached after the first call.
mw_err_t mw_device_id(char out[MW_DEVICE_ID_STR]);
// The answer to `phrase` (NUL-terminated, may be ""), raw and as text
// "XXXX XXXX ... XXXX". Either output may be NULL.
mw_err_t mw_device_challenge(const char* phrase, uint8_t raw[MW_DEVICE_CHAL_BYTES],
                             char text[MW_DEVICE_CHAL_STR]);

#ifdef __cplusplus
}
#endif
#endif
