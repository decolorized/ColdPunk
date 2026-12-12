// X25519 (RFC 7748) for the audio link session (CPA1, tools/docs/audio_link.md
// §10). Constant time: Montgomery ladder over GF(2^255-19) with conditional
// swaps, no secret-dependent branches or table lookups (TweetNaCl layout).
//
// SPDX-License-Identifier: MIT
#ifndef MW_X25519_H
#define MW_X25519_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MW_X25519_LEN 32

// out = X25519(scalar, point). The scalar is clamped as RFC 7748 says.
void mw_x25519(uint8_t out[MW_X25519_LEN], const uint8_t scalar[MW_X25519_LEN],
               const uint8_t point[MW_X25519_LEN]);
// out = X25519(scalar, 9): the public key of `scalar`.
void mw_x25519_base(uint8_t out[MW_X25519_LEN], const uint8_t scalar[MW_X25519_LEN]);

#ifdef __cplusplus
}
#endif
#endif
