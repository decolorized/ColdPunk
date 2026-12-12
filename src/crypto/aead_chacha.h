// ChaCha20-Poly1305 AEAD, RFC 8439 (IETF: 96-bit nonce, 32-bit block
// counter), and HKDF-SHA256 (RFC 5869). Used by the audio link session
// (CPA1, tools/docs/audio_link.md §10). Not the Monero ChaCha of chacha.h,
// which has an 8-byte IV and no authenticator.
//
// SPDX-License-Identifier: MIT
#ifndef MW_AEAD_CHACHA_H
#define MW_AEAD_CHACHA_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MW_AEAD_KEY_LEN   32
#define MW_AEAD_NONCE_LEN 12
#define MW_AEAD_TAG_LEN   16

// ct = encrypt(pt), tag appended (ct has len + 16 bytes). ct may alias pt.
void mw_aead_chacha_seal(const uint8_t key[MW_AEAD_KEY_LEN],
                         const uint8_t nonce[MW_AEAD_NONCE_LEN],
                         const uint8_t* aad, size_t aad_len,
                         const uint8_t* pt, size_t len, uint8_t* ct);

// Verifies the tag (constant time) and decrypts. ct_len includes the tag.
// Returns 0 on success, -1 on a bad tag (pt is then zeroed). pt may alias ct.
int  mw_aead_chacha_open(const uint8_t key[MW_AEAD_KEY_LEN],
                         const uint8_t nonce[MW_AEAD_NONCE_LEN],
                         const uint8_t* aad, size_t aad_len,
                         const uint8_t* ct, size_t ct_len, uint8_t* pt);

// Raw pieces, exposed for the RFC test vectors.
void mw_chacha20_ietf(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                      const uint8_t* in, size_t len, uint8_t* out);
void mw_poly1305(uint8_t tag[16], const uint8_t* msg, size_t len, const uint8_t key[32]);

// HKDF-SHA256.
void mw_hkdf_extract(uint8_t prk[32], const uint8_t* salt, size_t salt_len,
                     const uint8_t* ikm, size_t ikm_len);
void mw_hkdf_expand(uint8_t* out, size_t out_len, const uint8_t prk[32],
                    const uint8_t* info, size_t info_len);

#ifdef __cplusplus
}
#endif
#endif
