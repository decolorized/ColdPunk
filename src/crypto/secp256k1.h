// Minimal secp256k1 for BIP-32 key derivation only (Cake Wallet / Unstoppable
// "BIP-39 Monero" seeds derive m/44'/128'/0'/0/0 on secp256k1).
//
// Only what BIP-32 private derivation needs: the compressed public key of a
// private key (for non-hardened children) and private-key tweak addition
// mod n. No signing, no verification, no parsing of foreign points.
#ifndef MW_SECP256K1_H
#define MW_SECP256K1_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// 1 when 0 < k < n (big-endian 32 bytes), else 0.
int mw_secp256k1_seckey_ok(const uint8_t k[32]);

// out = 33-byte SEC1 compressed public key of k (big-endian). Returns 0 on
// success, -1 when k is not a valid private key.
int mw_secp256k1_pubkey(const uint8_t k[32], uint8_t out[33]);

// k = (k + t) mod n. Returns 0 on success; -1 when t >= n or the result is
// zero (BIP-32: that child index is invalid). k is left unchanged on error.
int mw_secp256k1_seckey_tweak_add(uint8_t k[32], const uint8_t t[32]);

#ifdef __cplusplus
}
#endif
#endif
