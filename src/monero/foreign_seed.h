// Seeds made by other wallets -> the Monero wallet those wallets show.
//
// Researched 2026-12-04 from the wallets' own source code; every scheme below
// is checked against published vectors in tools/test/test_foreign_seed.c.
//
//  Trezor (Model One/T/Safe, Trezor Suite), BIP-39 12/18/24 words:
//      seed  = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" + passphrase, 2048)
//      k     = SLIP-10 ed25519 private key at m/44'/128'/account'
//      spend = sc_reduce32(k), view = sc_reduce32(keccak256(spend))
//      (trezor-firmware core/src/apps/monero/misc.py get_creds() and
//       xmr/monero.py generate_monero_keys(); curve "ed25519", SLIP-44 128)
//
//  Trezor SLIP-39 (Shamir, 20 or 33 words, "single share" or several):
//      master secret = SLIP-39 combine + decrypt(passphrase)
//      then the same SLIP-10 ed25519 path with the master secret as the seed.
//
//  Cake Wallet (BIP-39 Monero wallets, "Exodus style") and Unstoppable Wallet
//  (MoneroKit Android + iOS, CakeWalletStyleConverter / legacySeedFromBip39):
//      seed  = BIP-39 seed as above (passphrase goes into PBKDF2)
//      k     = BIP-32 secp256k1 private key at m/44'/128'/account'/0/0
//      spend = k (its 32 bytes read little-endian) mod l, i.e. sc_reduce32(k)
//      -> encoded as the legacy 25-word Monero seed, restored with no offset.
//
//  Ledger (Nano S/X/S Plus/Stax/Flex, Monero app; LedgerHQ/app-monero
//  src/monero_init.c monero_init_private_key()), BIP-39 24 (or 12/18) words:
//      seed  = BIP-39 seed as above (Ledger passphrase goes into PBKDF2)
//      k     = BIP-32 secp256k1 private key at m/44'/128'/account'/0/0
//              (the same node as Cake, but then hashed:)
//      spend = sc_reduce32(keccak256(k)), view = sc_reduce32(keccak256(spend))
//
// All of them end in a 32-byte legacy seed (already reduced mod l): stored as
// MW_SEED_MONERO_LEGACY it gives exactly the keys the other wallet uses, and
// its 25-word phrase restores the same wallet in Feather / monero-cli.
#ifndef MW_FOREIGN_SEED_H
#define MW_FOREIGN_SEED_H

#include "monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---------------- BIP-39 (English) ----------------------------------------
// Word indices are into the BIP-39 English list, which is the polyseed list
// (MW_WL_BIP39_EN in wordlist.h).
#define MW_BIP39_WORDS_MIN 12
#define MW_BIP39_WORDS_MAX 24

// MW_ERR_NUM_WORDS unless n is 12, 15, 18, 21 or 24; MW_ERR_CHECKSUM when
// the SHA-256 checksum bits do not match.
mw_err_t mw_bip39_check(const uint16_t* idx, int n);

// Checks the phrase, then seed = PBKDF2-HMAC-SHA512 (2048 rounds). The
// passphrase must already be NFKD (plain ASCII from the keyboard is).
mw_err_t mw_bip39_seed(const uint16_t* idx, int n, const char* passphrase,
                       uint8_t seed[64]);

// ---------------- HD derivation -------------------------------------------
#define MW_HD_HARDENED 0x80000000u
#define MW_HD_MAX_DEPTH 8

// SLIP-10 ed25519: every index is hardened (the flag is added if missing).
// key_out = the 32-byte private key of the last node.
mw_err_t mw_slip10_ed25519(const uint8_t* seed, size_t seed_len,
                           const uint32_t* path, int depth, uint8_t key_out[32],
                           uint8_t chain_out[32]);

// BIP-32 secp256k1, hardened and normal indices. MW_ERR_RANGE for the
// (astronomically unlikely) invalid child.
mw_err_t mw_bip32_secp256k1(const uint8_t* seed, size_t seed_len,
                            const uint32_t* path, int depth, uint8_t key_out[32],
                            uint8_t chain_out[32]);

// ---------------- wallet schemes ------------------------------------------
typedef enum {
    MW_FOREIGN_TREZOR = 0,   // SLIP-10 ed25519 m/44'/128'/account'
    MW_FOREIGN_CAKE   = 1,   // BIP-32 secp256k1 m/44'/128'/account'/0/0 (Cake, Unstoppable)
    MW_FOREIGN_LEDGER = 2    // same node, spend = sc_reduce32(keccak256(k))
} mw_foreign_scheme_t;

// seed: the 64-byte BIP-39 seed, or the 16/32-byte SLIP-39 master secret
// (Trezor only). legacy_out: 32 bytes, reduced mod l = MW_SEED_MONERO_LEGACY
// material.
mw_err_t mw_foreign_to_legacy(mw_foreign_scheme_t scheme, const uint8_t* seed,
                              size_t seed_len, uint32_t account,
                              uint8_t legacy_out[32]);

#ifdef __cplusplus
}
#endif
#endif
