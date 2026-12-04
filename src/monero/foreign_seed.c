// Seeds made by other wallets (see foreign_seed.h for the schemes).
#include "foreign_seed.h"

#include <string.h>

#include "../crypto/ed25519.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../crypto/secp256k1.h"
#include "../data/wordlist.h"

// ------------------------------------------------------------------ BIP-39
static int bip39_count_ok(int n) {
    return n >= MW_BIP39_WORDS_MIN && n <= MW_BIP39_WORDS_MAX && n % 3 == 0;
}

mw_err_t mw_bip39_check(const uint16_t* idx, int n) {
    if (idx == NULL) return MW_ERR_INVALID_ARG;
    if (!bip39_count_ok(n)) return MW_ERR_NUM_WORDS;
    for (int i = 0; i < n; i++) {
        if (idx[i] >= 2048u) return MW_ERR_UNKNOWN_WORD;
    }
    const int total_bits = n * 11;
    const int cs_bits    = n / 3;              // = ENT / 32
    const int ent_bytes  = (total_bits - cs_bits) / 8;

    uint8_t buf[33];                            // 24 words = 264 bits
    memset(buf, 0, sizeof(buf));
    for (int i = 0; i < n; i++) {
        for (int b = 0; b < 11; b++) {
            if ((idx[i] >> (10 - b)) & 1u) {
                const int bit = i * 11 + b;
                buf[bit >> 3] |= (uint8_t)(0x80u >> (bit & 7));
            }
        }
    }
    uint8_t h[32];
    mw_sha256(buf, (size_t)ent_bytes, h);
    const uint8_t mask = (uint8_t)(0xFFu << (8 - cs_bits));
    const int ok = ((buf[ent_bytes] ^ h[0]) & mask) == 0;
    mw_memzero(buf, sizeof(buf));
    mw_memzero(h, sizeof(h));
    return ok ? MW_OK : MW_ERR_CHECKSUM;
}

mw_err_t mw_bip39_seed(const uint16_t* idx, int n, const char* passphrase,
                       uint8_t seed[64]) {
    if (seed == NULL) return MW_ERR_INVALID_ARG;
    mw_err_t e = mw_bip39_check(idx, n);
    if (e != MW_OK) return e;

    const mw_wordlist_t* wl = mw_wordlist(MW_WL_BIP39_EN);
    if (wl == NULL) return MW_ERR_NOT_SUPPORTED;

    char phrase[MW_BIP39_WORDS_MAX * 9 + 1];   // words are <= 8 letters
    size_t len = 0;
    for (int i = 0; i < n; i++) {
        const char* w = mw_wordlist_word(wl, idx[i]);
        const size_t wl_len = w ? strlen(w) : 0;
        if (wl_len == 0 || len + wl_len + 1 >= sizeof(phrase)) {
            mw_memzero(phrase, sizeof(phrase));
            return MW_ERR_FORMAT;
        }
        if (i) phrase[len++] = ' ';
        memcpy(phrase + len, w, wl_len);
        len += wl_len;
    }
    phrase[len] = '\0';

    // salt = "mnemonic" + passphrase
    const size_t pp_len = passphrase ? strlen(passphrase) : 0;
    uint8_t salt[8 + 256];
    if (pp_len > sizeof(salt) - 8) {
        mw_memzero(phrase, sizeof(phrase));
        return MW_ERR_RANGE;
    }
    memcpy(salt, "mnemonic", 8);
    if (pp_len) memcpy(salt + 8, passphrase, pp_len);

    mw_pbkdf2_sha512((const uint8_t*)phrase, len, salt, 8 + pp_len, 2048, seed, 64);

    mw_memzero(phrase, sizeof(phrase));
    mw_memzero(salt, sizeof(salt));
    return MW_OK;
}

// ------------------------------------------------------------------ HD
static void ser32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24); out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);  out[3] = (uint8_t)v;
}

mw_err_t mw_slip10_ed25519(const uint8_t* seed, size_t seed_len,
                           const uint32_t* path, int depth, uint8_t key_out[32],
                           uint8_t chain_out[32]) {
    if (seed == NULL || key_out == NULL || depth < 0 || depth > MW_HD_MAX_DEPTH ||
        (depth > 0 && path == NULL)) {
        return MW_ERR_INVALID_ARG;
    }
    static const char curve[] = "ed25519 seed";
    uint8_t I[64], data[37];
    mw_hmac_sha512((const uint8_t*)curve, sizeof(curve) - 1, seed, seed_len, I);
    for (int d = 0; d < depth; d++) {
        data[0] = 0x00;
        memcpy(data + 1, I, 32);                 // k_par
        ser32(data + 33, path[d] | MW_HD_HARDENED);
        uint8_t c[32];
        memcpy(c, I + 32, 32);                   // c_par
        mw_hmac_sha512(c, 32, data, sizeof(data), I);
        mw_memzero(c, sizeof(c));
    }
    memcpy(key_out, I, 32);
    if (chain_out) memcpy(chain_out, I + 32, 32);
    mw_memzero(I, sizeof(I));
    mw_memzero(data, sizeof(data));
    return MW_OK;
}

mw_err_t mw_bip32_secp256k1(const uint8_t* seed, size_t seed_len,
                            const uint32_t* path, int depth, uint8_t key_out[32],
                            uint8_t chain_out[32]) {
    if (seed == NULL || key_out == NULL || depth < 0 || depth > MW_HD_MAX_DEPTH ||
        (depth > 0 && path == NULL)) {
        return MW_ERR_INVALID_ARG;
    }
    static const char curve[] = "Bitcoin seed";
    uint8_t I[64], data[37], k[32], c[32];
    mw_err_t e = MW_OK;
    mw_hmac_sha512((const uint8_t*)curve, sizeof(curve) - 1, seed, seed_len, I);
    memcpy(k, I, 32);
    memcpy(c, I + 32, 32);
    if (!mw_secp256k1_seckey_ok(k)) { e = MW_ERR_RANGE; goto done; }

    for (int d = 0; d < depth; d++) {
        if (path[d] & MW_HD_HARDENED) {
            data[0] = 0x00;
            memcpy(data + 1, k, 32);
        } else if (mw_secp256k1_pubkey(k, data) != 0) {
            e = MW_ERR_RANGE;
            goto done;
        }
        ser32(data + 33, path[d]);
        mw_hmac_sha512(c, 32, data, sizeof(data), I);
        if (mw_secp256k1_seckey_tweak_add(k, I) != 0) { e = MW_ERR_RANGE; goto done; }
        memcpy(c, I + 32, 32);
    }
    memcpy(key_out, k, 32);
    if (chain_out) memcpy(chain_out, c, 32);

done:
    mw_memzero(I, sizeof(I));
    mw_memzero(data, sizeof(data));
    mw_memzero(k, sizeof(k));
    mw_memzero(c, sizeof(c));
    return e;
}

// ------------------------------------------------------------------ schemes
mw_err_t mw_foreign_to_legacy(mw_foreign_scheme_t scheme, const uint8_t* seed,
                              size_t seed_len, uint32_t account,
                              uint8_t legacy_out[32]) {
    if (seed == NULL || legacy_out == NULL || seed_len < 16 || seed_len > 64 ||
        account >= MW_HD_HARDENED) {
        return MW_ERR_INVALID_ARG;
    }
    uint8_t  k[32];
    mw_err_t e;
    if (scheme == MW_FOREIGN_TREZOR) {
        const uint32_t path[3] = { 44u | MW_HD_HARDENED, 128u | MW_HD_HARDENED,
                                   account | MW_HD_HARDENED };
        e = mw_slip10_ed25519(seed, seed_len, path, 3, k, NULL);
    } else if (scheme == MW_FOREIGN_CAKE || scheme == MW_FOREIGN_LEDGER) {
        const uint32_t path[5] = { 44u | MW_HD_HARDENED, 128u | MW_HD_HARDENED,
                                   account | MW_HD_HARDENED, 0u, 0u };
        e = mw_bip32_secp256k1(seed, seed_len, path, 5, k, NULL);
    } else {
        return MW_ERR_NOT_SUPPORTED;
    }
    if (e == MW_OK && scheme == MW_FOREIGN_LEDGER) {
        uint8_t h[32];
        mw_keccak256(k, 32, h);                  // Ledger: monero_keccak_F(seed)
        memcpy(k, h, 32);
        mw_memzero(h, sizeof(h));
    }
    if (e == MW_OK) {
        // Trezor and Cake read the 32 key bytes as a little-endian number and
        // reduce it mod l (Trezor decodeint, Cake _reduceECKey).
        mw_scalar_t s;
        memcpy(s.b, k, 32);
        mw_sc_reduce32(&s);
        memcpy(legacy_out, s.b, 32);
        mw_memzero(&s, sizeof(s));
    }
    mw_memzero(k, sizeof(k));
    return e;
}
