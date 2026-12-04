// Seeds from other wallets: BIP-39, SLIP-39, SLIP-10, BIP-32, and the
// Trezor / Cake Wallet / Unstoppable Monero mappings (foreign_seed.h).
#include "test_framework.h"

#include "crypto/hash.h"
#include "crypto/secp256k1.h"
#include "data/wordlist.h"
#include "monero/address.h"
#include "monero/foreign_seed.h"
#include "monero/keys.h"
#include "monero/mnemonic.h"
#include "monero/slip39.h"

#include "test_foreign_vectors.h"

static void unhex(const char* h, uint8_t* out, size_t* len) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    if (len) *len = n;
}

static int split_words(const mw_wordlist_t* wl, const char* phrase, uint16_t* idx, int max) {
    char buf[600];
    snprintf(buf, sizeof(buf), "%s", phrase);
    int n = 0;
    for (char* t = strtok(buf, " "); t && n < max; t = strtok(NULL, " ")) {
        const int i = mw_wordlist_find(wl, t);
        if (i < 0) return -1;
        idx[n++] = (uint16_t)i;
    }
    return n;
}

static void legacy_phrase(const uint8_t seed[32], char* out, size_t cap) {
    const mw_wordlist_t* wl = mw_wordlist(MW_WL_MONERO_EN);
    uint16_t idx[MW_LEGACY_SEED_WORDS];
    out[0] = 0;
    if (mw_legacy_seed_encode(seed, wl, idx) != MW_OK) return;
    size_t used = 0;
    for (int i = 0; i < MW_LEGACY_SEED_WORDS; i++) {
        used += (size_t)snprintf(out + used, cap - used, "%s%s", i ? " " : "",
                                 mw_wordlist_word(wl, idx[i]));
    }
}

static void address_of_legacy(const uint8_t seed[32], char* out, size_t cap) {
    mw_account_keys_t keys;
    mw_address_t addr;
    out[0] = 0;
    if (mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "", &keys) != MW_OK) return;
    if (mw_address_from_keys(&keys, MW_NET_MAINNET, &addr) != MW_OK) return;
    (void)mw_address_encode(&addr, out, cap);
}

// ------------------------------------------------------------ wordlists
MW_TEST(test_wordlists) {
    const mw_wordlist_t* sl = mw_wordlist(MW_WL_SLIP39_EN);
    const mw_wordlist_t* bp = mw_wordlist(MW_WL_BIP39_EN);
    CHECK(sl != NULL);
    CHECK(bp != NULL);
    if (!sl || !bp) return;
    CHECK_EQ_INT(sl->count, 1024);
    CHECK_EQ_INT(bp->count, 2048);
    CHECK_EQ_STR(mw_wordlist_word(sl, 0), "academic");
    CHECK_EQ_STR(mw_wordlist_word(sl, 1023), "zero");
    CHECK_EQ_INT(mw_wordlist_find(sl, "acad"), 0);
    CHECK_EQ_INT(mw_wordlist_find(sl, "zero"), 1023);
    CHECK_EQ_INT(mw_wordlist_find(sl, "abandon"), -1);   // BIP-39 only
    CHECK_EQ_STR(mw_wordlist_word(bp, 0), "abandon");
    CHECK_EQ_STR(mw_wordlist_word(bp, 2047), "zoo");
    for (int i = 0; i < 1024; i++) {
        CHECK_EQ_INT(mw_wordlist_find(sl, mw_wordlist_word(sl, (uint16_t)i)), i);
    }
}

// ------------------------------------------------------------ secp256k1
MW_TEST(test_secp256k1_known_points) {
    uint8_t k[32] = { 0 }, pub[33], exp[33];
    k[31] = 1;
    CHECK_EQ_INT(mw_secp256k1_pubkey(k, pub), 0);
    unhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", exp, NULL);
    CHECK_EQ_MEM(pub, exp, 33);
    k[31] = 3;
    CHECK_EQ_INT(mw_secp256k1_pubkey(k, pub), 0);
    unhex("02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", exp, NULL);
    CHECK_EQ_MEM(pub, exp, 33);
    // n - 1 -> -G (odd y)
    unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", k, NULL);
    CHECK_EQ_INT(mw_secp256k1_pubkey(k, pub), 0);
    unhex("0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", exp, NULL);
    CHECK_EQ_MEM(pub, exp, 33);
    // 0 and n are not keys
    memset(k, 0, 32);
    CHECK_EQ_INT(mw_secp256k1_pubkey(k, pub), -1);
    unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", k, NULL);
    CHECK_EQ_INT(mw_secp256k1_seckey_ok(k), 0);
}

// ------------------------------------------------------------ SLIP-10 / BIP-32
MW_TEST(test_slip10_ed25519_vector1) {
    static const char* keys[] = {
        "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
        "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3",
        "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2",
        "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9",
        "30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662",
        "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793" };
    static const char* chains[] = {
        "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb",
        "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69",
        "a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14",
        "2e69929e00b5ab250f49c3fb1c12f252de4fed2c1db88387094a0f8c4c9ccd6c",
        "8f6d87f93d750e0efccda017d662a1b31a266e4a6f5993b15f5c1f07f74dd5cc",
        "68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230" };
    const uint32_t path[5] = { 0, 1, 2, 2, 1000000000u };
    uint8_t seed[16], k[32], c[32], ek[32], ec[32];
    unhex("000102030405060708090a0b0c0d0e0f", seed, NULL);
    for (int d = 0; d <= 5; d++) {
        CHECK_EQ_INT(mw_slip10_ed25519(seed, 16, path, d, k, c), MW_OK);
        unhex(keys[d], ek, NULL);
        unhex(chains[d], ec, NULL);
        CHECK_EQ_MEM(k, ek, 32);
        CHECK_EQ_MEM(c, ec, 32);
    }
}

MW_TEST(test_bip32_secp256k1_vector1) {
    // BIP-32 test vector 1, m/0H/1/2H/2/1000000000 (hardened and normal).
    static const char* keys[] = {
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
        "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea",
        "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368",
        "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca",
        "0f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4",
        "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8" };
    const uint32_t path[5] = { MW_HD_HARDENED, 1, 2 | MW_HD_HARDENED, 2, 1000000000u };
    uint8_t seed[16], k[32], ek[32];
    unhex("000102030405060708090a0b0c0d0e0f", seed, NULL);
    for (int d = 0; d <= 5; d++) {
        CHECK_EQ_INT(mw_bip32_secp256k1(seed, 16, path, d, k, NULL), MW_OK);
        unhex(keys[d], ek, NULL);
        CHECK_EQ_MEM(k, ek, 32);
    }
}

// ------------------------------------------------------------ BIP-39
MW_TEST(test_bip39_vectors) {
    for (int v = 0; v < BIP39_VEC_COUNT; v++) {
        const bip39_vec_t* t = &BIP39_VECS[v];
        uint8_t seed[64], exp[64], k[32], c[32], ek[32], ec[32];
        CHECK_EQ_INT(mw_bip39_check(t->w, t->n), MW_OK);
        CHECK_EQ_INT(mw_bip39_seed(t->w, t->n, "TREZOR", seed), MW_OK);
        unhex(t->seed, exp, NULL);
        CHECK_EQ_MEM(seed, exp, 64);
        CHECK_EQ_INT(mw_bip32_secp256k1(seed, 64, NULL, 0, k, c), MW_OK);
        unhex(t->key, ek, NULL);
        unhex(t->chain, ec, NULL);
        CHECK_EQ_MEM(k, ek, 32);
        CHECK_EQ_MEM(c, ec, 32);

        // Any single changed word breaks the checksum or keeps it with
        // probability 2^-cs; flipping the last word's low bit always breaks it.
        uint16_t bad[24];
        memcpy(bad, t->w, sizeof(uint16_t) * (size_t)t->n);
        bad[t->n - 1] ^= 1u;
        CHECK_EQ_INT(mw_bip39_check(bad, t->n), MW_ERR_CHECKSUM);
    }
    uint16_t w[13] = { 0 };
    CHECK_EQ_INT(mw_bip39_check(w, 13), MW_ERR_NUM_WORDS);
    CHECK_EQ_INT(mw_bip39_check(w, 11), MW_ERR_NUM_WORDS);
}

// ------------------------------------------------------------ SLIP-39
MW_TEST(test_slip39_vectors) {
    int valid = 0, invalid = 0;
    for (int v = 0; v < SLIP39_VEC_COUNT; v++) {
        const slip39_vec_t* t = &SLIP39_VECS[v];
        const int expect_ok = t->secret[0] != 0;
        mw_slip39_set_t set;
        mw_slip39_set_init(&set);
        int failed = 0;
        for (int s = 0; s < t->shares && !failed; s++) {
            mw_slip39_share_t sh;
            if (mw_slip39_decode(t->w[s], t->n[s], &sh) != MW_OK) { failed = 1; break; }
            const mw_slip39_add_t r = mw_slip39_set_add(&set, &sh);
            if (r == MW_SLIP39_ENOUGH) break;
            if (r != MW_SLIP39_ADDED) failed = 1;
        }
        uint8_t ms[32];
        size_t len = 0;
        if (!failed && mw_slip39_combine(&set, "TREZOR", ms, &len) != MW_OK) failed = 1;
        if (expect_ok) {
            if (failed) printf("    vector failed: %s\n", t->desc);
            CHECK(!failed);
            if (failed) continue;
            uint8_t exp[32], k[32], c[32], ek[32], ec[32];
            size_t elen = 0;
            unhex(t->secret, exp, &elen);
            CHECK_EQ_INT((int)len, (int)elen);
            CHECK_EQ_MEM(ms, exp, elen);
            CHECK_EQ_INT(mw_bip32_secp256k1(ms, len, NULL, 0, k, c), MW_OK);
            unhex(t->key, ek, NULL);
            unhex(t->chain, ec, NULL);
            CHECK_EQ_MEM(k, ek, 32);
            CHECK_EQ_MEM(c, ec, 32);
            valid++;
        } else {
            if (!failed) printf("    vector accepted: %s\n", t->desc);
            CHECK(failed);
            invalid++;
        }
        mw_slip39_set_wipe(&set);
    }
    CHECK(valid >= 15);
    CHECK(invalid >= 25);
}

// ------------------------------------------------------------ Trezor Monero
// trezor-firmware tests/device_tests/monero/test_getaddress.py (MNEMONIC12).
MW_TEST(test_trezor_monero_address) {
    static const char* addrs[3] = {
        "4Ahp23WfMrMFK3wYL2hLWQFGt87ZTeRkufS6JoQZu6MEFDokAQeGWmu9MA3GFq1yVLSJQbKJqVAn9F9DLYGpRzRAEXqAXKM",
        "44iAazhoAkv5a5RqLNVyh82a1n3ceNggmN4Ho7bUBJ14WkEVR8uFTe9f7v5rNnJ2kEbVXxfXiRzsD5Jtc6NvBi4D6WNHPie",
        "47ejhmbZ4wHUhXaqA4b7PN667oPMkokf4ZkNdWrMSPy9TNaLVr7vLqVUQHh2MnmaAEiyrvLsX8xUf99q3j1iAeMV8YvSFcH" };
    uint16_t w[24];
    const int n = split_words(mw_wordlist(MW_WL_BIP39_EN),
        "alcohol woman abuse must during monitor noble actual mixed trade anger aisle", w, 24);
    CHECK_EQ_INT(n, 12);
    uint8_t seed[64], legacy[32];
    char addr[MW_ADDRESS_STR_MAX];
    CHECK_EQ_INT(mw_bip39_seed(w, n, "", seed), MW_OK);
    for (uint32_t a = 0; a < 3; a++) {
        CHECK_EQ_INT(mw_foreign_to_legacy(MW_FOREIGN_TREZOR, seed, 64, a, legacy), MW_OK);
        address_of_legacy(legacy, addr, sizeof(addr));
        CHECK_EQ_STR(addr, addrs[a]);
    }
}

// ------------------------------------------------------------ Cake / Unstoppable
// cake_wallet cw_monero/test/bip39_seed_test.dart ("Exodus style bip39");
// Unstoppable's MoneroKit (CakeWalletStyleConverter) uses the same scheme.
MW_TEST(test_cake_legacy_seed) {
    static const struct { const char* bip; const char* l0; const char* l1; } V[2] = {
        { "meadow tip best belt boss eyebrow control affair eternal piece very shiver",
          "tasked eight afraid laboratory tail feline rift reinvest vane cafe bailed foggy dormant paper jigsaw king hazard suture king dapper dummy jolted dating dwindling king",
          "palace pairing axes mohawk rekindle excess awful juvenile shipped talent nibs efficient dapper biggest swung fight pact innocent emerge issued titans affair nearby noises emerge" },
        { "color ranch color remove subway public water embrace before begin liberty fault",
          "somewhere problems gauze gigantic intended foxes upcoming saved waffle pipeline lurk bogeys empty wipeout abbey italics novelty tucks rafts elite lunar obnoxious awful bugs elite",
          "playful toxic wildly eluded mesh fainted february mugged maps repent vigilant hitched seventh threaten clue fetches sample diet number alkaline future cottage tuition vegan alkaline" } };
    for (int v = 0; v < 2; v++) {
        uint16_t w[24];
        const int n = split_words(mw_wordlist(MW_WL_BIP39_EN), V[v].bip, w, 24);
        CHECK_EQ_INT(n, 12);
        uint8_t seed[64], legacy[32];
        char phrase[400];
        CHECK_EQ_INT(mw_bip39_seed(w, n, "", seed), MW_OK);
        CHECK_EQ_INT(mw_foreign_to_legacy(MW_FOREIGN_CAKE, seed, 64, 0, legacy), MW_OK);
        legacy_phrase(legacy, phrase, sizeof(phrase));
        CHECK_EQ_STR(phrase, V[v].l0);
        CHECK_EQ_INT(mw_foreign_to_legacy(MW_FOREIGN_CAKE, seed, 64, 1, legacy), MW_OK);
        legacy_phrase(legacy, phrase, sizeof(phrase));
        CHECK_EQ_STR(phrase, V[v].l1);
    }
}

// ------------------------------------------------------------ Ledger
// LedgerHQ/app-monero tests/monero_client/monero_cmd.py: test seed
// "abandon x11 about", keys a/b/A/B and the stagenet address.
MW_TEST(test_ledger_monero_keys) {
    uint16_t w[12];
    const int n = split_words(mw_wordlist(MW_WL_BIP39_EN),
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        w, 12);
    CHECK_EQ_INT(n, 12);
    uint8_t seed[64], legacy[32], e[32];
    CHECK_EQ_INT(mw_bip39_seed(w, n, "", seed), MW_OK);
    CHECK_EQ_INT(mw_foreign_to_legacy(MW_FOREIGN_LEDGER, seed, 64, 0, legacy), MW_OK);
    mw_account_keys_t keys;
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, legacy, 32, "", &keys), MW_OK);
    unhex("3b094ca7218f175e91fa2402b4ae239a2fe8262792a3e718533a1a357a1e4109", e, NULL);
    CHECK_EQ_MEM(keys.sec.spend.b, e, 32);
    unhex("0f3fe25d0c6d4c94dde0c0bcc214b233e9c72927f813728b0f01f28f9d5e1201", e, NULL);
    CHECK_EQ_MEM(keys.sec.view.b, e, 32);
    unhex("dae41d6b13568fdd71ec3d20c2f614c65fe819f36ca5da8d24df3bd89b2bad9d", e, NULL);
    CHECK_EQ_MEM(keys.pub.spend.b, e, 32);
    unhex("865cbfab852a1d1ccdfc7328e4dac90f78fc2154257d07522e9b79e637326dfa", e, NULL);
    CHECK_EQ_MEM(keys.pub.view.b, e, 32);
    mw_address_t addr;
    char str[MW_ADDRESS_STR_MAX];
    CHECK_EQ_INT(mw_address_from_keys(&keys, MW_NET_STAGENET, &addr), MW_OK);
    CHECK_EQ_INT(mw_address_encode(&addr, str, sizeof(str)), MW_OK);
    CHECK_EQ_STR(str, "5A8FgbMkmG2e3J41sBdjvjaBUyz8qHohsQcGtRf63qEUTMBvmA45fpp5pSacMdSg7A3b71RejLzB8EkGbfjp5PELVHCRUaE");
    // Same node as Cake, different wallet.
    uint8_t cake[32];
    CHECK_EQ_INT(mw_foreign_to_legacy(MW_FOREIGN_CAKE, seed, 64, 0, cake), MW_OK);
    CHECK(memcmp(cake, legacy, 32) != 0);
}

// SLIP-39 master secret -> Trezor Monero: the master secret is the SLIP-10
// seed. Cross-check: the single-share vector equals deriving from its secret.
MW_TEST(test_slip39_to_trezor_monero) {
    const slip39_vec_t* t = &SLIP39_VECS[0];        // "1. Valid mnemonic without sharing"
    mw_slip39_share_t sh;
    mw_slip39_set_t set;
    mw_slip39_set_init(&set);
    CHECK_EQ_INT(mw_slip39_decode(t->w[0], t->n[0], &sh), MW_OK);
    CHECK_EQ_INT(mw_slip39_set_add(&set, &sh), MW_SLIP39_ADDED);
    CHECK_EQ_INT(mw_slip39_status(&set, NULL), 1);
    uint8_t ms[32], exp[32], a[32], b[32];
    size_t len = 0, elen = 0;
    CHECK_EQ_INT(mw_slip39_combine(&set, "TREZOR", ms, &len), MW_OK);
    unhex(t->secret, exp, &elen);
    CHECK_EQ_MEM(ms, exp, elen);
    CHECK_EQ_INT(mw_foreign_to_legacy(MW_FOREIGN_TREZOR, ms, len, 0, a), MW_OK);
    const uint32_t path[3] = { 44 | MW_HD_HARDENED, 128 | MW_HD_HARDENED, MW_HD_HARDENED };
    CHECK_EQ_INT(mw_slip10_ed25519(exp, elen, path, 3, b, NULL), MW_OK);
    mw_scalar_t s;
    memcpy(s.b, b, 32);
    mw_sc_reduce32(&s);
    CHECK_EQ_MEM(a, s.b, 32);
    // Another passphrase gives another (valid) wallet, never an error.
    CHECK_EQ_INT(mw_slip39_combine(&set, "", ms, &len), MW_OK);
    CHECK(memcmp(ms, exp, elen) != 0);
    mw_slip39_set_wipe(&set);
}

MW_TEST(test_slip39_set_rules) {
    // vector 4: 2-of-3, two shares
    const slip39_vec_t* t = NULL;
    for (int v = 0; v < SLIP39_VEC_COUNT; v++) {
        if (strncmp(SLIP39_VECS[v].desc, "4. ", 3) == 0) t = &SLIP39_VECS[v];
    }
    CHECK(t != NULL);
    if (!t) return;
    mw_slip39_share_t a, b;
    mw_slip39_set_t set;
    mw_slip39_status_t st;
    mw_slip39_set_init(&set);
    CHECK_EQ_INT(mw_slip39_decode(t->w[0], t->n[0], &a), MW_OK);
    CHECK_EQ_INT(mw_slip39_decode(t->w[1], t->n[1], &b), MW_OK);
    CHECK_EQ_INT(mw_slip39_set_add(&set, &a), MW_SLIP39_ADDED);
    CHECK_EQ_INT(mw_slip39_set_add(&set, &a), MW_SLIP39_DUPLICATE);
    CHECK_EQ_INT(mw_slip39_status(&set, &st), 0);
    CHECK_EQ_INT(st.have[a.group_index], 1);
    CHECK_EQ_INT(st.need[a.group_index], 2);
    uint8_t ms[32];
    size_t len;
    CHECK_EQ_INT(mw_slip39_combine(&set, "", ms, &len), MW_ERR_NUM_WORDS);
    CHECK_EQ_INT(mw_slip39_set_add(&set, &b), MW_SLIP39_ADDED);
    CHECK_EQ_INT(mw_slip39_status(&set, &st), 1);
    CHECK_EQ_INT(mw_slip39_set_add(&set, &b), MW_SLIP39_DUPLICATE);
    // a share of another backup
    mw_slip39_share_t c = a;
    c.id ^= 1;
    CHECK_EQ_INT(mw_slip39_set_add(&set, &c), MW_SLIP39_OTHER_BACKUP);
    mw_slip39_set_wipe(&set);
}

int main(void)
{
    RUN_TEST(test_wordlists);
    RUN_TEST(test_secp256k1_known_points);
    RUN_TEST(test_slip10_ed25519_vector1);
    RUN_TEST(test_bip32_secp256k1_vector1);
    RUN_TEST(test_bip39_vectors);
    RUN_TEST(test_slip39_vectors);
    RUN_TEST(test_trezor_monero_address);
    RUN_TEST(test_cake_legacy_seed);
    RUN_TEST(test_ledger_monero_keys);
    RUN_TEST(test_slip39_to_trezor_monero);
    RUN_TEST(test_slip39_set_rules);
    return mw_test_summary();
}
