// 2026-11: the key image container read and written in parts (AES-GCM in
// parts, chunked temporary file, entries in blocks) and the fallback
// ("emergency mode", RAM only) on ANY save error.
#include "test_framework.h"

#include "crypto/aes_gcm.h"
#include "crypto/memzero.h"
#include "wallet/device_auth.h"
#include "wallet/file_store.h"
#include "wallet/ki_cache.h"
#include "wallet/secure_storage.h"
#include "wallet/wallet_store.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mw_host_store_set_dir(const char* dir);
void mw_host_store_reset(void);
void mw_settings_test_set_display(uint8_t touch, uint16_t w, uint16_t h);
void mw_host_fstore_set_free(size_t n);
mw_err_t mw_host_ki_write_v1_container(uint32_t id, uint8_t variant,
                                       const mw_account_keys_t* keys,
                                       const mw_ki_entry_t* e, uint32_t n);

#define STORE_DIR "build/test_ki_stream_store"

static uint32_t g_rng = 0x12345678u;
static uint32_t rnd(void)
{
    g_rng ^= g_rng << 13; g_rng ^= g_rng >> 17; g_rng ^= g_rng << 5;
    return g_rng;
}
static void rnd_fill(uint8_t* p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd(); }

static void fresh(void)
{
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    mw_settings_test_set_display(1, 240, 320);
    mw_secure_user_key_clear();
    mw_host_fstore_fault(MW_HOST_FS_OK, 0);
    mw_host_fstore_set_free((size_t)64 * 1024 * 1024);
    mw_host_ki_ram(SIZE_MAX);
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_erase(), MW_OK);
    CHECK_EQ_INT(mw_fstore_wipe_all(), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_set("stream-password"), MW_OK);
}

static uint32_t make_wallet(const char* name, uint8_t fill, mw_account_keys_t* keys)
{
    uint8_t seed[32];
    uint32_t id = 0;
    memset(seed, fill, sizeof seed);
    CHECK_EQ_INT(mw_wallet_create(name, MW_SEED_MONERO_LEGACY, seed, 32, 0, &id), MW_OK);
    memset(keys, 0, sizeof *keys);
    CHECK_EQ_INT(mw_wallet_load_keys(id, "", keys), MW_OK);
    return id;
}

// Entry i of a test set `tag`, every stored field filled.
static void entry_of(uint32_t tag, uint32_t i, mw_ki_entry_t* e)
{
    uint32_t s = tag * 2654435761u ^ (i + 1u) * 40503u;
    memset(e, 0, sizeof *e);
    for (int k = 0; k < 32; k++) {
        s = s * 1103515245u + 12345u;
        e->out_pub.b[k] = (uint8_t)(s >> 16);
        e->image.b[k] = (uint8_t)(s >> 8);
        e->tx_pub.b[k] = (uint8_t)(s >> 4);
        e->spend_tx.b[k] = (uint8_t)(s >> 12);
    }
    e->out_pub.b[0] = (uint8_t)tag;
    e->out_pub.b[1] = (uint8_t)i; e->out_pub.b[2] = (uint8_t)(i >> 8);
    e->out_pub.b[3] = (uint8_t)(i >> 16);
    e->major = i % 3u;
    e->minor = i;
    e->flags = MW_KI_F_EXPORTED;
    e->amount = 1000000ull + i;
    e->bal = MW_KI_B_AMOUNT;
    e->gidx = 5000000ull + i;
    e->tidx1 = 0;
    for (int k = 0; k < 64; k++) e->sig[k] = (uint8_t)(i + k);
    e->spend_gidx = 0;
    e->spend_seq = 0;
}

static void fill_cache(uint32_t tag, uint32_t from, uint32_t n)
{
    mw_ki_entry_t e;
    for (uint32_t i = from; i < from + n; i++) {
        entry_of(tag, i, &e);
        if (mw_ki_cache_put(&e) != MW_OK) { CHECK(0); return; }
    }
}

// Every entry of set `tag` [0, n) is in the open cache, field by field.
static int cache_has(uint32_t tag, uint32_t n)
{
    mw_ki_entry_t want;
    int ok = (mw_ki_cache_count() == n);
    for (uint32_t i = 0; ok && i < n; i++) {
        entry_of(tag, i, &want);
        const mw_ki_entry_t* got = mw_ki_cache_find_pub(&want.out_pub);
        ok = got && memcmp(got->image.b, want.image.b, 32) == 0 && got->minor == want.minor &&
             got->amount == want.amount && got->gidx == want.gidx &&
             memcmp(got->sig, want.sig, 64) == 0 && memcmp(got->tx_pub.b, want.tx_pub.b, 32) == 0;
    }
    return ok;
}

static size_t read_container(uint8_t** out)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    size_t len = 0, got = 0;
    *out = NULL;
    mw_ki_store_file_name(name, sizeof name);
    if (mw_fstore_size(name, &len) != MW_OK) return 0;
    *out = (uint8_t*)malloc(len);
    if (!*out || mw_fstore_read(name, *out, len, &got) != MW_OK || got != len) return 0;
    return len;
}

// ---------------------------------------------------------------------------
MW_TEST(test_gcm_stream_matches_one_shot)
{
    uint8_t key[32], iv[16], pt[1000], ct[1000], ct2[1000], back[1000], tag[16], tag2[16];
    for (int round = 0; round < 12; round++) {
        rnd_fill(key, sizeof key);
        rnd_fill(iv, sizeof iv);
        const size_t len = round == 0 ? 0 : (size_t)(rnd() % sizeof pt);
        rnd_fill(pt, len);
        CHECK_EQ_INT(mw_aes256_gcm_encrypt(key, iv, 16, NULL, 0, pt, len, ct, tag), MW_AES_GCM_OK);
        // In parts of 16 * k bytes, the last one any length, in place.
        memcpy(ct2, pt, len);
        mw_gcm_stream_t* s = mw_gcm_stream_new(key, iv, 16, 0);
        CHECK(s != NULL);
        size_t off = 0;
        while (off < len) {
            size_t n = 16u * (1u + rnd() % 8u);
            if (n >= len - off) n = len - off;
            CHECK_EQ_INT(mw_gcm_stream_update(s, ct2 + off, n, ct2 + off), MW_AES_GCM_OK);
            off += n;
        }
        CHECK_EQ_INT(mw_gcm_stream_finish(s, tag2), MW_AES_GCM_OK);
        mw_gcm_stream_free(s);
        CHECK(memcmp(ct, ct2, len) == 0);
        CHECK(memcmp(tag, tag2, 16) == 0);
        // Back, in other parts; a wrong tag is refused.
        for (int bad = 0; bad < 2; bad++) {
            s = mw_gcm_stream_new(key, iv, 16, 1);
            off = 0;
            while (off < len) {
                size_t n = 16u * (1u + rnd() % 5u);
                if (n >= len - off) n = len - off;
                CHECK_EQ_INT(mw_gcm_stream_update(s, ct + off, n, back + off), MW_AES_GCM_OK);
                off += n;
            }
            uint8_t t[16];
            memcpy(t, tag, 16);
            if (bad) t[15] ^= 0x80;
            CHECK_EQ_INT(mw_gcm_stream_verify(s, t), bad ? MW_AES_GCM_BAD_TAG : MW_AES_GCM_OK);
            mw_gcm_stream_free(s);
            CHECK(memcmp(back, pt, len) == 0);
        }
    }
    // Only the last part may be shorter than a multiple of 16.
    mw_gcm_stream_t* s = mw_gcm_stream_new(key, iv, 16, 0);
    CHECK_EQ_INT(mw_gcm_stream_update(s, pt, 20, ct), MW_AES_GCM_OK);
    CHECK_EQ_INT(mw_gcm_stream_update(s, pt, 16, ct), MW_AES_GCM_BAD_ARG);
    CHECK_EQ_INT(mw_gcm_stream_finish(s, tag), MW_AES_GCM_OK);
    CHECK_EQ_INT(mw_gcm_stream_finish(s, tag), MW_AES_GCM_BAD_ARG);
    mw_gcm_stream_free(s);
    CHECK(mw_gcm_stream_new(key, iv, 0, 0) == NULL);
}

// 0.3.76: the bitsliced AES and the integer GHASH behind GCM against the
// byte-wise block cipher: the keystream block by block, odd lengths, and the
// tag of an all-zero message (GHASH by hand: one bit at a time).
MW_TEST(test_gcm_software_against_block_cipher)
{
    for (int round = 0; round < 40; round++) {
        uint8_t key[32], iv[16], ct[180], zero[180], tag[16], ctr[16], ks[16], h[16], y[16];
        const size_t len = round == 0 ? 0 : (size_t)(rnd() % sizeof ct);
        rnd_fill(key, sizeof key);
        rnd_fill(iv, sizeof iv);
        memset(zero, 0, sizeof zero);
        CHECK_EQ_INT(mw_aes256_gcm_encrypt(key, iv, 12, NULL, 0, zero, len, ct, tag), MW_AES_GCM_OK);
        mw_aes256_encrypt_block(key, zero, h);
        memcpy(ctr, iv, 12);
        ctr[12] = ctr[13] = ctr[14] = 0;
        memset(y, 0, sizeof y);
        int same = 1;
        const size_t blocks = (len + 15) / 16;
        for (size_t b = 0; b <= blocks; b++) {
            uint8_t v[16], acc[16] = { 0 };
            if (b < blocks) {
                const size_t n = len - 16 * b < 16 ? len - 16 * b : 16;
                ctr[15] = (uint8_t)(b + 2);
                mw_aes256_encrypt_block(key, ctr, ks);
                if (memcmp(ct + 16 * b, ks, n) != 0) same = 0;
                for (size_t i = 0; i < n; i++) y[i] ^= ct[16 * b + i];
            } else {
                y[14] ^= (uint8_t)((len * 8) >> 8);
                y[15] ^= (uint8_t)(len * 8);
            }
            memcpy(v, h, 16);
            for (int i = 0; i < 128; i++) {
                if ((y[i / 8] >> (7 - i % 8)) & 1) for (int j = 0; j < 16; j++) acc[j] ^= v[j];
                const int low = v[15] & 1;
                for (int j = 15; j > 0; j--) v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
                v[0] = (uint8_t)((v[0] >> 1) ^ (low ? 0xe1 : 0));
            }
            memcpy(y, acc, 16);
        }
        ctr[15] = 1;
        mw_aes256_encrypt_block(key, ctr, ks);
        for (int i = 0; i < 16; i++) y[i] ^= ks[i];
        CHECK(same);
        CHECK(memcmp(y, tag, 16) == 0);
    }
}

MW_TEST(test_seal_in_parts_opens_with_unseal)
{
    uint8_t pt[777], ct[777], back[777], iv[16], tag[16], commit[32];
    fresh();
    rnd_fill(pt, sizeof pt);
    rnd_fill(commit, sizeof commit);
    mw_gcm_stream_t* s = NULL;
    CHECK_EQ_INT(mw_seal_stream_begin("mw.test.s", commit, iv, &s), MW_OK);
    CHECK_EQ_INT(mw_gcm_stream_update(s, pt, 512, ct), MW_AES_GCM_OK);
    CHECK_EQ_INT(mw_gcm_stream_update(s, pt + 512, sizeof pt - 512, ct + 512), MW_AES_GCM_OK);
    CHECK_EQ_INT(mw_gcm_stream_finish(s, tag), MW_AES_GCM_OK);
    mw_gcm_stream_free(s);
    CHECK_EQ_INT(mw_unseal("mw.test.s", ct, sizeof ct, iv, tag, back, sizeof back), MW_OK);
    CHECK(memcmp(back, pt, sizeof pt) == 0);
    // The same plaintext and commit twice: two different IVs (random part).
    uint8_t iv2[16];
    CHECK_EQ_INT(mw_seal_stream_begin("mw.test.s", commit, iv2, &s), MW_OK);
    mw_gcm_stream_free(s);
    CHECK(memcmp(iv, iv2, 16) != 0);
    // mw_seal() opens in parts; another label does not.
    CHECK_EQ_INT(mw_seal("mw.test.s", pt, sizeof pt, iv, tag, ct, sizeof ct), MW_OK);
    for (int other = 0; other < 2; other++) {
        CHECK_EQ_INT(mw_unseal_stream_begin(other ? "mw.test.t" : "mw.test.s", iv, false, &s), MW_OK);
        CHECK_EQ_INT(mw_gcm_stream_update(s, ct, sizeof ct, back), MW_AES_GCM_OK);
        CHECK_EQ_INT(mw_gcm_stream_verify(s, tag), other ? MW_AES_GCM_BAD_TAG : MW_AES_GCM_OK);
        mw_gcm_stream_free(s);
    }
    // No password entered: refused.
    mw_secure_user_key_clear();
    CHECK_EQ_INT(mw_seal_stream_begin("mw.test.s", commit, iv, &s), MW_ERR_NOT_SUPPORTED);
    CHECK(s == NULL);
}

// Many key images over several RAM blocks and 64 KiB steps, two wallets in
// one container: everything comes back; the file is the format of mw_seal().
MW_TEST(test_container_in_parts_round_trip)
{
    mw_account_keys_t ka, kb;
    fresh();
    const uint32_t a = make_wallet("Alpha", 0x21, &ka);
    const uint32_t b = make_wallet("Beta", 0x22, &kb);
    const uint32_t na = 1500, nb = 300;
    CHECK_EQ_INT(mw_ki_cache_open(a, 0, &ka), MW_OK);
    fill_cache(1, 0, na);
    mw_ki_tx_t t;
    memset(&t, 0, sizeof t);
    t.sent = 123; t.fee = 4; t.n_recipients = 1;
    snprintf(t.addr, sizeof t.addr, "%s", "4abcdef");
    CHECK_EQ_INT(mw_ki_cache_tx_add(&t), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(b, 0, &kb), MW_OK);
    CHECK_EQ_INT((int)mw_ki_cache_count(), 0);
    fill_cache(2, 0, nb);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    const size_t sz = mw_ki_store_size();
    CHECK(sz >= (size_t)(na + nb) * 234u && sz % MW_KI_STORE_STEP == 0);

    CHECK_EQ_INT(mw_ki_cache_open(a, 0, &ka), MW_OK);
    CHECK(cache_has(1, na));
    CHECK_EQ_INT((int)mw_ki_cache_tx_count(), 1);
    mw_ki_tx_t t2;
    CHECK(mw_ki_cache_tx_get(0, &t2) && t2.sent == 123 && strcmp(t2.addr, "4abcdef") == 0);
    // A pointer into the cache stays valid while it grows (blocks never move).
    mw_ki_entry_t first;
    entry_of(1, 0, &first);
    const mw_ki_entry_t* p = mw_ki_cache_find_pub(&first.out_pub);
    fill_cache(1, na, 700);
    CHECK(p == mw_ki_cache_find_pub(&first.out_pub));
    CHECK(cache_has(1, na + 700));
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(b, 0, &kb), MW_OK);
    CHECK(cache_has(2, nb));
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(a, 0, &ka), MW_OK);
    CHECK(cache_has(1, na + 700));
    mw_ki_cache_close();

    // The file opens with the one-shot mw_unseal() too (same format).
    uint8_t* f = NULL;
    const size_t len = read_container(&f);
    CHECK(len > 64);
    if (len > 64) {
        uint8_t* plain = (uint8_t*)malloc(len - 32);
        CHECK_EQ_INT(mw_unseal("mw.kic.v1", f + 32, len - 32, f, f + 16, plain, len - 32), MW_OK);
        CHECK(memcmp(plain, "MWKS", 4) == 0 && plain[4] == 5);
        free(plain);
    }
    free(f);
}

MW_TEST(test_old_version_container_widened_in_parts)
{
    mw_account_keys_t k;
    mw_ki_entry_t e[40];
    fresh();
    const uint32_t id = make_wallet("Old", 0x31, &k);
    for (uint32_t i = 0; i < 40; i++) {
        entry_of(3, i, &e[i]);
        e[i].amount = 0; e[i].bal = 0;                   // version 1 has neither
    }
    CHECK_EQ_INT(mw_host_ki_write_v1_container(id, 0, &k, e, 40), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT((int)mw_ki_cache_count(), 40);
    const mw_ki_entry_t* x = mw_ki_cache_find_pub(&e[7].out_pub);
    CHECK(x && memcmp(x->image.b, e[7].image.b, 32) == 0 && x->minor == 7);
    fill_cache(4, 0, 5);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT((int)mw_ki_cache_count(), 45);
    mw_ki_cache_close();
}

// A container changed on the flash (one byte) does not open: nothing of it
// is used (the stream's plaintext is dropped once the tag fails).
MW_TEST(test_tampered_container_loads_nothing)
{
    mw_account_keys_t k;
    fresh();
    const uint32_t id = make_wallet("Alpha", 0x41, &k);
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    fill_cache(5, 0, 50);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    char name[MW_FSTORE_NAME_MAX + 1];
    mw_ki_store_file_name(name, sizeof name);
    uint8_t* f = NULL;
    const size_t len = read_container(&f);
    CHECK(len > 40000);
    if (len > 40000) {
        f[40000] ^= 1;                                     // far behind the entries
        CHECK_EQ_INT(mw_fstore_write(name, f, len), MW_OK);
    }
    free(f);
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT((int)mw_ki_cache_count(), 0);
    CHECK(!mw_ki_cache_ram_only());                       // damaged, not a fault
    mw_ki_cache_close();
}

// ANY save error puts the cache in RAM-only mode, tells the UI (once per
// failure), keeps the old container intact; a later good save ends it.
typedef struct { const char* what; int kind; size_t after; mw_err_t want; } fault_t;

MW_TEST(test_every_save_error_enters_ram_mode)
{
    mw_account_keys_t ka, kb;
    fresh();
    const uint32_t a = make_wallet("Alpha", 0x51, &ka);
    const uint32_t b = make_wallet("Beta", 0x52, &kb);
    CHECK_EQ_INT(mw_ki_cache_open(b, 0, &kb), MW_OK);      // another section to copy
    fill_cache(6, 0, 200);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(a, 0, &ka), MW_OK);
    fill_cache(7, 0, 100);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    CHECK(!mw_ki_cache_ram_only());
    CHECK(!mw_ki_cache_ram_notice_take());
    CHECK_EQ_INT(mw_ki_cache_ram_reason(), MW_OK);

    static const fault_t faults[] = {
        { "write fault, start",   MW_HOST_FS_WRITE,  0,      MW_ERR_IO },
        { "write fault, middle",  MW_HOST_FS_WRITE,  30000,  MW_ERR_IO },
        { "commit fault",         MW_HOST_FS_COMMIT, 0,      MW_ERR_IO },
        { "read fault, old copy", MW_HOST_FS_READ,   20000,  MW_ERR_IO },
        { "storage full",         -1,                0,      MW_ERR_TOO_MANY },
        { "no RAM for buffers",   -2,                0,      MW_ERR_MEMORY },
    };
    uint32_t n = 100;
    for (size_t f = 0; f < sizeof faults / sizeof faults[0]; f++) {
        printf("    %s\n", faults[f].what);
        // Enough new entries to need a bigger container (for "storage full").
        fill_cache(7, n, 300);
        n += 300;
        if (faults[f].kind == -1) mw_host_fstore_set_free(MW_KI_STORE_RESERVE);
        else if (faults[f].kind == -2) mw_host_ki_ram(0);
        else mw_host_fstore_fault(faults[f].kind, faults[f].after);
        const size_t before = mw_ki_store_size();
        CHECK_EQ_INT(mw_ki_cache_save(), faults[f].want);
        CHECK(mw_ki_cache_ram_only());
        CHECK_EQ_INT(mw_ki_cache_ram_reason(), faults[f].want);
        CHECK(mw_ki_cache_ram_notice_take());               // the UI is told ...
        CHECK(!mw_ki_cache_ram_notice_take());              // ... once per failure
        CHECK(mw_ki_cache_dirty());
        CHECK(cache_has(7, n));                             // still usable for signing
        CHECK_EQ_INT((int)mw_ki_store_size(), (int)before); // the old file untouched
        // A second failure in the same mode is told again.
        CHECK_EQ_INT(mw_ki_cache_save(), faults[f].want);
        CHECK(mw_ki_cache_ram_notice_take());
        mw_host_fstore_fault(MW_HOST_FS_OK, 0);
        mw_host_fstore_set_free((size_t)64 * 1024 * 1024);
        mw_host_ki_ram(SIZE_MAX);
        // What is on the flash is still the last good save, readable.
        if (f == 0) {
            mw_ki_cache_close();
            CHECK_EQ_INT(mw_ki_cache_open(a, 0, &ka), MW_OK);
            CHECK(cache_has(7, n - 300));
            fill_cache(7, n - 300, 300);
        }
        // The fault is gone: the next save writes everything, the mode ends.
        CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
        CHECK(!mw_ki_cache_ram_only());
        CHECK(!mw_ki_cache_ram_notice_take());
    }
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(a, 0, &ka), MW_OK);
    CHECK(cache_has(7, n));
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(b, 0, &kb), MW_OK);
    CHECK(cache_has(6, 200));
    mw_ki_cache_close();
}

// The container cannot be read at the open (a read fault, no RAM): the
// cache opens empty in RAM-only mode, the UI is told, and this session
// never overwrites the file - its key images are all there next time.
MW_TEST(test_open_fault_never_overwrites)
{
    mw_account_keys_t k;
    fresh();
    const uint32_t id = make_wallet("Alpha", 0x61, &k);
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    fill_cache(8, 0, 400);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    for (int kind = 0; kind < 2; kind++) {
        if (kind == 0) mw_host_fstore_fault(MW_HOST_FS_READ, 50000);
        else           mw_host_ki_ram(100 * 1024);        // one block, not two
        CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
        CHECK(mw_ki_cache_ram_only());
        CHECK_EQ_INT(mw_ki_cache_ram_reason(), kind == 0 ? MW_ERR_IO : MW_ERR_MEMORY);
        CHECK(mw_ki_cache_ram_notice_take());
        CHECK_EQ_INT((int)mw_ki_cache_count(), 0);
        mw_host_fstore_fault(MW_HOST_FS_OK, 0);
        mw_host_ki_ram(SIZE_MAX);
        fill_cache(9, 0, 3);
        CHECK(mw_ki_cache_save() != MW_OK);                // refused: the file stays
        CHECK(mw_ki_cache_ram_only());
        CHECK(mw_ki_cache_ram_notice_take());
        mw_ki_cache_close();
        CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
        CHECK(!mw_ki_cache_ram_only());
        CHECK(cache_has(8, 400));
        mw_ki_cache_close();
    }
}

// The room estimate counts RAM: with little RAM it is the tighter limit.
MW_TEST(test_room_counts_ram)
{
    mw_account_keys_t k;
    mw_ki_room_t r;
    fresh();
    const uint32_t id = make_wallet("Alpha", 0x71, &k);
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    fill_cache(10, 0, 10);
    CHECK_EQ_INT(mw_ki_store_room(&r), MW_OK);
    CHECK(!r.by_ram && !r.low);
    CHECK(r.more == r.more_flash);
    // No RAM left: only the 246 free slots of the block there is.
    mw_host_ki_ram(0);
    CHECK_EQ_INT(mw_ki_store_room(&r), MW_OK);
    CHECK(r.by_ram && r.low);
    CHECK_EQ_INT((int)r.more_ram, 246);
    CHECK_EQ_INT((int)r.more, 246);
    mw_host_ki_ram(SIZE_MAX);
    mw_ki_cache_close();
}

// The old container changes between the open and the save (same size and
// seal header, one byte inside another wallet's section): the copy does
// not verify, the save fails (RAM-only mode) and writes nothing of it.
MW_TEST(test_container_changed_before_save)
{
    mw_account_keys_t ka, kb;
    char name[MW_FSTORE_NAME_MAX + 1];
    fresh();
    const uint32_t a = make_wallet("Alpha", 0x81, &ka);
    const uint32_t b = make_wallet("Beta", 0x82, &kb);
    CHECK_EQ_INT(mw_ki_cache_open(b, 0, &kb), MW_OK);
    fill_cache(11, 0, 20);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(a, 0, &ka), MW_OK);
    fill_cache(12, 0, 5);
    mw_ki_store_file_name(name, sizeof name);
    uint8_t* f = NULL;
    const size_t len = read_container(&f);
    CHECK(len > 200);
    if (len > 200) {
        f[32 + 32 + 44 + 100] ^= 0x10;                    // an entry of Beta's
        CHECK_EQ_INT(mw_fstore_write(name, f, len), MW_OK);
    }
    CHECK_EQ_INT(mw_ki_cache_save(), MW_ERR_IO);
    CHECK(mw_ki_cache_ram_only());
    CHECK(mw_ki_cache_ram_notice_take());
    uint8_t* g2 = NULL;
    CHECK_EQ_INT((int)read_container(&g2), (int)len);
    CHECK(f && g2 && memcmp(f, g2, len) == 0);            // nothing written
    free(f);
    free(g2);
    mw_ki_cache_close();
}

// A container that grows a lot in one save (a big outputs import) must
// still be able to save itself again at its new size: growing keeps room
// for a temporary copy of the NEW size, not only the reserve for others.
MW_TEST(test_big_growth_keeps_room_to_rewrite_itself)
{
    mw_account_keys_t k;
    mw_ki_room_t r;
    fresh();
    const uint32_t id = make_wallet("Alpha", 0x91, &k);
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    fill_cache(13, 0, 10);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    CHECK_EQ_INT((int)mw_ki_store_size(), (int)MW_KI_STORE_STEP);
    fill_cache(13, 10, 1990);                              // -> a 512 KB container
    // 800 KB free: 512 KB + the 192 KB reserve fit, but then a rewrite of
    // the 512 KB container would no longer fit: refused (emergency mode).
    mw_host_fstore_set_free(800u * 1024u);
    CHECK_EQ_INT(mw_ki_store_room(&r), MW_OK);
    CHECK(r.full);
    CHECK(r.limit < 512u * 1024u);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_ERR_TOO_MANY);
    CHECK(mw_ki_cache_ram_only());
    CHECK(mw_ki_cache_ram_notice_take());
    CHECK_EQ_INT((int)mw_ki_store_size(), (int)MW_KI_STORE_STEP);
    // 1100 KB free: it grows, and 1100 - 512 + 64 KB stay for its rewrite.
    mw_host_fstore_set_free(1100u * 1024u);
    CHECK_EQ_INT(mw_ki_store_room(&r), MW_OK);
    CHECK(!r.full && r.limit >= 512u * 1024u);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    CHECK_EQ_INT((int)mw_ki_store_size(), (int)(512u * 1024u));
    CHECK(!mw_ki_cache_ram_only());
    mw_ki_cache_close();
    mw_host_fstore_set_free((size_t)64 * 1024 * 1024);
}

int main(void)
{
    RUN_TEST(test_gcm_stream_matches_one_shot);
    RUN_TEST(test_gcm_software_against_block_cipher);
    RUN_TEST(test_seal_in_parts_opens_with_unseal);
    RUN_TEST(test_container_in_parts_round_trip);
    RUN_TEST(test_old_version_container_widened_in_parts);
    RUN_TEST(test_tampered_container_loads_nothing);
    RUN_TEST(test_every_save_error_enters_ram_mode);
    RUN_TEST(test_open_fault_never_overwrites);
    RUN_TEST(test_room_counts_ram);
    RUN_TEST(test_container_changed_before_save);
    RUN_TEST(test_big_growth_keeps_room_to_rewrite_itself);
    mw_host_fstore_fault(MW_HOST_FS_OK, 0);
    mw_host_ki_ram(SIZE_MAX);
    mw_host_store_reset();
    return mw_test_summary();
}
