// 0.3.74: heights without a clock or a network, the learned creation block,
// the CHAIN message and the QR for Feather.
#include "test_framework.h"

#include "monero/address.h"
#include "monero/heights.h"
#include "monero/keys.h"
#include "monero/mnemonic.h"
#include "transfer/link.h"
#include "wallet/device_auth.h"
#include "wallet/file_store.h"
#include "wallet/ki_cache.h"
#include "wallet/secure_storage.h"
#include "wallet/wallet_ops.h"
#include "wallet/wallet_store.h"

#include <stdio.h>
#include <string.h>

void mw_host_store_set_dir(const char* dir);
void mw_host_store_reset(void);
void mw_settings_test_set_display(uint8_t touch, uint16_t w, uint16_t h);

// Real blocks of the main chain (block headers): never later, not far behind.
MW_TEST(test_height_at)
{
    static const struct { uint32_t h; uint32_t t; } real[] = {
        { 1100000u, 1469573151u }, { 1500000u, 1517489351u }, { 1800000u, 1553698458u },
        { 2100000u, 1589683808u }, { 2400000u, 1625715884u }, { 2498000u, 1637485292u },
        { 2600000u, 1649731449u }, { 2700000u, 1661752700u },
    };
    for (size_t i = 0; i < sizeof real / sizeof real[0]; i++) {
        const uint32_t h = mw_height_at(real[i].t, MW_NET_MAINNET);
        CHECK(h <= real[i].h);
        CHECK(h + 2000u > real[i].h);
    }
    CHECK_EQ_INT(mw_height_at(0, MW_NET_MAINNET), 0);
    uint32_t last = 0;
    for (uint64_t t = 1397800000ULL; t < 2200000000ULL; t += 86400u * 5u) {
        const uint32_t h = mw_height_at(t, MW_NET_MAINNET);
        CHECK(h >= last);
        last = h;
    }
    // Past the table: behind the 120 s pace, never ahead of it.
    const uint64_t top_t = mw_height_time(mw_height_top(), MW_NET_MAINNET);
    const uint32_t y5 = mw_height_at(top_t + 5ull * 365 * 86400, MW_NET_MAINNET);
    CHECK(y5 < mw_height_top() + 5u * 365u * 720u);
    CHECK(y5 > mw_height_top() + 5u * 365u * 710u);
    CHECK(mw_height_at(1700000000u, MW_NET_STAGENET) < mw_height_at(1700000000u, MW_NET_MAINNET));
}

MW_TEST(test_height_time_and_month)
{
    char m[8];
    mw_height_month(2498000u, MW_NET_MAINNET, m); CHECK(strcmp(m, "2021-11") == 0);
    mw_height_month(1500000u, MW_NET_MAINNET, m); CHECK(strcmp(m, "2018-02") == 0);
    mw_height_month(0, MW_NET_MAINNET, m);        CHECK(strcmp(m, "2014-04") == 0);
    // There and back is never later than the start.
    for (uint32_t h = 1; h < mw_height_top() + 100000u; h += 9973u)
        CHECK(mw_height_at(mw_height_time(h, MW_NET_MAINNET), MW_NET_MAINNET) <= h);
}

// Blocks of outputs, from get_outs of a public node, none of them a point of
// the table. How far below the answer may lie depends on how many outputs the
// blocks of that time had, never above.
MW_TEST(test_height_of_output)
{
    static const struct { uint64_t g; uint32_t h; } real[] = {
        { 1u, 1220517u }, { 20000000u, 2169113u }, { 100000000u, 3137428u } };
    for (size_t i = 0; i < 3; i++) {
        uint32_t up = 0;
        const uint32_t h = mw_height_of_output(real[i].g, &up);
        CHECK(h <= real[i].h);
        CHECK(up >= real[i].h);
    }
    static const struct { uint64_t g; uint32_t h; } more[] = {
        { 23241733u, 2231717u },
        { 24116246u, 2247014u },
        { 35768520u, 2412489u },
        { 47997883u, 2555932u },
        { 53545316u, 2626959u },
        { 53708343u, 2629190u },
        { 57067924u, 2665572u },
        { 58168899u, 2675785u },
        { 61811680u, 2721893u },
        { 66688774u, 2788466u },
        { 67418834u, 2800194u },
        { 100390432u, 3141709u },
        { 102208507u, 3152316u },
        { 102829920u, 3154489u },
        { 104183980u, 3160950u },
        { 108443038u, 3184736u },
        { 113183934u, 3223644u },
        { 131339746u, 3404821u },
        { 142489923u, 3533885u },
        { 144588157u, 3558429u },
        { 157950346u, 3704045u },
        { 160911709u, 3735686u },
        { 164609932u, 3774332u },
        { 167483157u, 3803511u },
    };
    for (size_t i = 0; i < sizeof more / sizeof more[0]; i++) {
        uint32_t up = 0;
        const uint32_t h = mw_height_of_output(more[i].g, &up);
        CHECK(h <= more[i].h);
        CHECK(up >= more[i].h);
        CHECK(more[i].h - h < (more[i].h < 2000000u ? 8200u : more[i].h < 2400000u ? 2400u : 1100u));
    }
    uint32_t up = 0;
    CHECK(mw_height_of_output(UINT64_MAX, &up) <= mw_height_top());
    CHECK_EQ_INT(up, UINT32_MAX);
}

MW_TEST(test_height_export)
{
    CHECK_EQ_INT(mw_height_export(0, NULL), 0);
    CHECK_EQ_INT(mw_height_export(1, NULL), 1);
    CHECK_EQ_INT(mw_height_export(1000, NULL), 1);
    CHECK_EQ_INT(mw_height_export(3839527u, NULL), 3838527u);
    // 0.3.75: the shift of a wallet: back only, never round, always the same.
    uint8_t k1[32], k2[32];
    memset(k1, 1, 32);
    memset(k2, 2, 32);
    CHECK_EQ_INT(mw_height_export(0, k1), 0);
    CHECK_EQ_INT(mw_height_shown(0, k1), 0);
    CHECK_EQ_INT(mw_height_shown(1, k1), 1);
    CHECK_EQ_INT(mw_height_shown(3000000, NULL), 3000000);
    CHECK_EQ_INT(mw_height_export(1000, k1), 1);
    int same = 0;
    uint32_t lo = UINT32_MAX, hi = 0;
    for (uint32_t b = 3000; b < 3800000u; b += 1000u) {
        const uint32_t x = mw_height_export(b, k1), d = b - x;
        CHECK(d > MW_HEIGHT_LAG && d <= MW_HEIGHT_LAG + MW_HEIGHT_SHIFT);
        CHECK(x % 10u != 0);
        const uint32_t sh = mw_height_shown(b, k1);
        CHECK(sh < b && sh % 10u != 0 && x == sh - MW_HEIGHT_LAG);
        CHECK_EQ_INT(mw_height_export(b, k1), x);
        same += mw_height_export(b, k2) == x;
        if (d < lo) lo = d;
        if (d > hi) hi = d;
    }
    CHECK(same < 30);
    CHECK(lo < MW_HEIGHT_LAG + 20u && hi > MW_HEIGHT_LAG + MW_HEIGHT_SHIFT - 20u);
}

static void fresh(void)
{
    mw_host_store_set_dir("build/test_heights_store");
    mw_host_store_reset();
    mw_settings_test_set_display(1, 240, 320);
    mw_secure_user_key_clear();
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_erase(), MW_OK);
    CHECK_EQ_INT(mw_fstore_wipe_all(), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_init(), MW_OK);
    CHECK_EQ_INT(mw_device_auth_set("heights-password"), MW_OK);
}

static mw_ki_entry_t entry(uint8_t n, uint64_t gidx, uint8_t flags)
{
    mw_ki_entry_t e;
    memset(&e, 0, sizeof e);
    memset(e.out_pub.b, n, 32);
    memset(e.image.b, 0x80 | n, 32);
    if (gidx) memset(e.tx_pub.b, 0x40 | n, 32);
    e.gidx = gidx;
    e.flags = flags;
    return e;
}

MW_TEST(test_birth_kept_per_variant)
{
    fresh();
    uint8_t seed[32];
    uint32_t id = 0;
    mw_account_keys_t k, kp;
    memset(seed, 3, sizeof seed);
    CHECK_EQ_INT(mw_wallet_create("w", MW_SEED_MONERO_LEGACY, seed, 32, 0, &id), MW_OK);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "", &k), MW_OK);
    memset(seed, 4, sizeof seed);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "", &kp), MW_OK);

    uint64_t g = 0; bool old = true, whole = true;
    CHECK(!mw_ki_cache_first_output(&g, &old, &whole));
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK(!mw_ki_cache_first_output(&g, &old, &whole));
    mw_ki_entry_t e = entry(1, 90000000u, MW_KI_F_EXPORTED); CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    e = entry(2, 80000000u, MW_KI_F_EXPORTED);               CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    e = entry(3, 0, MW_KI_F_CHANGE);                         CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    CHECK(mw_ki_cache_first_output(&g, &old, &whole));
    CHECK(g == 80000000u && !old && !whole);
    // Feather without "Export all outputs": transfers 5.. only, then all.
    e = entry(2, 80000000u, MW_KI_F_EXPORTED); e.tidx1 = 6;
    CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    CHECK(mw_ki_cache_first_output(&g, &old, &whole) && !whole);
    e = entry(4, 70000000u, MW_KI_F_EXPORTED); e.tidx1 = 1;
    CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    CHECK(mw_ki_cache_first_output(&g, &old, &whole) && whole && g == 70000000u);
    // 0.3.82: change of a payment signed here carries its transaction's key
    // but no index: not the first payment, also when nothing else is known.
    e = entry(5, 0, MW_KI_F_CHANGE); memset(e.tx_pub.b, 0x45, 32);
    CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    CHECK(mw_ki_cache_first_output(&g, &old, &whole) && whole && g == 70000000u);
    CHECK_EQ_INT(mw_ki_cache_birth(), 0);
    mw_ki_cache_set_birth(2987);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    // Only the block changes: still written.
    mw_ki_cache_set_birth(2988);
    CHECK(mw_ki_cache_dirty());
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();

    // The other variant has its own, and saving it keeps the first one's.
    CHECK_EQ_INT(mw_ki_cache_open(id, 1, &kp), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_birth(), 0);
    e = entry(9, 5u, MW_KI_F_EXPORTED | MW_KI_F_PRE_RCT);    CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    CHECK(mw_ki_cache_first_output(&g, &old, &whole));
    CHECK(old);
    mw_ki_cache_set_birth(65000);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_birth(), 2988);
    CHECK_EQ_INT(mw_ki_cache_count(), 5);
    // Balance off rewrites every section; the block stays.
    CHECK_EQ_INT(mw_wallet_store_set_opts(MW_ACC_OPT_NO_BALANCE), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_balance_forget_all(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 1, &kp), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_birth(), 65000);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_birth(), 2988);

    // 0.3.82: clearing takes this variant's key images and learned block only,
    // and lasts; the list of signed transactions stays.
    CHECK_EQ_INT(mw_wallet_store_set_opts(0), MW_OK);
    mw_ki_tx_t t;
    memset(&t, 0, sizeof t);
    t.sent = 5; t.n_recipients = 1; t.seq = mw_ki_cache_tx_next_seq();
    CHECK_EQ_INT(mw_ki_cache_tx_add(&t), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_clear();
    CHECK(mw_ki_cache_dirty() && mw_ki_cache_count() == 0 && mw_ki_cache_birth() == 0);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_count(), 0);
    CHECK_EQ_INT(mw_ki_cache_birth(), 0);
    CHECK_EQ_INT(mw_ki_cache_tx_count(), 1);
    e = entry(1, 90000000u, MW_KI_F_EXPORTED); e.tidx1 = 1;
    CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    CHECK(mw_ki_cache_first_output(&g, &old, &whole) && whole && g == 90000000u);
    mw_ki_cache_set_birth(MW_KI_BIRTH_TYPED | 3000u);
    mw_ki_cache_clear();
    CHECK_EQ_INT(mw_ki_cache_birth(), MW_KI_BIRTH_TYPED | 3000u);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 1, &kp), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_count(), 1);
    CHECK_EQ_INT(mw_ki_cache_birth(), 65000);
    mw_ki_cache_close();
}

// 0.3.75: a block set by hand before any key image is known.
MW_TEST(test_birth_without_key_images)
{
    fresh();
    uint8_t seed[32];
    uint32_t id = 0;
    mw_account_keys_t k, kp;
    memset(seed, 3, sizeof seed);
    CHECK_EQ_INT(mw_wallet_create("w", MW_SEED_MONERO_LEGACY, seed, 32, 3000000, &id), MW_OK);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "", &k), MW_OK);
    memset(seed, 4, sizeof seed);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "", &kp), MW_OK);
    const uint16_t a = MW_KI_BIRTH_TYPED | 3600u, b = MW_KI_BIRTH_TYPED;     // b: "not known"
    CHECK_EQ_INT(mw_ki_cache_open(id, 1, &kp), MW_OK);
    mw_ki_cache_set_birth(a);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_birth(), 0);                                    // not its block
    mw_ki_cache_set_birth(b);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 1, &kp), MW_OK);
    CHECK(!mw_ki_cache_rolled_back());
    CHECK_EQ_INT(mw_ki_cache_birth(), a);
    CHECK_EQ_INT(mw_ki_cache_count(), 0);
    mw_ki_entry_t e = entry(1, 90000000u, MW_KI_F_EXPORTED);
    CHECK_EQ_INT(mw_ki_cache_put(&e), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_save(), MW_OK);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 0, &k), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_birth(), b);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_ki_cache_open(id, 1, &kp), MW_OK);
    CHECK_EQ_INT(mw_ki_cache_birth(), a);
    CHECK_EQ_INT(mw_ki_cache_count(), 1);
    mw_ki_cache_close();
    CHECK_EQ_INT(mw_wallet_get(id)->restore_height, 3000000);
}

MW_TEST(test_directory_heights)
{
    fresh();
    uint8_t seed[32], key[32];
    uint32_t id = 0;
    memset(seed, 7, sizeof seed);
    CHECK_EQ_INT(mw_wallet_create("w", MW_SEED_MONERO_LEGACY, seed, 32, 0, &id), MW_OK);
    CHECK_EQ_INT(mw_wallet_store_last_height(), 0);
    CHECK_EQ_INT(mw_wallet_store_set_last_height(3900000u), MW_OK);
    CHECK_EQ_INT(mw_wallet_set_restore_height(id, 3111222u, true), MW_OK);
    CHECK_EQ_INT(mw_wallet_get(id)->bal_flags & MW_BIRTH_AUTO, 0);
    CHECK_EQ_INT(mw_wallet_set_restore_height(id, 3111222u, false), MW_OK);
    CHECK(mw_wallet_set_restore_height(id + 5, 1u, true) != MW_OK);
    (void)key;
    mw_wallet_store_close();
    CHECK_EQ_INT(mw_wallet_store_last_height(), 3900000u);
    const wallet_entry_t* w = mw_wallet_get(id);
    CHECK(w != NULL);
    if (w) CHECK_EQ_INT(w->restore_height, 3111222u);
    if (w) CHECK(w->bal_flags & MW_BIRTH_AUTO);
}

MW_TEST(test_chain_message)
{
    uint8_t msg[64], out[256];
    size_t n = 0;
    mw_link_msg_t m;
    mw_link_chain_t c;
    const uint8_t pl[12] = { 0x27,0x96,0x3A,0, 0x10,0x27,0,0, 0xA0,0x86,0x01,0 };
    CHECK_EQ_INT(mw_link_init(), MW_OK);
    CHECK(!mw_link_chain_take(&c));
    CHECK_EQ_INT(mw_link_msg_build(MW_LINK_CMD_CHAIN, 0, pl, 12, msg, sizeof msg, &n), MW_OK);
    mw_link_set_state(MW_LINK_STATE_MENU, 0);
    size_t r = mw_link_handle(msg, n, out, sizeof out);
    CHECK_EQ_INT(mw_link_msg_parse(out, r, &m), MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_ERROR);
    CHECK(!mw_link_chain_take(&c));
    mw_link_set_state(MW_LINK_STATE_WALLET, 1);
    r = mw_link_handle(msg, n, out, sizeof out);
    CHECK_EQ_INT(mw_link_msg_parse(out, r, &m), MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_ACK);
    CHECK(mw_link_chain_take(&c));
    CHECK_EQ_INT(c.tip, 3839527u);
    CHECK_EQ_INT(c.scan_from, 10000u);
    CHECK_EQ_INT(c.first, 100000u);
    CHECK(!mw_link_chain_take(&c));
    CHECK_EQ_INT(mw_link_msg_build(MW_LINK_CMD_CHAIN, 0, pl, 11, msg, sizeof msg, &n), MW_OK);
    r = mw_link_handle(msg, n, out, sizeof out);
    CHECK_EQ_INT(mw_link_msg_parse(out, r, &m), MW_OK);
    CHECK_EQ_INT(m.cmd, MW_LINK_RSP_ERROR);
    mw_link_deinit();
}

MW_TEST(test_viewonly_qr)
{
    uint8_t seed[32];
    char j[480];
    size_t n = 0;
    mw_account_keys_t k;
    memset(seed, 5, sizeof seed);
    CHECK_EQ_INT(mw_seed_to_keys(MW_SEED_MONERO_LEGACY, seed, 32, "", &k), MW_OK);
    CHECK_EQ_INT(mw_ops_viewonly_qr(&k, MW_NET_MAINNET, "a\"b", 3838527u, j, sizeof j, &n), MW_OK);
    CHECK_EQ_INT(strlen(j), n);
    CHECK(strstr(j, "\"primaryAddress\":\"4") != NULL);
    CHECK(strstr(j, "\"privateViewKey\":\"") != NULL);
    CHECK(strstr(j, "\"restoreHeight\":3838527,") != NULL);
    CHECK(strstr(j, "\"walletName\":\"a\\\"b\"}") != NULL);
    CHECK(mw_ops_viewonly_qr(&k, MW_NET_MAINNET, "a", 1, j, 100, &n) != MW_OK);
}

int main(void)
{
    RUN_TEST(test_height_at);
    RUN_TEST(test_height_time_and_month);
    RUN_TEST(test_height_of_output);
    RUN_TEST(test_height_export);
    RUN_TEST(test_birth_kept_per_variant);
    RUN_TEST(test_birth_without_key_images);
    RUN_TEST(test_directory_heights);
    RUN_TEST(test_chain_message);
    RUN_TEST(test_viewonly_qr);
    return mw_test_summary();
}
