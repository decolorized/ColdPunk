// Optional pairing of a PC (0.3.41): src/crypto/pair.c against the Python
// twin (tools/ble_link/pair.py), the table edits, and the sealed store
// wallet/pairs.c (load / save / remove, wiped by a factory reset).
#include "test_framework.h"
#include "crypto/pair.h"
#include "crypto/x25519.h"
#include "crypto/memzero.h"
#include "wallet/pairs.h"
#include "wallet/file_store.h"
#include "wallet/secure_storage.h"

void mw_host_store_set_dir(const char* dir);
void mw_host_store_reset(void);
#define STORE_DIR "build/test_pair_store"

#include <string.h>

// tools/ble_link/pair.py with keys k(b) = b, b+1, ..., b+31:
// pc_priv k(0x11), dev_priv k(0x41), e_pc k(0x71), e_dev k(0xA1), sid 0x30..0x43
static const char* V_SPC  = "4d27bcee3135c4944b28d27dd809b07be10c35160d20131caa7e85575498d07c";
static const char* V_SDEV = "64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466";
static const char* V_EPC  = "d214723afdfe2cddbdc929b18a5e43017e44445fc5d6c8fcf88b1868c53f395c";
static const char* V_EDEV = "ad438bfae31f6c093d61d4339255ea798092c9fadd07b97827f4b0ae9dee7c1c";
static const char* V_ISK  = "0c7ef73bc24536fab6feac4fa2a451fd4027580221b8ce269958da21449f0662";
static const char* V_PCID = "7085dc15e39492ca";

static void k(uint8_t* o, uint8_t b) { for (int i = 0; i < 32; ++i) o[i] = (uint8_t)(b + i); }
static void hx(const char* h, uint8_t* out, size_t n) { (void)mw_test_hex(h, out, n); }

MW_TEST(test_pair_matches_python) {
    uint8_t pc[32], dev[32], epc[32], edev[32], sid[20];
    k(pc, 0x11); k(dev, 0x41); k(epc, 0x71); k(edev, 0xA1);
    for (int i = 0; i < 20; ++i) sid[i] = (uint8_t)(0x30 + i);
    uint8_t S_pc[32], S_dev[32], E_pc[32], E_dev[32], w[32];
    mw_x25519_base(S_pc, pc);   hx(V_SPC, w, 32);  CHECK_EQ_MEM(S_pc, w, 32);
    mw_x25519_base(S_dev, dev); hx(V_SDEV, w, 32); CHECK_EQ_MEM(S_dev, w, 32);
    mw_x25519_base(E_pc, epc);  hx(V_EPC, w, 32);  CHECK_EQ_MEM(E_pc, w, 32);
    mw_x25519_base(E_dev, edev); hx(V_EDEV, w, 32); CHECK_EQ_MEM(E_dev, w, 32);
    uint8_t a[32], b[32];
    CHECK(mw_pair_isk_pc(a, epc, pc, E_dev, S_dev, E_pc, sid, 20));
    CHECK(mw_pair_isk_dev(b, edev, dev, E_pc, S_pc, E_dev, sid, 20));
    hx(V_ISK, w, 32);
    CHECK_EQ_MEM(a, w, 32);
    CHECK_EQ_MEM(b, w, 32);
    uint8_t id[8], wid[8];
    mw_pair_pc_id(S_pc, id);
    hx(V_PCID, wid, 8);
    CHECK_EQ_MEM(id, wid, 8);
    // another PC static key (a PC that only knows pc_id): other ISK
    uint8_t other[32], S_o[32];
    k(other, 0x12);
    mw_x25519_base(S_o, other);
    CHECK(mw_pair_isk_pc(a, epc, other, E_dev, S_dev, E_pc, sid, 20));
    CHECK(memcmp(a, w, 32) != 0);
    // a fake device (other static key): other ISK on the PC side
    CHECK(mw_pair_isk_pc(a, epc, pc, E_dev, S_o, E_pc, sid, 20));
    CHECK(memcmp(a, w, 32) != 0);
    // other session id
    CHECK(mw_pair_isk_dev(b, edev, dev, E_pc, S_pc, E_dev, sid, 19));
    CHECK(memcmp(b, w, 32) != 0);
    // zero point refused
    uint8_t zero[32] = {0};
    CHECK(!mw_pair_isk_dev(b, edev, dev, zero, S_pc, E_dev, sid, 20));
    CHECK(mw_ct_is_zero(b, 32));
}

static mw_pair_table_t s_t, s_u;

MW_TEST(test_pair_table) {
    memset(&s_t, 0, sizeof s_t);
    uint8_t pub[32], id[8];
    k(pub, 1);
    mw_pair_pc_id(pub, id);
    CHECK(mw_pair_find(&s_t, id) == NULL);             // no key: nothing found
    mw_pair_new_dev_key(&s_t, NULL);
    CHECK(s_t.have_key);
    uint8_t chk[32];
    mw_x25519_base(chk, s_t.dev_priv);
    CHECK_EQ_MEM(chk, s_t.dev_pub, 32);
    for (int i = 0; i < MW_PAIR_MAX; ++i) {
        k(pub, (uint8_t)(1 + i));
        char nm[40];
        snprintf(nm, sizeof nm, "PC %d\x01", i);
        CHECK(mw_pair_add(&s_t, pub, (const uint8_t*)nm, strlen(nm)));
    }
    CHECK_EQ_INT(s_t.n, MW_PAIR_MAX);
    CHECK_EQ_STR(s_t.pc[3].name, "PC 3?");               // kept printable
    k(pub, 100);
    CHECK(!mw_pair_add(&s_t, pub, (const uint8_t*)"x", 1));   // full
    k(pub, 3);                                           // same key: replaced, not added
    CHECK(mw_pair_add(&s_t, pub, (const uint8_t*)"Renamed", 7));
    CHECK_EQ_INT(s_t.n, MW_PAIR_MAX);
    mw_pair_pc_id(pub, id);
    const mw_pair_pc_t* e = mw_pair_find(&s_t, id);
    CHECK(e != NULL);
    if (e) CHECK_EQ_STR(e->name, "Renamed");
    CHECK(mw_pair_remove(&s_t, id));
    CHECK(!mw_pair_remove(&s_t, id));
    CHECK(mw_pair_find(&s_t, id) == NULL);
    CHECK_EQ_INT(s_t.n, MW_PAIR_MAX - 1);
    // long name cut at MW_PAIR_NAME_MAX
    char lng[60];
    memset(lng, 'a', sizeof lng);
    CHECK(mw_pair_add(&s_t, pub, (const uint8_t*)lng, sizeof lng));
    mw_pair_pc_id(pub, id);
    e = mw_pair_find(&s_t, id);
    CHECK(e && strlen(e->name) == MW_PAIR_NAME_MAX);
}

MW_TEST(test_pairs_store) {
    mw_host_store_set_dir(STORE_DIR);
    mw_host_store_reset();
    CHECK_EQ_INT(mw_secure_key_provision(), MW_OK);
    CHECK_EQ_INT(mw_fstore_init(), MW_OK);
    CHECK_EQ_INT(mw_fstore_wipe_all(), MW_OK);
    CHECK_EQ_INT(mw_pairs_load(&s_u), MW_OK);           // no file: empty table
    CHECK(!s_u.have_key);
    CHECK_EQ_INT(s_u.n, 0);
    CHECK_EQ_INT(mw_pairs_save(&s_t), MW_OK);
    size_t len = 0;
    CHECK_EQ_INT(mw_fstore_size(MW_PAIRS_NAME, &len), MW_OK);
    CHECK_EQ_INT(len, 12 + 16 + 40 + 65 * s_t.n);
    // sealed: the device key does not appear in the file
    uint8_t f[1024];
    size_t got = 0;
    CHECK_EQ_INT(mw_fstore_read(MW_PAIRS_NAME, f, sizeof f, &got), MW_OK);
    bool found = false;
    for (size_t i = 0; i + 32 <= got; ++i) if (!memcmp(f + i, s_t.dev_priv, 32)) found = true;
    CHECK(!found);
    CHECK_EQ_INT(mw_pairs_load(&s_u), MW_OK);
    CHECK(s_u.have_key);
    CHECK_EQ_MEM(s_u.dev_priv, s_t.dev_priv, 32);
    CHECK_EQ_MEM(s_u.dev_pub, s_t.dev_pub, 32);
    CHECK_EQ_INT(s_u.n, s_t.n);
    for (int i = 0; i < s_t.n; ++i) {
        CHECK_EQ_MEM(s_u.pc[i].pc_pub, s_t.pc[i].pc_pub, 32);
        CHECK_EQ_MEM(s_u.pc[i].pc_id, s_t.pc[i].pc_id, 8);
        CHECK_EQ_STR(s_u.pc[i].name, s_t.pc[i].name);
    }
    // a flipped byte: refused, empty table
    f[40] ^= 1;
    CHECK_EQ_INT(mw_fstore_write(MW_PAIRS_NAME, f, got), MW_OK);
    CHECK(mw_pairs_load(&s_u) != MW_OK);
    CHECK(!s_u.have_key);
    CHECK_EQ_INT(s_u.n, 0);
    // n = 0 removes the file (and the device key with it)
    s_u = s_t;
    s_u.n = 0;
    CHECK_EQ_INT(mw_pairs_save(&s_u), MW_OK);
    CHECK(mw_fstore_size(MW_PAIRS_NAME, &len) != MW_OK);
    // a factory reset wipes the pairings
    CHECK_EQ_INT(mw_pairs_save(&s_t), MW_OK);
    CHECK_EQ_INT(mw_fstore_wipe_all(), MW_OK);
    CHECK_EQ_INT(mw_pairs_load(&s_u), MW_OK);
    CHECK(!s_u.have_key);
    CHECK_EQ_INT(s_u.n, 0);
    mw_memzero(&s_t, sizeof s_t);
}

int main(void) {
    printf("== test_pair ==\n");
    RUN_TEST(test_pair_matches_python);
    RUN_TEST(test_pair_table);
    RUN_TEST(test_pairs_store);
    return mw_test_summary();
}
