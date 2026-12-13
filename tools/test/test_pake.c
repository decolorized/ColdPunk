// PAKE of the wireless links (src/crypto/pake.c, 0.3.40): Elligator 2 and
// the whole exchange against the Python twin (tools/ble_link/pake.py, the
// vectors in pake_vectors.h come from it), plus the properties the links
// rely on.
#include "test_framework.h"
#include "crypto/pake.h"
#include "crypto/x25519.h"
#include "crypto/memzero.h"

#include <string.h>

#include "pake_vectors.h"

MW_TEST(test_map_matches_python) {
    for (int i = 0; i < 5; ++i) {
        uint8_t u[32];
        mw_x25519_map(u, V_MAP_IN[i]);
        CHECK_EQ_MEM(u, V_MAP_OUT[i], 32);
    }
}

MW_TEST(test_exchange_matches_python) {
    uint8_t g[32], ya[32], yb[32], ia[32], ib[32];
    mw_pake_generator(g, V_CODE, V_CI, V_SID, sizeof V_SID);
    CHECK_EQ_MEM(g, V_G, 32);
    CHECK(mw_pake_share(ya, V_YA, g));
    CHECK(mw_pake_share(yb, V_YB, g));
    CHECK_EQ_MEM(ya, V_SA, 32);
    CHECK_EQ_MEM(yb, V_SB, 32);
    CHECK(mw_pake_isk(ia, V_YA, yb, ya, yb, V_SID, sizeof V_SID));
    CHECK(mw_pake_isk(ib, V_YB, ya, ya, yb, V_SID, sizeof V_SID));
    CHECK_EQ_MEM(ia, V_ISK, 32);
    CHECK_EQ_MEM(ib, V_ISK, 32);
}

MW_TEST(test_wrong_code_other_key) {
    uint8_t g1[32], g2[32], sa[32], sb[32], ia[32], ib[32];
    mw_pake_generator(g1, "042917", V_CI, V_SID, sizeof V_SID);
    mw_pake_generator(g2, "042918", V_CI, V_SID, sizeof V_SID);
    CHECK(memcmp(g1, g2, 32) != 0);
    CHECK(mw_pake_share(sa, V_YA, g2));                // the PC typed a wrong code
    CHECK(mw_pake_share(sb, V_YB, g1));
    CHECK(mw_pake_isk(ia, V_YA, sb, sa, sb, V_SID, sizeof V_SID));
    CHECK(mw_pake_isk(ib, V_YB, sa, sa, sb, V_SID, sizeof V_SID));
    CHECK(memcmp(ia, ib, 32) != 0);
    // another channel or session id: another generator
    mw_pake_generator(g2, "042917", "cpa2 x", V_SID, sizeof V_SID);
    CHECK(memcmp(g1, g2, 32) != 0);
    mw_pake_generator(g2, "042917", V_CI, V_SID, sizeof V_SID - 1);
    CHECK(memcmp(g1, g2, 32) != 0);
}

MW_TEST(test_zero_share_refused) {
    uint8_t zero[32] = {0}, isk[32], one[32] = {1};
    CHECK(!mw_pake_isk(isk, V_YA, zero, zero, V_SB, V_SID, sizeof V_SID));
    CHECK(mw_ct_is_zero(isk, 32));
    CHECK(!mw_pake_isk(isk, V_YA, one, one, V_SB, V_SID, sizeof V_SID));   // order 4: K = 0
}

static uint32_t s_ctr;
static void fake_rnd(void* out, size_t n) {
    // first two draws are rejected (>= 4 294 000 000), then 1 234 567 890
    static const uint32_t seq[] = { 0xFFFFFFFFu, 4294000000u, 1234567890u };
    uint32_t v = seq[s_ctr < 3 ? s_ctr : 2];
    s_ctr++;
    uint8_t* p = (uint8_t*)out;
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(v >> (8 * (i & 3)));
}

MW_TEST(test_random_code) {
    char c[7];
    s_ctr = 0;
    mw_pake_random_code(c, fake_rnd);
    CHECK_EQ_STR(c, "567890");
    CHECK_EQ_INT((int)s_ctr, 3);
    for (int i = 0; i < 50; ++i) {
        mw_pake_random_code(c, NULL);
        CHECK_EQ_INT((int)strlen(c), 6);
        for (int k = 0; k < 6; ++k) CHECK(c[k] >= '0' && c[k] <= '9');
    }
}

int main(void) {
    RUN_TEST(test_map_matches_python);
    RUN_TEST(test_exchange_matches_python);
    RUN_TEST(test_wrong_code_other_key);
    RUN_TEST(test_zero_share_refused);
    RUN_TEST(test_random_code);
    return mw_test_summary();
}
