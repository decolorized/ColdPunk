// 0.3.45 (owner: "Доделай отсутствие ключей в psram"):
//   - the CryptoNight scratchpad (PSRAM on the device) is stored masked:
//     same hash, but the stored lines are not the plain AES output;
//   - the LVGL heap (src/hal/ui_heap.c): internal RAM above the reserve,
//     PSRAM below it, growing internal blocks stay internal, every free wipes.
#include "test_framework.h"

#include "crypto/chacha.h"
#include "hal/ui_heap.h"

#include <string.h>
#include <time.h>

void mw_cn_slow_hash_test_mask(int on);
const uint8_t* mw_cn_slow_hash_test_scratch(void);

static uint8_t s_first[128];
static int     s_got;

static void grab(int permille, void* user) {
    (void)user;
    if (permille == 100 && !s_got) {          // fill done, loop not started
        memcpy(s_first, mw_cn_slow_hash_test_scratch(), sizeof s_first);
        s_got = 1;
    }
}

static double run(const char* pw, uint8_t out[32], uint8_t first[128]) {
    s_got = 0;
    mw_cn_slow_hash_set_progress(grab, NULL);
    const clock_t t0 = clock();
    CHECK_EQ_INT(mw_cn_slow_hash(pw, strlen(pw), out), 0);
    const double s = (double)(clock() - t0) / CLOCKS_PER_SEC;
    mw_cn_slow_hash_set_progress(NULL, NULL);
    CHECK(s_got);
    memcpy(first, s_first, 128);
    return s;
}

MW_TEST(test_cn_scratchpad_masked) {
    CHECK_EQ_INT(mw_cn_slow_hash_init(), 0);
    uint8_t h_plain[32], h_m1[32], h_m2[32];
    uint8_t f_plain[128], f_m1[128], f_m2[128];

    mw_cn_slow_hash_test_mask(0);
    const double t_plain = run("correct horse battery", h_plain, f_plain);
    mw_cn_slow_hash_test_mask(1);
    const double t_mask = run("correct horse battery", h_m1, f_m1);
    run("correct horse battery", h_m2, f_m2);

    CHECK_EQ_MEM(h_plain, h_m1, 32);          // same result
    CHECK_EQ_MEM(h_m1, h_m2, 32);
    CHECK(memcmp(f_plain, f_m1, 128) != 0);   // stored lines are not the plain ones
    CHECK(memcmp(f_m1, f_m2, 128) != 0);      // fresh mask key per hash
    // the masked copy shares no 16-byte line with the plain one
    int same = 0;
    for (int i = 0; i < 8; ++i) same += memcmp(f_plain + 16 * i, f_m1 + 16 * i, 16) == 0;
    CHECK_EQ_INT(same, 0);
    printf("  cn_slow_hash: %.2f s plain, %.2f s masked (+%.0f %%)\n",
           t_plain, t_mask, t_plain > 0 ? 100.0 * (t_mask - t_plain) / t_plain : 0.0);

    // the scratchpad is wiped after the hash in both modes
    const uint8_t* sp = mw_cn_slow_hash_test_scratch();
    size_t nz = 0;
    for (size_t i = 0; i < 2097152u; ++i) nz += sp[i] != 0;
    CHECK_EQ_INT((int)nz, 0);
    mw_cn_slow_hash_free();
}

MW_TEST(test_ui_heap_psram_first) {
    // 0.3.48 default: PSRAM first even with plenty of internal RAM
    mw_ui_heap_set_prefer_psram(true);
    mw_ui_heap_test_set_internal_free(1024u * 1024u);
    char* a = (char*)mw_ui_heap_alloc(100);
    CHECK(a != NULL);
    CHECK(!mw_ui_heap_is_internal(a));
    char* a2 = (char*)mw_ui_heap_realloc(a, 300);       // grows: still PSRAM
    CHECK(a2 != NULL);
    CHECK(!mw_ui_heap_is_internal(a2));
    const uint32_t w0 = mw_ui_heap_test_wiped();
    mw_ui_heap_free(a2);
    CHECK_EQ_INT((int)(mw_ui_heap_test_wiped() - w0), 1);   // wiped at free
    mw_ui_heap_test_set_internal_free(0);
}

MW_TEST(test_ui_heap_placement) {
    mw_ui_heap_stats_t st0, st;
    mw_ui_heap_set_prefer_psram(false);       // the internal-RAM rule (0.3.45)
    mw_ui_heap_stats(&st0);

    // plenty of internal RAM: internal
    mw_ui_heap_test_set_internal_free(1024u * 1024u);
    char* a = (char*)mw_ui_heap_alloc(100);
    CHECK(a != NULL);
    CHECK(mw_ui_heap_is_internal(a));
    strcpy(a, "seed words here");

    // internal RAM at the reserve: a new block goes to PSRAM
    mw_ui_heap_test_set_internal_free(1000);
    char* b = (char*)mw_ui_heap_alloc(200);
    CHECK(b != NULL);
    CHECK(!mw_ui_heap_is_internal(b));
    mw_ui_heap_stats(&st);
    CHECK_EQ_INT((int)(st.to_psram - st0.to_psram), 1);

    // ...but a growing internal block (typed password) stays internal
    char* a2 = (char*)mw_ui_heap_realloc(a, 300);
    CHECK(a2 != NULL);
    CHECK(mw_ui_heap_is_internal(a2));
    CHECK_EQ_STR(a2, "seed words here");

    // shrink a little: same block, tail wiped
    memset(a2 + 16, 'x', 284);
    char* a3 = (char*)mw_ui_heap_realloc(a2, 280);
    CHECK(a3 == a2);
    CHECK_EQ_STR(a3, "seed words here");

    const uint32_t w0 = mw_ui_heap_test_wiped();
    mw_ui_heap_free(a3);
    mw_ui_heap_free(b);
    mw_ui_heap_free(NULL);
    CHECK_EQ_INT((int)(mw_ui_heap_test_wiped() - w0), 2);   // both zeroed before free
    // realloc moved a -> a2: the old one was wiped too (counted earlier)
    CHECK(mw_ui_heap_test_wiped() >= 3);

    mw_ui_heap_stats(&st);
    CHECK_EQ_INT((int)st.blocks, (int)st0.blocks);
    CHECK_EQ_INT((int)st.live_int, (int)st0.live_int);
    CHECK_EQ_INT((int)st.live_ps, (int)st0.live_ps);

    // a pointer without our header is left alone
    static uint8_t foreign[64] = {0};
    mw_ui_heap_free(foreign + 16);
    mw_ui_heap_stats(&st);
    CHECK_EQ_INT((int)(st.bad_free - st0.bad_free), 1);

    mw_ui_heap_test_set_internal_free(0);
    mw_ui_heap_set_prefer_psram(true);
}

MW_TEST(test_ui_heap_many) {
    // random alloc / realloc / free, contents kept
    enum { N = 200 };
    uint8_t* p[N] = {0};
    size_t   n[N] = {0};
    uint32_t r = 12345;
    for (int step = 0; step < 20000; ++step) {
        r = r * 1103515245u + 12345u;
        const int i = (int)((r >> 8) % N);
        const size_t sz = 1 + ((r >> 16) % 600);
        if (!p[i]) {
            p[i] = (uint8_t*)mw_ui_heap_alloc(sz);
            n[i] = sz;
            memset(p[i], (uint8_t)i, sz);
        } else if (r & 1) {
            uint8_t* q = (uint8_t*)mw_ui_heap_realloc(p[i], sz);
            CHECK(q != NULL);
            const size_t keep = sz < n[i] ? sz : n[i];
            for (size_t k = 0; k < keep; ++k) if (q[k] != (uint8_t)i) { CHECK(0); break; }
            memset(q, (uint8_t)i, sz);
            p[i] = q; n[i] = sz;
        } else {
            for (size_t k = 0; k < n[i]; ++k) if (p[i][k] != (uint8_t)i) { CHECK(0); break; }
            mw_ui_heap_free(p[i]);
            p[i] = NULL;
        }
    }
    for (int i = 0; i < N; ++i) mw_ui_heap_free(p[i]);
    mw_ui_heap_stats_t st;
    mw_ui_heap_stats(&st);
    CHECK_EQ_INT((int)st.blocks, 0);
}

int main(void) {
    printf("== test_secret_mem ==\n");
    RUN_TEST(test_cn_scratchpad_masked);
    RUN_TEST(test_ui_heap_psram_first);
    RUN_TEST(test_ui_heap_placement);
    RUN_TEST(test_ui_heap_many);
    return mw_test_summary();
}
