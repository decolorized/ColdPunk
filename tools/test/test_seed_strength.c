// Seed plausibility checks (seed_strength.h): no false alarms on random
// seeds, and the obvious weak ones are caught.
#include "test_framework.h"

#include "monero/seed_strength.h"
#include "crypto/random.h"

#include <string.h>

MW_TEST(test_random_seeds_pass)
{
    static const uint8_t stream[] = "seed strength test stream";
    mw_random_set_test_source(stream, sizeof(stream));
    unsigned alarms = 0;
    for (int k = 0; k < 20000; ++k) {
        uint8_t s[32];
        uint16_t w[24];
        mw_random_bytes(s, sizeof s);
        mw_random_bytes(w, sizeof w);
        for (int i = 0; i < 24; ++i) w[i] = (uint16_t)(w[i] % 1626u);
        s[31] &= 0x0f;                                    // a reduced scalar
        if (mw_seed_check_secret(s, 32, 256, 1)) alarms++;
        if (mw_seed_check_secret(s, 19, 150, 0)) alarms++;
        if (mw_seed_check_words(w, 24, 1626)) alarms++;
        if (mw_seed_check_words(w, 15, 2048)) alarms++;
    }
    CHECK_EQ_INT(alarms, 0);
}

MW_TEST(test_weak_secrets_caught)
{
    uint8_t s[32];
    memset(s, 0, sizeof s);
    CHECK(mw_seed_check_secret(s, 32, 256, 1) & MW_SEEDW_SMALL);      // "abbey x25"
    CHECK(mw_seed_check_secret(s, 19, 150, 0) != 0);
    s[0] = 1;
    CHECK(mw_seed_check_secret(s, 32, 256, 1) & MW_SEEDW_SMALL);      // key = 1
    for (int i = 0; i < 32; ++i) s[i] = (uint8_t)(i & 3 ? 0xAB : 0x12);
    CHECK(mw_seed_check_secret(s, 32, 256, 1) & MW_SEEDW_PERIODIC);
    memset(s, 0xFF, sizeof s);
    s[31] = 0x0f;
    CHECK(mw_seed_check_secret(s, 32, 256, 1) & (MW_SEEDW_BIT_BIAS | MW_SEEDW_BIT_RUN));
    // l - 1
    static const uint8_t lm1[32] = {
        0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2,
        0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };
    CHECK(mw_seed_check_secret(lm1, 32, 256, 1) & MW_SEEDW_SMALL);
}

MW_TEST(test_weak_words_caught)
{
    uint16_t w[24];
    for (int i = 0; i < 24; ++i) w[i] = 0;                          // same word
    CHECK(mw_seed_check_words(w, 24, 1626) & MW_SEEDW_WORDS);
    for (int i = 0; i < 24; ++i) w[i] = (uint16_t)(100 + i);          // alphabetical run
    CHECK(mw_seed_check_words(w, 24, 1626) & MW_SEEDW_WORD_PATTERN);
    for (int i = 0; i < 15; ++i) w[i] = (uint16_t)((2040 + 3 * i) % 2048);   // wraps
    CHECK(mw_seed_check_words(w, 15, 2048) & MW_SEEDW_WORD_PATTERN);
    for (int i = 0; i < 24; ++i) w[i] = (uint16_t)((i % 4) * 400 + 7); // 4 words cycled
    CHECK(mw_seed_check_words(w, 24, 1626) & MW_SEEDW_WORD_REPEATS);
}

int main(void)
{
    RUN_TEST(test_random_seeds_pass);
    RUN_TEST(test_weak_secrets_caught);
    RUN_TEST(test_weak_words_caught);
    return mw_test_summary();
}
