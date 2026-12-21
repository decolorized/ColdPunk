// Fewer buttons (0.3.46): logical events from 2 / 4 / 6 physical buttons.
// SPDX-License-Identifier: MIT
#include "test_framework.h"
#include "ui/button_modes.h"
#include "ui/game_model.h"

#include <string.h>

#define B(x) (1u << (unsigned)(x))

static mw_bev_t ev[2048];
static int nev;

// Runs polls every 10 ms from t0 to t1 with mask `phys`, collecting events.
static uint32_t run(mw_bmap_t* m, uint32_t phys, uint32_t t0, uint32_t t1) {
    for (uint32_t t = t0; t <= t1; t += 10) {
        mw_bev_t e[8];
        int k = mw_bmap_poll(m, phys, t, e, 8);
        for (int i = 0; i < k && nev < 2048; i++) ev[nev++] = e[i];
    }
    return t1 + 10;
}

// Number of completed taps (press edge followed by release) of b.
static int presses(mw_button_t b) {
    int n = 0;
    for (int i = 0; i < nev; i++) if (ev[i].b == b && !ev[i].released && ev[i].hold_ms == 0) n++;
    return n;
}
static int releases(mw_button_t b, uint32_t min_hold) {
    int n = 0;
    for (int i = 0; i < nev; i++) if (ev[i].b == b && ev[i].released && ev[i].hold_ms >= min_hold) n++;
    return n;
}

static const uint32_t SIX  = B(MW_BTN_UP) | B(MW_BTN_DOWN) | B(MW_BTN_LEFT) | B(MW_BTN_RIGHT) |
                             B(MW_BTN_SELECT) | B(MW_BTN_BACK);
static const uint32_t FOUR = B(MW_BTN_UP) | B(MW_BTN_DOWN) | B(MW_BTN_SELECT) | B(MW_BTN_BACK);
static const uint32_t TWO  = B(MW_BTN_DOWN) | B(MW_BTN_SELECT);

MW_TEST(test_mode_detect) {
    CHECK_EQ_INT(mw_bmode_for(SIX), MW_BMODE_FULL);
    CHECK_EQ_INT(mw_bmode_for(FOUR), MW_BMODE_FOUR);
    CHECK_EQ_INT(mw_bmode_for(TWO), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_UP) | B(MW_BTN_SELECT)), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_UP) | B(MW_BTN_DOWN) | B(MW_BTN_SELECT)), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_BACK) | B(MW_BTN_SELECT)), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_DOWN) | B(MW_BTN_SELECT) | B(MW_BTN_BACK)), MW_BMODE_FOUR);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_SELECT)), MW_BMODE_FOUR);   // nothing to do
    CHECK_EQ_INT(mw_bmode_logical(TWO), FOUR);
    { mw_bmap_t m; mw_bmap_init(&m, B(MW_BTN_UP) | B(MW_BTN_DOWN) | B(MW_BTN_SELECT));
      CHECK_EQ_INT(m.nav, MW_BTN_DOWN);
      mw_bmap_init(&m, B(MW_BTN_BACK) | B(MW_BTN_SELECT));
      CHECK_EQ_INT(m.nav, MW_BTN_BACK); }
    CHECK_EQ_INT(mw_bmode_logical(FOUR), FOUR);
}

MW_TEST(test_full_passthrough) {
    mw_bmap_t m; mw_bmap_init(&m, SIX); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_LEFT), t, t + 100);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_LEFT), 1);
    CHECK_EQ_INT(releases(MW_BTN_LEFT, 90), 1);
    // held events carry a growing hold
    int held = 0;
    for (int i = 0; i < nev; i++) if (!ev[i].released && ev[i].hold_ms > 0) held++;
    CHECK(held >= 9);
}

MW_TEST(test_two_single_is_down) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_DOWN), t, t + 80);
    uint32_t rel = t;
    t = run(&m, 0, t, t + 200);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);          // still in the window
    t = run(&m, 0, t, rel + MW_BMODE_DOUBLE_MS + 20);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    CHECK_EQ_INT(releases(MW_BTN_DOWN, 1), 1);
    CHECK_EQ_INT(presses(MW_BTN_UP), 0);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 0);
}

MW_TEST(test_two_double_is_up) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_DOWN), t, t + 80);
    t = run(&m, 0, t, t + 150);
    t = run(&m, B(MW_BTN_DOWN), t, t + 250);        // released after the window: still double
    t = run(&m, 0, t, t + 600);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);
}

MW_TEST(test_two_late_second_is_two_downs) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_DOWN), t, t + 80);
    t = run(&m, 0, t, t + 400);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    t = run(&m, B(MW_BTN_DOWN), t, t + 80);
    t = run(&m, 0, t, t + 400);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 2);
    CHECK_EQ_INT(presses(MW_BTN_UP), 0);
}

MW_TEST(test_two_hold_is_back) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_DOWN), t, t + 900);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 0);          // only on release
    t = run(&m, 0, t, t + 500);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 1);
    CHECK_EQ_INT(releases(MW_BTN_BACK, 1), 1);
    CHECK_EQ_INT(releases(MW_BTN_BACK, MW_BMODE_BACK_MS), 0);   // short BACK
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);
}

MW_TEST(test_two_very_long_is_long_back) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_DOWN), t, t + 2100);
    CHECK_EQ_INT(releases(MW_BTN_BACK, MW_BMODE_BACK_MS), 1);   // sent while held
    t = run(&m, 0, t, t + 500);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 1);                       // nothing more
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);
}

MW_TEST(test_two_single_then_hold) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_DOWN), t, t + 80);
    t = run(&m, 0, t, t + 100);
    t = run(&m, B(MW_BTN_DOWN), t, t + 800);        // second press held: back
    t = run(&m, 0, t, t + 400);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 1);
    CHECK_EQ_INT(presses(MW_BTN_UP), 0);
}

MW_TEST(test_two_select_passthrough) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_SELECT), t, t + 700);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(releases(MW_BTN_SELECT, 600), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN) + presses(MW_BTN_UP) + presses(MW_BTN_BACK), 0);
}

MW_TEST(test_game_wrap_moves) {
    mw_game_t g; memset(&g, 0, sizeof(g));
    g.cols = 4; g.rows = 3; g.cells = 12;
    CHECK_EQ_INT(mw_game_step_wrap(&g, 3, 1), 4);      // row end -> next row
    CHECK_EQ_INT(mw_game_step_wrap(&g, 11, 1), 0);     // last -> first
    CHECK_EQ_INT(mw_game_step_wrap(&g, 0, -1), 11);
    CHECK_EQ_INT(mw_game_row_wrap(&g, 1, 1), 5);       // same column
    CHECK_EQ_INT(mw_game_row_wrap(&g, 9, 1), 1);       // bottom -> top
    CHECK_EQ_INT(mw_game_row_wrap(&g, 2, -1), 10);
    // every cell reachable with "next cell" alone
    int i = 0, seen = 0;
    for (int k = 0; k < 12; k++) { seen |= 1 << i; i = mw_game_step_wrap(&g, i, 1); }
    CHECK_EQ_INT(seen, 0xFFF);
}

MW_TEST(test_three_up_passthrough) {
    mw_bmap_t m; mw_bmap_init(&m, B(MW_BTN_UP) | B(MW_BTN_DOWN) | B(MW_BTN_SELECT)); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_UP), t, t + 80);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);
}

MW_TEST(test_left_right_only) {
    const uint32_t lr4 = B(MW_BTN_LEFT) | B(MW_BTN_RIGHT) | B(MW_BTN_SELECT) | B(MW_BTN_BACK);
    CHECK_EQ_INT(mw_bmode_for(lr4), MW_BMODE_FOUR);
    CHECK_EQ_INT(mw_bmode_logical(lr4), FOUR);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_RIGHT) | B(MW_BTN_SELECT)), MW_BMODE_TWO);
    mw_bmap_t m; mw_bmap_init(&m, lr4); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_LEFT), t, t + 60);
    t = run(&m, 0, t, t + 20);
    t = run(&m, B(MW_BTN_RIGHT), t, t + 60);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    CHECK_EQ_INT(presses(MW_BTN_LEFT) + presses(MW_BTN_RIGHT), 0);
    // five buttons, no DOWN: RIGHT plays DOWN, LEFT stays LEFT
    CHECK_EQ_INT(mw_bmode_remap(B(MW_BTN_RIGHT), B(MW_BTN_UP) | B(MW_BTN_LEFT) | B(MW_BTN_RIGHT) |
                                B(MW_BTN_SELECT) | B(MW_BTN_BACK)), B(MW_BTN_DOWN));
    CHECK_EQ_INT(mw_bmode_remap(B(MW_BTN_LEFT), SIX), B(MW_BTN_LEFT));
}

// 0.3.52: two buttons without SELECT - both together are SELECT.
static const uint32_t UPDOWN = B(MW_BTN_UP) | B(MW_BTN_DOWN);

MW_TEST(test_pair_mode_detect) {
    CHECK_EQ_INT(mw_bmode_for(UPDOWN), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_LEFT) | B(MW_BTN_RIGHT)), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_UP) | B(MW_BTN_DOWN) | B(MW_BTN_BACK)), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(B(MW_BTN_DOWN)), MW_BMODE_FOUR);       // one button: nothing to chord
    mw_bmap_t m; mw_bmap_init(&m, UPDOWN);
    CHECK_EQ_INT(m.nav, MW_BTN_DOWN);
    CHECK(m.chord_sel);
    mw_bmap_init(&m, TWO);
    CHECK(!m.chord_sel);
}

MW_TEST(test_pair_both_is_select) {
    // DOWN first, UP 40 ms later, both held 120 ms
    mw_bmap_t m; mw_bmap_init(&m, UPDOWN); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_DOWN), t, t + 30);
    t = run(&m, UPDOWN, t, t + 120);
    t = run(&m, B(MW_BTN_UP), t, t + 20);       // released unevenly
    t = run(&m, 0, t, t + 600);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(releases(MW_BTN_SELECT, 0), 1);
    CHECK_EQ_INT(presses(MW_BTN_UP) + presses(MW_BTN_DOWN) + presses(MW_BTN_BACK), 0);
    // UP first this time
    nev = 0;
    t = run(&m, B(MW_BTN_UP), t, t + 60);
    t = run(&m, UPDOWN, t, t + 100);
    t = run(&m, 0, t, t + 600);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(presses(MW_BTN_UP) + presses(MW_BTN_DOWN) + presses(MW_BTN_BACK), 0);
}

MW_TEST(test_pair_hold_both_is_long_select) {
    mw_bmap_t m; mw_bmap_init(&m, UPDOWN); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, UPDOWN, t, t + 900);
    t = run(&m, 0, t, t + 600);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(releases(MW_BTN_SELECT, 800), 1);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 0);
}

MW_TEST(test_pair_single_buttons) {
    mw_bmap_t m; mw_bmap_init(&m, UPDOWN); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_UP), t, t + 60);        // short UP
    t = run(&m, 0, t, t + 400);
    t = run(&m, B(MW_BTN_DOWN), t, t + 60);      // short DOWN (NAV)
    t = run(&m, 0, t, t + 400);
    t = run(&m, B(MW_BTN_DOWN), t, t + 800);     // hold NAV = BACK
    t = run(&m, 0, t, t + 400);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 1);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 0);
    // UP held long stays UP (held events), no chord
    nev = 0;
    t = run(&m, B(MW_BTN_UP), t, t + 700);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(releases(MW_BTN_UP, 600), 1);
}

MW_TEST(test_two_select_with_nav_is_select_only) {
    mw_bmap_t m; mw_bmap_init(&m, TWO); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, B(MW_BTN_SELECT), t, t + 30);
    t = run(&m, TWO, t, t + 150);
    t = run(&m, 0, t, t + 600);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN) + presses(MW_BTN_UP) + presses(MW_BTN_BACK), 0);
    nev = 0;                                       // NAV first
    t = run(&m, B(MW_BTN_DOWN), t, t + 40);
    t = run(&m, TWO, t, t + 900);                  // held past BACK time
    t = run(&m, 0, t, t + 600);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN) + presses(MW_BTN_UP) + presses(MW_BTN_BACK), 0);
    nev = 0;                                       // a NAV tap still works afterwards
    t = run(&m, B(MW_BTN_DOWN), t, t + 60);
    t = run(&m, 0, t, t + 400);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
}

int main(void) {
    RUN_TEST(test_mode_detect);
    RUN_TEST(test_full_passthrough);
    RUN_TEST(test_two_single_is_down);
    RUN_TEST(test_two_double_is_up);
    RUN_TEST(test_two_late_second_is_two_downs);
    RUN_TEST(test_two_hold_is_back);
    RUN_TEST(test_two_very_long_is_long_back);
    RUN_TEST(test_two_single_then_hold);
    RUN_TEST(test_two_select_passthrough);
    RUN_TEST(test_game_wrap_moves);
    RUN_TEST(test_three_up_passthrough);
    RUN_TEST(test_left_right_only);
    RUN_TEST(test_pair_mode_detect);
    RUN_TEST(test_pair_both_is_select);
    RUN_TEST(test_pair_hold_both_is_long_select);
    RUN_TEST(test_pair_single_buttons);
    RUN_TEST(test_two_select_with_nav_is_select_only);
    return mw_test_summary();
}
