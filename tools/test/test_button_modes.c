// Fewer buttons (0.3.53): which button sets are allowed, the logical events
// from 2 / 3 / 4 / 6 physical buttons and the two-button Minesweeper
// gestures (game_model.c).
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
// Released with a hold below `max_hold` (a tap).
static int short_releases(mw_button_t b, uint32_t max_hold) {
    int n = 0;
    for (int i = 0; i < nev; i++) if (ev[i].b == b && ev[i].released && ev[i].hold_ms < max_hold) n++;
    return n;
}

#define U  B(MW_BTN_UP)
#define D  B(MW_BTN_DOWN)
#define L  B(MW_BTN_LEFT)
#define R  B(MW_BTN_RIGHT)
#define S  B(MW_BTN_SELECT)
#define K  B(MW_BTN_BACK)
static const uint32_t SIX = U | D | L | R | S | K;

MW_TEST(test_valid_sets) {
    const char* why = NULL;
    CHECK(mw_bmode_valid(0, &why));
    CHECK(why == NULL);
    CHECK(mw_bmode_valid(SIX, NULL));
    // two: one previous (UP/LEFT/BACK) + one next (DOWN/RIGHT/SELECT)
    CHECK(mw_bmode_valid(U | D, NULL));
    CHECK(mw_bmode_valid(L | R, NULL));
    CHECK(mw_bmode_valid(K | S, NULL));
    CHECK(mw_bmode_valid(U | S, NULL));
    CHECK(mw_bmode_valid(L | D, NULL));
    CHECK(!mw_bmode_valid(U | L, &why));         // owner: "вверх и влево" refused
    CHECK(why != NULL);
    CHECK(!mw_bmode_valid(D | R, NULL));
    CHECK(!mw_bmode_valid(S | D, NULL));         // two "next"
    CHECK(!mw_bmode_valid(K | U, NULL));         // two "previous"
    // three: previous + next + SELECT
    CHECK(mw_bmode_valid(U | D | S, NULL));
    CHECK(mw_bmode_valid(L | R | S, NULL));
    CHECK(!mw_bmode_valid(U | L | S, NULL));
    CHECK(!mw_bmode_valid(U | D | K, NULL));     // no SELECT
    // four: previous + next + SELECT + BACK
    CHECK(mw_bmode_valid(U | D | S | K, NULL));
    CHECK(mw_bmode_valid(L | R | S | K, NULL));
    CHECK(mw_bmode_valid(U | R | S | K, NULL));
    CHECK(!mw_bmode_valid(U | D | L | R, NULL));
    CHECK(!mw_bmode_valid(U | L | S | K, NULL));
    // one and five are refused
    CHECK(!mw_bmode_valid(S, &why));
    CHECK(why != NULL);
    CHECK(!mw_bmode_valid(U | D | L | S | K, NULL));
}

MW_TEST(test_mode_detect) {
    CHECK_EQ_INT(mw_bmode_for(SIX), MW_BMODE_FULL);
    CHECK_EQ_INT(mw_bmode_for(U | D | S | K), MW_BMODE_FOUR);
    CHECK_EQ_INT(mw_bmode_for(L | R | S | K), MW_BMODE_FOUR);
    CHECK_EQ_INT(mw_bmode_for(U | D | S), MW_BMODE_THREE);
    CHECK_EQ_INT(mw_bmode_for(U | D), MW_BMODE_TWO);
    CHECK_EQ_INT(mw_bmode_for(K | S), MW_BMODE_TWO);
    CHECK(mw_bmode_has_back(SIX));
    CHECK(mw_bmode_has_back(U | D | S | K));
    CHECK(!mw_bmode_has_back(U | D | S));
    CHECK(!mw_bmode_has_back(K | S));            // BACK plays "previous" there
    CHECK_EQ_INT(mw_bmode_logical(U | D | S | K), U | D | S | K);
    CHECK_EQ_INT(mw_bmode_logical(L | R | S), U | D | S);
    CHECK_EQ_INT(mw_bmode_logical(U | D), U | D | S);
}

MW_TEST(test_remap) {
    // owner: "Если кнопки 2 или 4 ... влево = вверх, вправо = вниз"
    CHECK_EQ_INT(mw_bmode_remap(L, L | R | S | K), U);
    CHECK_EQ_INT(mw_bmode_remap(R | S, L | R | S | K), D | S);
    CHECK_EQ_INT(mw_bmode_remap(K, L | R | S | K), K);
    // "для 2 кнопок еще enter = вправо, esc = влево"
    CHECK_EQ_INT(mw_bmode_remap(S, K | S), D);
    CHECK_EQ_INT(mw_bmode_remap(K, K | S), U);
    CHECK_EQ_INT(mw_bmode_remap(L | R, L | R), U | D);
    // full: untouched
    CHECK_EQ_INT(mw_bmode_remap(L | S, SIX), L | S);
}

MW_TEST(test_full_passthrough) {
    mw_bmap_t m; mw_bmap_init(&m, SIX); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, L, t, t + 50);
    t = run(&m, 0, t, t + 20);
    t = run(&m, K, t, t + 700);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_LEFT), 1);
    CHECK_EQ_INT(presses(MW_BTN_UP), 0);
    CHECK_EQ_INT(releases(MW_BTN_BACK, 600), 1);
}

MW_TEST(test_four_left_right_play_up_down) {
    mw_bmap_t m; mw_bmap_init(&m, L | R | S | K); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, L, t, t + 50);
    t = run(&m, 0, t, t + 20);
    t = run(&m, R, t, t + 50);
    t = run(&m, 0, t, t + 20);
    t = run(&m, S, t, t + 700);                  // long SELECT passes as is
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    CHECK_EQ_INT(presses(MW_BTN_LEFT) + presses(MW_BTN_RIGHT), 0);
    CHECK_EQ_INT(releases(MW_BTN_SELECT, 600), 1);
}

MW_TEST(test_three_passthrough) {
    mw_bmap_t m; mw_bmap_init(&m, U | D | S); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, U, t, t + 80);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);
    CHECK_EQ_INT(presses(MW_BTN_BACK), 0);
}

// ---- two buttons: PREV / NEXT
MW_TEST(test_two_short_moves_on_release) {
    mw_bmap_t m; mw_bmap_init(&m, U | D); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, D, t, t + 100);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);       // nothing until the release
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    CHECK_EQ_INT(short_releases(MW_BTN_DOWN, 600), 1);
    t = run(&m, U, t, t + 100);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 0);
}

MW_TEST(test_two_long_next_is_select) {
    mw_bmap_t m; mw_bmap_init(&m, U | D); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, D, t, t + 650);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);     // fires at 0.6 s, still held
    CHECK_EQ_INT(short_releases(MW_BTN_SELECT, 600), 1);
    t = run(&m, D, t, t + 1500);                 // held on: no repeat
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 0);       // no step on that release
}

MW_TEST(test_two_long_prev_is_confirm) {
    mw_bmap_t m; mw_bmap_init(&m, K | S); nev = 0;   // Esc = previous
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, K, t, t + 700);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(releases(MW_BTN_SELECT, 600), 1);  // a long SELECT
    CHECK_EQ_INT(presses(MW_BTN_UP) + presses(MW_BTN_BACK), 0);
}

MW_TEST(test_two_both_is_select) {
    mw_bmap_t m; mw_bmap_init(&m, U | D); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, U, t, t + 30);
    t = run(&m, U | D, t, t + 100);
    t = run(&m, D, t, t + 30);                   // released one by one
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(short_releases(MW_BTN_SELECT, 600), 1);
    CHECK_EQ_INT(presses(MW_BTN_UP) + presses(MW_BTN_DOWN), 0);
    // held together = long SELECT
    nev = 0;
    t = run(&m, U | D, t, t + 800);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 1);
    CHECK_EQ_INT(releases(MW_BTN_SELECT, 600), 1);
    CHECK_EQ_INT(presses(MW_BTN_UP) + presses(MW_BTN_DOWN), 0);
    // a plain step still works afterwards
    nev = 0;
    t = run(&m, D, t, t + 60);
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
}

MW_TEST(test_two_raw_passes_edges) {
    mw_bmap_t m; mw_bmap_init(&m, K | S); mw_bmap_set_raw(&m, true); nev = 0;
    uint32_t t = run(&m, 0, 0, 20);
    t = run(&m, S, t, t + 900);                  // NEXT held long: no SELECT
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 1);
    CHECK_EQ_INT(releases(MW_BTN_DOWN, 800), 1);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 0);
    t = run(&m, K | S, t, t + 50);               // both: two raw edges
    t = run(&m, 0, t, t + 20);
    CHECK_EQ_INT(presses(MW_BTN_UP), 1);
    CHECK_EQ_INT(presses(MW_BTN_DOWN), 2);
    CHECK_EQ_INT(presses(MW_BTN_SELECT), 0);
}

// ---- two-button Minesweeper gestures
static mw_game_act_t acts[256];
static int nacts;
static mw_game_gest_t gs;
static uint32_t gheld;

// Holds the set (bit0 PREV, bit1 NEXT) from t0 to t1, feeding edges.
static uint32_t grun(uint32_t want, uint32_t t0, uint32_t t1) {
    for (uint32_t t = t0; t <= t1; t += 10) {
        for (int k = 0; k < 2; k++) {
            const uint32_t bit = 1u << k;
            if ((want & bit) != (gheld & bit)) {
                nacts += mw_game_gest_feed(&gs, k ? 1 : -1, (want & bit) != 0, t,
                                           acts + nacts, 256 - nacts);
                gheld ^= bit;
            }
        }
        nacts += mw_game_gest_poll(&gs, t, acts + nacts, 256 - nacts);
    }
    return t1 + 10;
}
static void greset(void) { mw_game_gest_init(&gs); nacts = 0; gheld = 0; }
static int count(mw_game_act_t a) {
    int n = 0;
    for (int i = 0; i < nacts; i++) if (acts[i] == a) n++;
    return n;
}
#define P 1u
#define N 2u

MW_TEST(test_gest_steps) {
    // 0.3.55: a short press steps on release, no double-tap window.
    greset();
    uint32_t t = grun(0, 0, 20);
    t = grun(N, t, t + 80);
    t = grun(0, t, t + 20);
    CHECK_EQ_INT(count(MW_GACT_STEP_NEXT), 1);
    t = grun(P, t, t + 80);
    t = grun(0, t, t + 20);
    CHECK_EQ_INT(count(MW_GACT_STEP_PREV), 1);
    // the same button twice quickly: two steps, never a flag
    nacts = 0;
    t = grun(N, t, t + 60);
    t = grun(0, t, t + 60);
    t = grun(N, t, t + 60);
    t = grun(0, t, t + 400);
    CHECK_EQ_INT(count(MW_GACT_STEP_NEXT), 2);
    CHECK_EQ_INT(count(MW_GACT_FLAG), 0);
    CHECK_EQ_INT(count(MW_GACT_OPEN), 0);
}

MW_TEST(test_gest_long_rows_repeat) {
    greset();
    uint32_t t = grun(0, 0, 20);
    t = grun(N, t, t + 1300);                    // 0.6 s, 0.9 s, 1.2 s
    t = grun(0, t, t + 400);
    CHECK_EQ_INT(count(MW_GACT_ROW_NEXT), 3);
    CHECK_EQ_INT(count(MW_GACT_STEP_NEXT), 0);
    nacts = 0;
    t = grun(P, t, t + 700);
    t = grun(0, t, t + 400);
    CHECK_EQ_INT(count(MW_GACT_ROW_PREV), 1);
}

MW_TEST(test_gest_both_short_flag) {
    greset();
    uint32_t t = grun(0, 0, 20);
    t = grun(P, t, t + 30);                      // not quite together
    t = grun(P | N, t, t + 150);
    t = grun(N, t, t + 30);                      // released one after the other
    t = grun(0, t, t + 500);
    CHECK_EQ_INT(count(MW_GACT_FLAG), 1);
    CHECK_EQ_INT(nacts, 1);                      // no step from either button
}

MW_TEST(test_gest_both_long_open) {
    greset();
    uint32_t t = grun(0, 0, 20);
    t = grun(N, t, t + 20);
    t = grun(P | N, t, t + 1500);                // OPEN once at 0.6 s, no repeat
    t = grun(P, t, t + 50);
    t = grun(0, t, t + 500);
    CHECK_EQ_INT(count(MW_GACT_OPEN), 1);
    CHECK_EQ_INT(nacts, 1);
}

MW_TEST(test_gest_row_then_other_ignored) {
    // A press that already moved a row does not become a chord.
    greset();
    uint32_t t = grun(0, 0, 20);
    t = grun(N, t, t + 700);
    t = grun(P | N, t, t + 900);
    t = grun(0, t, t + 300);
    CHECK_EQ_INT(count(MW_GACT_ROW_NEXT), 1);
    CHECK_EQ_INT(count(MW_GACT_FLAG), 0);
    CHECK_EQ_INT(count(MW_GACT_OPEN), 0);
    CHECK_EQ_INT(nacts, 1);
}

MW_TEST(test_game_wrap_moves) {
    mw_game_t g; memset(&g, 0, sizeof(g));
    g.cols = 4; g.rows = 3; g.cells = 12;
    CHECK_EQ_INT(mw_game_step_wrap(&g, 3, 1), 4);
    CHECK_EQ_INT(mw_game_step_wrap(&g, 11, 1), 0);
    CHECK_EQ_INT(mw_game_step_wrap(&g, 0, -1), 11);
    CHECK_EQ_INT(mw_game_row_wrap(&g, 1, 1), 5);
    CHECK_EQ_INT(mw_game_row_wrap(&g, 9, 1), 1);
    CHECK_EQ_INT(mw_game_row_wrap(&g, 2, -1), 10);
}

MW_TEST(test_gest_apply) {
    mw_game_t g;
    mw_game_init(&g, 6, 4);
    int sel = 0;
    bool fresh = false;
    CHECK_EQ_INT(mw_game_gest_apply(&g, &sel, MW_GACT_STEP_NEXT, 0, &fresh), MW_GAME_IN_PAINT);
    CHECK_EQ_INT(sel, 1);
    CHECK_EQ_INT(mw_game_gest_apply(&g, &sel, MW_GACT_ROW_NEXT, 0, &fresh), MW_GAME_IN_PAINT);
    CHECK_EQ_INT(sel, 7);
    (void)mw_game_gest_apply(&g, &sel, MW_GACT_FLAG, 0, &fresh);
    CHECK(g.flag[7]);
    (void)mw_game_gest_apply(&g, &sel, MW_GACT_OPEN, 0, &fresh);   // flagged: stays shut
    CHECK(!g.open[7]);
    (void)mw_game_gest_apply(&g, &sel, MW_GACT_FLAG, 0, &fresh);
    (void)mw_game_gest_apply(&g, &sel, MW_GACT_OPEN, 10, &fresh);
    CHECK(g.open[7]);                            // the first reveal is never a mine
    CHECK(!fresh);
    // Lose on purpose: open a mine.
    int mine = -1;
    for (int i = 0; i < g.cells; i++) if (g.mine[i] && !g.open[i]) { mine = i; break; }
    CHECK(mine >= 0);
    sel = mine;
    (void)mw_game_gest_apply(&g, &sel, MW_GACT_OPEN, 20, &fresh);
    CHECK_EQ_INT(g.state, MW_GAME_LOST);
    // Three short chords (FLAG) on the exploded cell unlock.
    CHECK_EQ_INT(mw_game_gest_apply(&g, &sel, MW_GACT_FLAG, 1000, &fresh), MW_GAME_IN_NONE);
    CHECK_EQ_INT(mw_game_gest_apply(&g, &sel, MW_GACT_FLAG, 1300, &fresh), MW_GAME_IN_NONE);
    CHECK_EQ_INT(mw_game_gest_apply(&g, &sel, MW_GACT_FLAG, 1600, &fresh), MW_GAME_IN_UNLOCK);
    // After a loss OPEN asks for a new game.
    mw_game_init(&g, 6, 4);
    g.state = MW_GAME_LOST;
    (void)mw_game_gest_apply(&g, &sel, MW_GACT_OPEN, 0, &fresh);
    CHECK(fresh);
}

int main(void) {
    RUN_TEST(test_valid_sets);
    RUN_TEST(test_mode_detect);
    RUN_TEST(test_remap);
    RUN_TEST(test_full_passthrough);
    RUN_TEST(test_four_left_right_play_up_down);
    RUN_TEST(test_three_passthrough);
    RUN_TEST(test_two_short_moves_on_release);
    RUN_TEST(test_two_long_next_is_select);
    RUN_TEST(test_two_long_prev_is_confirm);
    RUN_TEST(test_two_both_is_select);
    RUN_TEST(test_two_raw_passes_edges);
    RUN_TEST(test_gest_steps);
    RUN_TEST(test_gest_long_rows_repeat);
    RUN_TEST(test_gest_both_short_flag);
    RUN_TEST(test_gest_both_long_open);
    RUN_TEST(test_gest_row_then_other_ignored);
    RUN_TEST(test_game_wrap_moves);
    RUN_TEST(test_gest_apply);
    return mw_test_summary();
}
