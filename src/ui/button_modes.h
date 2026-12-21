// ---------------------------------------------------------------------------
//  Fewer buttons. The UI is written for six logical buttons (UP DOWN LEFT
//  RIGHT SELECT BACK, mw_button_t); this layer turns what the board really
//  has into those logical events.
//
//  0.3.53 (owner 2026-12-21: "когда кнопок меньше шести сам определяй
//  функционал кнопок, достаточный для полного управления ... вперёд назад,
//  короткое нажатие выбрать, длинное подтвердить. Назад через выбор кнопки
//  назад на экране"): a board has 2, 3, 4 or 6 buttons, and the count alone
//  decides what each one does. Without all four arrows LEFT plays UP and
//  RIGHT plays DOWN; on two-button boards SELECT (Enter) also plays DOWN and
//  BACK (Esc) plays UP. Everything else (two buttons for the same role, five
//  buttons, one button) is refused at compile time (display_drivers.h) and by
//  the online builder.
//
//    FULL  6: UP DOWN LEFT RIGHT SELECT BACK, passed through.
//    FOUR  4: PREV (UP|LEFT), NEXT (DOWN|RIGHT), SELECT, BACK - passed
//          through as UP DOWN SELECT BACK.
//    THREE 3: PREV, NEXT, SELECT - no BACK button: the screens show an
//          on-screen "< Back" row instead (mw_ui_has_back_key()).
//    TWO   2: PREV (UP|LEFT|BACK) and NEXT (DOWN|RIGHT|SELECT):
//            NEXT short          DOWN   (next item)
//            PREV short          UP     (previous item)
//            NEXT hold 0.6 s     SELECT short  (choose)
//            PREV hold 0.6 s     SELECT long   (confirm: OK on keyboards)
//            both together       SELECT (held both = SELECT long)
//          A short press is reported on release, so no delay. Back is the
//          on-screen "< Back" row, as with three buttons.
//          Raw mode (mw_bmap_set_raw, Minesweeper): PREV and NEXT are passed
//          as UP and DOWN with their real edges and hold times; the game
//          reads its own gestures (game_model.h, mw_game_gest_*).
//
//  Platform independent (host test: tools/test/test_button_modes.c).
// SPDX-License-Identifier: MIT
// ---------------------------------------------------------------------------
#ifndef MW_UI_BUTTON_MODES_H
#define MW_UI_BUTTON_MODES_H

#include <stdbool.h>
#include <stdint.h>
#include "../hal/hal.h"     // mw_button_t

#ifdef __cplusplus
extern "C" {
#endif

#define MW_BMODE_LONG_MS       600    // = MW_BACK_LONG_MS: a long press
#define MW_BMODE_BACK_MS       MW_BMODE_LONG_MS
#define MW_BMODE_TAP_MS        40     // hold time reported for a synthetic tap

typedef enum {
    MW_BMODE_FULL = 0,
    MW_BMODE_FOUR,
    MW_BMODE_TWO,
    MW_BMODE_THREE
} mw_bmode_t;

// One logical event, in the form the UI button hook takes: a press edge
// (hold_ms 0, !released), held (hold_ms > 0, !released), release.
typedef struct {
    mw_button_t b;
    uint32_t    hold_ms;
    bool        released;
} mw_bev_t;

typedef struct {
    mw_bmode_t  mode;
    uint32_t    present;      // wired buttons, as given to mw_bmap_init
    uint32_t    prev;         // logical mask at the last poll
    uint32_t    down_ms[8];   // press time per logical button
    bool        raw;          // TWO: pass PREV/NEXT as UP/DOWN (Minesweeper)
    // TWO:
    bool        longed[8];    // UP/DOWN: the long action was sent
    bool        chord;        // both down: SELECT
    uint32_t    chord_ms;
    bool        chord_long;
} mw_bmap_t;

// Physical mask -> logical mask: without all four arrows LEFT -> UP and
// RIGHT -> DOWN; with two buttons also BACK -> UP and SELECT -> DOWN.
uint32_t   mw_bmode_remap(uint32_t mask, uint32_t present);
// Is this set of wired buttons allowed (2, 3, 4 or 6 with one button per
// role)? `why` (may be NULL) gets a short English reason when it is not.
// No buttons at all is valid (touch boards).
bool       mw_bmode_valid(uint32_t present, const char** why);
// The mode for a set of wired buttons (mw_buttons_present() layout).
mw_bmode_t mw_bmode_for(uint32_t present);
// The logical buttons the UI can count on in that mode (same layout).
uint32_t   mw_bmode_logical(uint32_t present);
// Is there a physical BACK key (FULL, FOUR)? Otherwise screens must offer
// an on-screen "< Back".
bool       mw_bmode_has_back(uint32_t present);

void mw_bmap_init(mw_bmap_t* m, uint32_t present);
void mw_bmap_set_raw(mw_bmap_t* m, bool raw);
// Feeds the current physical mask; writes up to `cap` logical events into
// `out` and returns how many. Call it on every UI poll (also with no change:
// the long-press actions need the time).
int  mw_bmap_poll(mw_bmap_t* m, uint32_t phys, uint32_t now_ms, mw_bev_t* out, int cap);

#ifdef __cplusplus
}
#endif
#endif
