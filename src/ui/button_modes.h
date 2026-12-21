// ---------------------------------------------------------------------------
//  Fewer buttons (0.3.46, owner: "чтобы устройством можно было корректно
//  пользоваться при меньшем количестве кнопок, например две кнопки (двойное
//  нажатие) или 4 кнопки").
//
//  The UI is written for six logical buttons (UP DOWN LEFT RIGHT SELECT
//  BACK, mw_button_t). This layer turns what the board really has into those
//  logical events, so every screen keeps working:
//
//    FULL  all four arrows wired (6 buttons): passed through.
//    FOUR  UP, DOWN, SELECT, BACK (no LEFT/RIGHT): passed through; screens
//          that need LEFT/RIGHT check mw_bmode() (the keyboards walk all keys
//          in reading order, the game uses a double press, see screen_game).
//    TWO   SELECT and one more button (NAV: BUTTON_DOWN, else UP, RIGHT,
//          LEFT, BACK - the first one wired); also three buttons without
//          BACK (UP DOWN SELECT: NAV = DOWN, UP works as UP as well):
//            NAV  short                     DOWN  (next item)
//            NAV  double (2nd within 300ms) UP    (previous item)
//            NAV  hold 0.6 s, release       BACK  short (back / delete char)
//            NAV  hold 2 s                  BACK  long  (leave / cancel)
//            SELECT                         SELECT, passed through (short,
//                                           long and quick series all work)
//          A single NAV press is reported after the double-press window
//          (MW_BMODE_DOUBLE_MS); the other events come at once.
//          0.3.52: pressing SELECT and NAV together is just SELECT (the NAV
//          half of the chord is dropped, no extra DOWN or BACK).
//    TWO without SELECT (0.3.52, owner: "при нажатии на две кнопки
//          одновременно в двухкнопочной прошивке не срабатывает селект"):
//          boards with two or more buttons but no SELECT (e.g. UP+DOWN,
//          LEFT+RIGHT) used to have no SELECT at all. Now BOTH buttons
//          pressed together are SELECT (hold both = SELECT long); NAV keeps
//          the gestures above and the other button works as it is (a press
//          of it is reported after MW_BMODE_CHORD_MS, so a chord does not
//          leak a stray UP).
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

#define MW_BMODE_DOUBLE_MS     300    // second NAV press within this = double
#define MW_BMODE_BACK_MS       600    // = MW_BACK_LONG_MS
#define MW_BMODE_BACK_LONG_MS  2000   // = MW_BACK_VERY_LONG_MS
#define MW_BMODE_TAP_MS        40     // hold time reported for a synthetic tap
#define MW_BMODE_CHORD_MS      150    // no SELECT: 2nd button within this = chord

typedef enum {
    MW_BMODE_FULL = 0,
    MW_BMODE_FOUR,
    MW_BMODE_TWO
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
    mw_button_t nav;          // TWO: the physical NAV button
    uint32_t    prev;         // physical mask at the last poll
    uint32_t    down_ms[8];   // FULL/FOUR + SELECT in TWO: press time
    // TWO, NAV:
    uint32_t    nav_down_ms;
    int         taps;         // short releases waiting for the window
    uint32_t    tap_deadline;
    bool        nav_back;     // held past MW_BMODE_BACK_MS
    bool        nav_back_long;// BACK long already sent for this press
    bool        nav_second;   // this press started inside the double window
    bool        nav_cancel;   // this NAV press is half of a SELECT+NAV chord
    // TWO without SELECT: two buttons together = SELECT.
    bool        chord_sel;    // SELECT is not wired
    bool        chord;        // chord SELECT is down
    uint32_t    chord_ms;
    uint32_t    pend;         // other buttons whose press edge waits for the chord window
} mw_bmap_t;

// A missing UP is played by LEFT and a missing DOWN by RIGHT (0.3.49), so a
// board with LEFT RIGHT SELECT BACK works like UP DOWN SELECT BACK.
uint32_t   mw_bmode_remap(uint32_t mask, uint32_t present);
// The mode for a set of wired buttons (mw_buttons_present() layout).
mw_bmode_t mw_bmode_for(uint32_t present);
// The logical buttons the UI can count on in that mode (same layout).
uint32_t   mw_bmode_logical(uint32_t present);

void mw_bmap_init(mw_bmap_t* m, uint32_t present);
// Feeds the current physical mask; writes up to `cap` logical events into
// `out` and returns how many. Call it on every UI poll (also with no change:
// the double-press window and the held events need the time).
int  mw_bmap_poll(mw_bmap_t* m, uint32_t phys, uint32_t now_ms, mw_bev_t* out, int cap);

#ifdef __cplusplus
}
#endif
#endif
