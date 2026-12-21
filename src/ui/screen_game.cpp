// ---------------------------------------------------------------------------
//  Minesweeper (task 3 item 7).
//
//  The device starts - and returns after every lock - as a plain Minesweeper
//  game. The wallet program opens only after the user taps the EXPLODED mine
//  three times in a row within two seconds. Nothing on this screen mentions a
//  wallet.
//
//  The rules, the input state machine and the board geometry live in
//  game_model.c (host-tested by test/test_game.c); this file is the LVGL view.
//  The board is one lv_buttonmatrix (the 48 KiB LVGL heap would not hold 120
//  buttons with labels). Portrait: header row (title, counter, F, new game)
//  above the board. Landscape: the same controls in a column on the right so
//  the board gets the full height.
//
//  Controls: tap reveals, long press (or the F mode) flags. Button boards
//  (0.3.53, button_modes.h):
//    6 buttons   arrows move, SELECT taps, holding SELECT flags, Back toggles
//                the F mode, a long Back starts a new game
//    4 / 3       PREV/NEXT short = previous/next cell, held = row up/down;
//                SELECT taps, holding SELECT flags (after the game: new
//                game); Back (4 buttons) as above
//    2 buttons   raw PREV/NEXT through mw_game_gest_* (game_model.h, 0.3.55):
//                short = cell left/right (wraps to the next row), long = row
//                up/down, both short = flag, both held = open (after a loss:
//                both short = unlock tap, both held = new game)
//  The first reveal of a game never hits a mine.
//
//  Exit invariant: mw_ui_modal_done(1) is the last access to s_g in any
//  callback path. The crypto task wakes up right after it and wipes s_g
//  through mw_ui_sync_call(), i.e. on the UI task after the callback returned.
// ---------------------------------------------------------------------------
#include "screen_common.h"
#include "ui.h"
#include "game_model.h"
#include "../hal/log.h"

#include <stdio.h>
#include <string.h>

#if LVGL_VERSION_MAJOR >= 9
  #define GM_CREATE(p)            lv_buttonmatrix_create(p)
  #define GM_SET_MAP(o, m)        lv_buttonmatrix_set_map((o), (m))
  #define GM_SET_CTRL(o, i, c)    lv_buttonmatrix_set_button_ctrl((o), (i), (c))
  #define GM_CLR_CTRL_ALL(o, c)   lv_buttonmatrix_clear_button_ctrl_all((o), (c))
  #define GM_SELECTED(o)          lv_buttonmatrix_get_selected_button(o)
  #define GM_SET_SELECTED(o, i)   lv_buttonmatrix_set_selected_button((o), (i))
  #define GM_CHECKED              LV_BUTTONMATRIX_CTRL_CHECKED
  #define GM_CLICK_TRIG           LV_BUTTONMATRIX_CTRL_CLICK_TRIG
  #define GM_NO_REPEAT            LV_BUTTONMATRIX_CTRL_NO_REPEAT
  #define GM_NONE                 LV_BUTTONMATRIX_BUTTON_NONE
  typedef const char* const gm_map_t;
  typedef lv_buttonmatrix_ctrl_t gm_ctrl_t;
#else
  #define GM_CREATE(p)            lv_btnmatrix_create(p)
  #define GM_SET_MAP(o, m)        lv_btnmatrix_set_map((o), (m))
  #define GM_SET_CTRL(o, i, c)    lv_btnmatrix_set_btn_ctrl((o), (i), (c))
  #define GM_CLR_CTRL_ALL(o, c)   lv_btnmatrix_clear_btn_ctrl_all((o), (c))
  #define GM_SELECTED(o)          lv_btnmatrix_get_selected_btn(o)
  #define GM_SET_SELECTED(o, i)   lv_btnmatrix_set_selected_btn((o), (i))
  #define GM_CHECKED              LV_BTNMATRIX_CTRL_CHECKED
  #define GM_CLICK_TRIG           LV_BTNMATRIX_CTRL_CLICK_TRIG
  #define GM_NO_REPEAT            LV_BTNMATRIX_CTRL_NO_REPEAT
  #define GM_NONE                 LV_BTNMATRIX_BTN_NONE
  typedef const char* gm_map_t;
  typedef lv_btnmatrix_ctrl_t gm_ctrl_t;
#endif

// Fill of the other mines after a loss (the exploded one uses palette.danger).
#define GM_MINE_BG 0x5A1E1E

typedef struct {
    mw_page_t   page;
    lv_obj_t*   board;
    lv_obj_t*   lbl_mines;
    lv_obj_t*   btn_flag;
    mw_game_t   m;
    char        text[MW_GAME_MAX_CELLS][4];
    const char* map[MW_GAME_MAP_LEN];
    int         sel;             // keypad selection
    bool        sel_long;        // SELECT hold already sent as a long press
    // 0.3.46, no LEFT/RIGHT (button_modes.h): held UP/DOWN walk by rows.
    uint32_t    row_next_ms;     // hold time of the next row step
    bool        row_moved;       // this hold already moved by rows
    // 0.3.53, two buttons: gesture recognizer + its clock.
    mw_game_gest_t gest;
    lv_timer_t* gest_timer;
    // 0.3.56, 1-bit panels with buttons: the selected cell blinks (inverted
    // most of the time), so it never looks like an opened or a closed cell.
    lv_timer_t* blink_timer;
    uint8_t     blink_tick;
    bool        done;
} game_t;

static game_t s_g;

// ---------------------------------------------------------------- view
// 0.3.56: restart the blink cycle so a moved selection is marked at once.
static void blink_restart(game_t* g) {
    if (!g->blink_timer) return;
    g->blink_tick = 0;
    lv_timer_reset(g->blink_timer);
    if (g->board) lv_obj_invalidate(g->board);
}

static void paint(game_t* g) {
    const int n = mw_game_build_map(&g->m, g->text, g->map, MW_GAME_MAP_LEN);
    if (n != g->m.cells) MW_LOGE("game", "map has %d buttons, want %d", n, g->m.cells);
    GM_SET_MAP(g->board, (gm_map_t*)g->map);
    GM_CLR_CTRL_ALL(g->board, GM_CHECKED);
    for (int i = 0; i < g->m.cells; i++) {
        // CLICK_TRIG: act on release, so a long press can flag first.
        // NO_REPEAT: a held finger must never count as more taps.
        GM_SET_CTRL(g->board, (uint32_t)i,
                    (gm_ctrl_t)(GM_CLICK_TRIG | GM_NO_REPEAT |
                                (mw_game_cell_shown(&g->m, i) ? GM_CHECKED : 0)));
    }
    if (g->sel >= 0) GM_SET_SELECTED(g->board, (uint32_t)g->sel);
    blink_restart(g);                     // a move shows the marker at once
    lv_obj_invalidate(g->board);
    if (g->lbl_mines) {
        if (g->m.state == MW_GAME_WON)       lv_label_set_text(g->lbl_mines, TX(XSTR_GAME_WON));
        else if (g->m.state == MW_GAME_LOST) lv_label_set_text(g->lbl_mines, TX(XSTR_GAME_LOST));
        else lv_label_set_text_fmt(g->lbl_mines, TX(XSTR_GAME_MINES), g->m.mines - mw_game_flags(&g->m));
    }
    if (g->btn_flag) {
        if (g->m.flag_mode) lv_obj_add_state(g->btn_flag, LV_STATE_CHECKED);
        else                MW_OBJ_CLEAR_STATE(g->btn_flag, LV_STATE_CHECKED);
    }
}

static void new_game(game_t* g) {
    mw_game_init(&g->m, g->m.cols, g->m.rows);
    g->sel_long = false;
    paint(g);
}

// Leaves the game. Nothing may touch s_g after mw_ui_modal_done(1).
static void gest_stop(game_t* g) {
    if (g->gest_timer) { MW_TIMER_DEL(g->gest_timer); g->gest_timer = NULL; }
    if (g->blink_timer) { MW_TIMER_DEL(g->blink_timer); g->blink_timer = NULL; }
}

// Blink cycle: 6 ticks of 150 ms, the first 4 inverted (600 ms marked,
// 300 ms plain).
#define GM_BLINK_TICK_MS 150
#define GM_BLINK_TICKS   6
#define GM_BLINK_ON      4
static bool blink_marked(const game_t* g) {
    return g->blink_timer && g->blink_tick < GM_BLINK_ON;
}
static void blink_timer_cb(lv_timer_t* t) {
    MW_UNUSED(t);
    if (s_g.done || !s_g.board) return;
    const bool was = blink_marked(&s_g);
    s_g.blink_tick = (uint8_t)((s_g.blink_tick + 1) % GM_BLINK_TICKS);
    if (blink_marked(&s_g) != was) lv_obj_invalidate(s_g.board);
}

static void game_finish(void) {
    s_g.done = true;
    gest_stop(&s_g);
    mw_ui_set_button_hook(NULL, NULL);   // also turns raw buttons off
    mw_ui_page_destroy(&s_g.page);
    mw_ui_modal_done(1);
}

// Applies a model result. Returns true when the game has finished: the
// caller must return at once without touching s_g.
static bool apply(mw_game_input_t r) {
    if (r == MW_GAME_IN_UNLOCK) { game_finish(); return true; }
    if (r == MW_GAME_IN_PAINT) paint(&s_g);
    return false;
}

static void board_cb(lv_event_t* e) {
    const lv_event_code_t code = lv_event_get_code(e);
    lv_obj_t* obj = MW_EVT_OBJ(e);
    if (s_g.done || obj != s_g.board) return;
    if (code == LV_EVENT_PRESSED) { (void)apply(mw_game_on_press(&s_g.m)); return; }
    uint32_t id = GM_SELECTED(obj);
    if (code == LV_EVENT_VALUE_CHANGED) {
        const uint32_t* p = (const uint32_t*)lv_event_get_param(e);
        if (p) id = *p;
    }
    if (id == GM_NONE || (int)id >= s_g.m.cells) return;
    if (code == LV_EVENT_LONG_PRESSED)
        (void)apply(mw_game_on_long_press(&s_g.m, (int)id));
    else if (code == LV_EVENT_VALUE_CHANGED)
        (void)apply(mw_game_on_release(&s_g.m, (int)id, mw_millis()));
}

#if LVGL_VERSION_MAJOR >= 9
// After a loss: the exploded cell red with a white X, other mines dark red.
// 0.3.56, 1-bit panels: the selected cell blinks inverted instead.
static void board_draw_cb(lv_event_t* e) {
    if (s_g.done) return;
    lv_draw_task_t* t = lv_event_get_draw_task(e);
    lv_draw_dsc_base_t* base = (lv_draw_dsc_base_t*)lv_draw_task_get_draw_dsc(t);
    if (!base || base->part != LV_PART_ITEMS) return;
    const int id = (int)base->id1;
    if (id < 0 || id >= s_g.m.cells) return;
    if (mw_metrics()->mono) {
        // danger and surface2 are both white there, which would hide the
        // X; mines keep the CHECKED styling (white glyph on black).
        if (!blink_marked(&s_g) || id != s_g.sel) return;
        const bool black = mw_game_cell_shown(&s_g.m, id);   // drawn opened
        lv_draw_fill_dsc_t* f = lv_draw_task_get_fill_dsc(t);
        if (f) { f->color = black ? lv_color_white() : lv_color_black(); f->opa = LV_OPA_COVER; }
        lv_draw_label_dsc_t* l = lv_draw_task_get_label_dsc(t);
        if (l) l->color = black ? lv_color_black() : lv_color_white();
        lv_draw_border_dsc_t* b = lv_draw_task_get_border_dsc(t);
        if (b) b->opa = LV_OPA_TRANSP;
        return;
    }
    if (s_g.m.state != MW_GAME_LOST || !s_g.m.mine[id]) return;
    lv_draw_fill_dsc_t* fill = lv_draw_task_get_fill_dsc(t);
    if (fill) {
        fill->color = (id == s_g.m.exploded) ? mw_palette()->danger : lv_color_hex(GM_MINE_BG);
        fill->opa = LV_OPA_COVER;
    }
    lv_draw_label_dsc_t* lbl = lv_draw_task_get_label_dsc(t);
    if (lbl) lbl->color = lv_color_white();
}
#endif

static void new_cb(lv_event_t* e)  {
    MW_UNUSED(e);
    if (s_g.done) return;
    new_game(&s_g);
}

static void flag_cb(lv_event_t* e) {
    MW_UNUSED(e);
    if (s_g.done) return;
    s_g.m.flag_mode = !s_g.m.flag_mode;
    paint(&s_g);
}

// Four buttons: an UP/DOWN hold this long starts moving by rows.
#define MW_GAME_ROW_HOLD_MS   400
#define MW_GAME_ROW_REPEAT_MS 300

// Two buttons (0.3.53): runs the recognizer. dir -1/+1 with down = an edge
// of PREV/NEXT, dir 0 = time only. Returns true when the game has finished
// (s_g wiped soon after: the caller must return at once).
static bool gest_run(game_t* g, int dir, bool down) {
    mw_game_act_t acts[8];
    const uint32_t now = mw_millis();
    int n = dir ? mw_game_gest_feed(&g->gest, dir, down, now, acts, 8)
                : mw_game_gest_poll(&g->gest, now, acts, 8);
    bool repaint = false, moved = false;
    for (int i = 0; i < n; i++) {
        bool fresh = false;
        const mw_game_input_t r = mw_game_gest_apply(&g->m, &g->sel, acts[i], now, &fresh);
        if (r == MW_GAME_IN_UNLOCK) { game_finish(); return true; }
        if (fresh) { new_game(g); repaint = false; moved = false; continue; }
        if (r == MW_GAME_IN_PAINT) {
            if (acts[i] <= MW_GACT_ROW_NEXT) moved = true; else repaint = true;
        }
    }
    if (repaint) paint(g);
    else if (moved) {
        GM_SET_SELECTED(g->board, (uint32_t)g->sel);
        blink_restart(g);
        lv_obj_invalidate(g->board);
    }
    return false;
}

// The page can go away without game_finish() (any other modal close).
static void board_delete_cb(lv_event_t* e) {
    MW_UNUSED(e);
    gest_stop(&s_g);
    s_g.board = NULL;
    if (mw_ui_button_mode() == MW_BMODE_TWO) mw_ui_set_button_raw(false);
}

static void gest_timer_cb(lv_timer_t* t) {
    MW_UNUSED(t);
    if (s_g.done || !s_g.board) return;
    (void)gest_run(&s_g, 0, false);
}

// Button-only boards: the keypad indev would turn UP/DOWN into PREV/NEXT
// and move focus off the board, so the game reads the buttons directly.

static bool game_btn_hook(mw_button_t b, uint32_t hold_ms, bool released, void* user) {
    MW_UNUSED(user);
    if (s_g.done || !s_g.board) return true;
    game_t* g = &s_g;
    const bool edge = !released && hold_ms == 0;
    const mw_bmode_t mode = mw_ui_button_mode();
    switch (b) {
    case MW_BTN_UP: case MW_BTN_DOWN:
        if (mode != MW_BMODE_FULL) {
            // Without LEFT/RIGHT (UP = previous, DOWN = next):
            //   short UP/DOWN  previous/next cell, wrapping into the next row
            //   held UP/DOWN   a row up/down (repeats), wrapping (3/4 buttons)
            //   TWO buttons    raw edges into the gesture recognizer
            const int d = b == MW_BTN_UP ? -1 : 1;
            if (mode == MW_BMODE_TWO) {
                if (edge || released) (void)gest_run(g, d, edge);
                else                  (void)gest_run(g, 0, false);
                return true;
            } else if (edge) {
                g->row_moved   = false;
                g->row_next_ms = MW_GAME_ROW_HOLD_MS;
                return true;
            } else if (!released) {
                if (hold_ms < g->row_next_ms) return true;
                g->row_moved   = true;
                g->row_next_ms = hold_ms + MW_GAME_ROW_REPEAT_MS;
                g->sel = mw_game_row_wrap(&g->m, g->sel, d);
            } else {
                if (g->row_moved) return true;
                g->sel = mw_game_step_wrap(&g->m, g->sel, d);
            }
            GM_SET_SELECTED(g->board, (uint32_t)g->sel);
            blink_restart(g);
            lv_obj_invalidate(g->board);
            return true;
        }
        // fall through
    case MW_BTN_LEFT: case MW_BTN_RIGHT:
        if (!edge) return true;
        g->sel = mw_game_move(&g->m, g->sel,
                              b == MW_BTN_LEFT ? -1 : (b == MW_BTN_RIGHT ? 1 : 0),
                              b == MW_BTN_UP ? -1 : (b == MW_BTN_DOWN ? 1 : 0));
        GM_SET_SELECTED(g->board, (uint32_t)g->sel);
        blink_restart(g);
        lv_obj_invalidate(g->board);
        return true;
    case MW_BTN_SELECT:
        if (edge) {
            g->sel_long = false;
            (void)apply(mw_game_on_press(&g->m));
        } else if (!released) {
            if (!g->sel_long && hold_ms >= MW_BACK_LONG_MS) {
                g->sel_long = true;
                // 3 buttons have no Back: a long SELECT after the game
                // starts a new one (4 / 6 buttons too, it is harmless).
                if (g->m.state != MW_GAME_PLAY) { new_game(g); return true; }
                (void)apply(mw_game_on_long_press(&g->m, g->sel));
            }
        } else {
            if (g->sel_long && g->m.state != MW_GAME_PLAY) return true;
            // After a long press the model swallows this release.
            (void)apply(mw_game_on_release(&g->m, g->sel, mw_millis()));
        }
        return true;
    case MW_BTN_BACK:
        if (!released) return true;
        if (hold_ms >= MW_BACK_LONG_MS) new_game(g);
        else { g->m.flag_mode = !g->m.flag_mode; paint(g); }
        return true;
    default:
        return true;
    }
}

static lv_obj_t* small_button(lv_obj_t* parent, const char* text, lv_event_cb_t cb) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* b = MW_BTN_CREATE(parent);
    mw_theme_button(b);
    // TZ 4.1: at least 40 px under a finger, whatever the theme's btn_h.
    const lv_coord_t side = m->touch && m->btn_h < 40 ? 40 : m->btn_h;
    lv_obj_set_size(b, side, side);
    lv_obj_t* l = lv_label_create(b);
    lv_label_set_text(l, text);
    lv_obj_center(l);
    lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
    // A tap must not park the focus here: the focus fill looks exactly like
    // "F is on", and it would vanish on the next board tap while flag mode
    // stays on. Button boards reach these through the group, not by touch.
    MW_OBJ_CLEAR_FLAG(b, LV_OBJ_FLAG_CLICK_FOCUSABLE);
    return b;
}

static lv_obj_t* plain_box(lv_obj_t* parent) {
    lv_obj_t* o = lv_obj_create(parent);
    lv_obj_remove_style_all(o);
    MW_OBJ_CLEAR_FLAG(o, LV_OBJ_FLAG_SCROLLABLE);
    return o;
}

// Controls: title, mines counter, F (flag mode), new game. side: a column
// right of the board; otherwise a header row above it.
static lv_obj_t* build_controls(game_t* g, lv_obj_t* body, bool side, lv_obj_t** bnew) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* ctl = plain_box(body);
    lv_obj_t* title;
    lv_obj_t* btns;
    if (side) {
        lv_obj_set_flex_flow(body, LV_FLEX_FLOW_ROW);
        lv_obj_set_flex_align(body, LV_FLEX_ALIGN_SPACE_EVENLY, LV_FLEX_ALIGN_CENTER,
                              LV_FLEX_ALIGN_CENTER);
        lv_obj_set_size(ctl, LV_SIZE_CONTENT, lv_pct(100));
        lv_obj_set_flex_flow(ctl, LV_FLEX_FLOW_COLUMN);
        lv_obj_set_flex_align(ctl, LV_FLEX_ALIGN_SPACE_EVENLY, LV_FLEX_ALIGN_CENTER,
                              LV_FLEX_ALIGN_CENTER);
        lv_obj_set_style_pad_row(ctl, m->gap, LV_PART_MAIN);
        title = lv_label_create(ctl);
        g->lbl_mines = lv_label_create(ctl);
        btns = plain_box(ctl);
        lv_obj_set_size(btns, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
        lv_obj_set_flex_flow(btns, LV_FLEX_FLOW_ROW);
        lv_obj_set_style_pad_column(btns, m->gap, LV_PART_MAIN);
    } else {
        lv_obj_set_flex_flow(body, LV_FLEX_FLOW_COLUMN);
        lv_obj_set_flex_align(body, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                              LV_FLEX_ALIGN_CENTER);
        lv_obj_set_size(ctl, lv_pct(100), LV_SIZE_CONTENT);
        lv_obj_set_flex_flow(ctl, LV_FLEX_FLOW_ROW);
        lv_obj_set_flex_align(ctl, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER,
                              LV_FLEX_ALIGN_CENTER);
        lv_obj_set_style_pad_column(ctl, m->gap, LV_PART_MAIN);
        // Title over the counter on the left, buttons on the right.
        lv_obj_t* txt = plain_box(ctl);
        lv_obj_set_height(txt, LV_SIZE_CONTENT);
        lv_obj_set_flex_grow(txt, 1);
        lv_obj_set_flex_flow(txt, LV_FLEX_FLOW_COLUMN);
        title = lv_label_create(txt);
        lv_obj_set_width(title, lv_pct(100));
        lv_label_set_long_mode(title, LV_LABEL_LONG_DOT);
        g->lbl_mines = lv_label_create(txt);
        btns = ctl;
    }
    lv_obj_add_style(title, mw_style_title(), LV_PART_MAIN);
    lv_obj_set_style_text_font(title, m->font_body, LV_PART_MAIN);
    lv_label_set_text(title, TX(XSTR_GAME_TITLE));
    lv_obj_add_style(g->lbl_mines, mw_style_dim(), LV_PART_MAIN);
    lv_label_set_text_fmt(g->lbl_mines, TX(XSTR_GAME_MINES), 99);   // widest, for layout
    g->btn_flag = small_button(btns, "F", flag_cb);
    lv_obj_add_flag(g->btn_flag, LV_OBJ_FLAG_CHECKABLE);
    // Flag mode gets its own look (the theme has no CHECKED style): filled
    // with the focus colours, so it reads as "on" whatever has the focus.
    {
        const lv_style_selector_t on = (lv_style_selector_t)LV_PART_MAIN | LV_STATE_CHECKED;
        lv_obj_set_style_bg_color(g->btn_flag, mw_palette()->focus_bg, on);
        lv_obj_set_style_bg_opa(g->btn_flag, LV_OPA_COVER, on);
        lv_obj_set_style_text_color(g->btn_flag, mw_palette()->focus_text, on);
    }
    *bnew = small_button(btns, LV_SYMBOL_REFRESH, new_cb);
    return ctl;
}

static void measure_board(game_t* g, lv_obj_t* body, lv_obj_t* ctl, bool side, int cell_min,
                          int* cols, int* rows, int* cell) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_update_layout(g->page.scr);
    int avail_w = (int)lv_obj_get_content_width(body);
    int avail_h = (int)lv_obj_get_content_height(body);
    if (side) avail_w -= (int)lv_obj_get_width(ctl) + (int)m->gap;
    else      avail_h -= (int)lv_obj_get_height(ctl) + (int)m->gap;
    mw_game_layout(avail_w, avail_h, cell_min, cols, rows, cell);
}

static void game_build(void* arg) {
    game_t* g = (game_t*)arg;
    const mw_metrics_t* m = mw_metrics();
    bool side = m->w > m->h && !m->compact;   // controls in a right column
    g->done = false;
    g->sel = 0;

    mw_ui_page_create(&g->page, NULL, false);
    lv_obj_t* body = g->page.body;

    lv_obj_t* bnew = NULL;
    lv_obj_t* ctl = build_controls(g, body, side, &bnew);

    // Board geometry from the space actually left (measured, not guessed).
    const int cell_min = mw_game_cell_min(m->touch, m->btn_h);
    int cols, rows, cell;
    measure_board(g, body, ctl, side, cell_min, &cols, &rows, &cell);
    if (side && cell < cell_min) {
        // The column is too wide for this theme: header row instead.
        MW_OBJ_DEL(ctl);
        side = false;
        ctl = build_controls(g, body, side, &bnew);
        measure_board(g, body, ctl, side, cell_min, &cols, &rows, &cell);
    }
    mw_game_init(&g->m, cols, rows);

    g->board = GM_CREATE(body);
    if (side) lv_obj_move_to_index(g->board, 0);   // board left, controls right
    lv_obj_set_size(g->board, cell * cols, cell * rows);
    lv_obj_set_style_pad_all(g->board, 1, LV_PART_MAIN);
    lv_obj_set_style_pad_gap(g->board, cell < 16 ? 1 : 2, LV_PART_MAIN);
    // Digits must fit the cell: drop to the small font on tight boards.
    if (lv_font_get_line_height(m->font_body) > cell - 6)
        lv_obj_set_style_text_font(g->board, m->font_small, LV_PART_ITEMS);
    lv_obj_set_style_bg_color(g->board, mw_palette()->bg, LV_PART_MAIN);
    // A thin frame, so a board with opened (background-coloured) cells
    // still shows its edges.
    lv_obj_set_style_border_width(g->board, 1, LV_PART_MAIN);
    lv_obj_set_style_border_color(g->board, mw_palette()->border, LV_PART_MAIN);
    lv_obj_set_style_radius(g->board, 2, LV_PART_ITEMS);
    lv_obj_set_style_bg_color(g->board, mw_palette()->surface2, LV_PART_ITEMS);
    lv_obj_set_style_bg_color(g->board, mw_palette()->bg,
                              (lv_style_selector_t)LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_set_style_text_color(g->board, mw_palette()->text, LV_PART_ITEMS);
    lv_obj_set_style_text_color(g->board, mw_palette()->accent,
                                (lv_style_selector_t)LV_PART_ITEMS | LV_STATE_CHECKED);
    lv_obj_add_event_cb(g->board, board_cb, LV_EVENT_PRESSED, NULL);
    lv_obj_add_event_cb(g->board, board_cb, LV_EVENT_VALUE_CHANGED, NULL);
    lv_obj_add_event_cb(g->board, board_cb, LV_EVENT_LONG_PRESSED, NULL);
    lv_obj_add_event_cb(g->board, board_delete_cb, LV_EVENT_DELETE, NULL);
#if LVGL_VERSION_MAJOR >= 9
    lv_obj_add_flag(g->board, LV_OBJ_FLAG_SEND_DRAW_TASK_EVENTS);
    lv_obj_add_event_cb(g->board, board_draw_cb, LV_EVENT_DRAW_TASK_ADDED, NULL);
#endif
    MW_OBJ_CLEAR_FLAG(g->board, LV_OBJ_FLAG_SCROLLABLE);

    mw_ui_focus_add(&g->page, g->board);
    mw_ui_focus_add(&g->page, g->btn_flag);
    mw_ui_focus_add(&g->page, bnew);
    lv_group_focus_obj(g->board);

    if (m->buttons) {
        // The selected cell gets an outline; the buttons drive the board.
        const lv_style_selector_t sel_focus =
            (lv_style_selector_t)LV_PART_ITEMS | LV_STATE_FOCUSED;
        lv_obj_set_style_border_width(g->board, 2, sel_focus);
        lv_obj_set_style_border_color(g->board, mw_palette()->focus_outline, sel_focus);
        if (m->mono) {
            // 0.3.56 (owner: "по другому показывай выделенную клетку,
            // иначе непонятно где не открыта, а где выделена"): the 0.3.51
            // inversion made a selected closed cell look opened. Now the
            // cell keeps its look and blinks inverted (board_draw_cb);
            // no outline (white on white would vanish anyway).
            lv_obj_set_style_border_width(g->board, 0, sel_focus);
            lv_obj_set_style_border_width(g->board, 0,
                (lv_style_selector_t)LV_PART_ITEMS | LV_STATE_FOCUSED | LV_STATE_FOCUS_KEY);
            g->blink_tick = 0;
            g->blink_timer = lv_timer_create(blink_timer_cb, GM_BLINK_TICK_MS, NULL);
        }
        mw_ui_set_button_hook(game_btn_hook, NULL);
        if (mw_ui_button_mode() == MW_BMODE_TWO) {
            // Raw PREV/NEXT: the game reads presses, releases and timing
            // itself (no "long next = select" translation here).
            mw_game_gest_init(&g->gest);
            mw_ui_set_button_raw(true);
            g->gest_timer = lv_timer_create(gest_timer_cb, 30, NULL);
        }
    } else {
        g->sel = -1;
    }

    new_game(g);
    MW_LOGD("game", "board %dx%d, cell %d px, %d mines", cols, rows, cell, g->m.mines);
}

// Runs on the UI task, so it cannot overlap a board callback.
static void wipe_job(void* arg) {
    MW_UNUSED(arg);
    gest_stop(&s_g);
    memset(&s_g, 0, sizeof(s_g));
}

void mw_screen_game_run(void) {
    MW_LOGI("game", "start screen");
    // A stale lock request would make every modal_call return -1 at once.
    mw_ui_autolock_arm(false);
    uint32_t backoff = 50, last_log = 0;
    bool logged = false;
    // Only the gesture (result 1) leaves the game; any other close of the
    // page rebuilds it instead of falling through to the password prompt.
    for (;;) {
        mw_ui_sync_call(wipe_job, NULL);
        const int32_t r = mw_ui_modal_call(game_build, &s_g);
        if (r == 1) break;
        const uint32_t now = mw_millis();
        if (!logged || now - last_log >= 1000) {
            MW_LOGI("game", "page closed (%ld): back to the game", (long)r);
            last_log = now;
            logged = true;
        }
        mw_delay_ms(backoff);
        backoff = backoff * 2 > 1000 ? 1000 : backoff * 2;
    }
    mw_ui_sync_call(wipe_job, NULL);
}
