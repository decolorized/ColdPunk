// ---------------------------------------------------------------------------
//  Numeric keypad and the typed-number confirmation gate (task2 item 6).
//
//      ┌──────────────────────────────┐
//      │ Подтверждение                │
//      │ Введите число 4821           │
//      │            48_               │
//      │   [1]  [2]  [3]              │
//      │   [4]  [5]  [6]              │
//      │   [7]  [8]  [9]              │
//      │   [⌫]  [0]  [OK]             │
//      │          [Отмена]            │
//      └──────────────────────────────┘
//
//  In landscape the hint, the value and [Отмена] move to a left column and
//  the same 3x4 pad sits on the right (see pin_build).
//
//  A destructive action (delete a wallet, factory reset, format the card,
//  burn the eFuse key) is no longer a "Yes" tap away: the device shows a
//  random four-digit number and the user has to type it back. Two taps in a
//  row cannot do it, a pocket cannot do it, and a user who is not reading
//  the screen cannot do it either.
//
//  mw_screen_pin_run() runs on the caller's task and marshals onto the LVGL
//  task like every other blocking helper; mw_ui_confirm_code() is a plain
//  sequence of blocking helpers.
// ---------------------------------------------------------------------------
#include "screen_common.h"
#include "../crypto/random.h"
#include "../crypto/memzero.h"

#include <stdio.h>
#include <string.h>

// 0.3.9: the pad also takes a whole passphrase carried over from the
// keyboard (MW_KB_TEXT_MAX, keyboard.h) and amounts.
#define PIN_MAX 256
// Characters shown on the value line; a longer value shows its tail.
#define PIN_SHOW 16

typedef struct {
    mw_page_t   page;
    const char* title;
    const char* hint;
    char        buf[PIN_MAX + 1];
    size_t      len;
    size_t      cap;          // characters allowed (caller's out_cap - 1)
    bool        mask;
    bool        dot;          // 0.3.9: '.' key for amounts
    const char* alt;          // 2026-11-28: label of the "letters" button (NULL: none)
    const char* format;       // 0.3.45: "YYYY-MM" mask (mw_pad_opts_t), or NULL
    size_t      fmt_len;
    lv_obj_t*   lbl_value;
    bool        done;
} pin_ctx_t;

static pin_ctx_t s_pin;

// A place for a digit in the mask; anything else is a separator.
static bool fmt_slot(char f) {
    return (f >= '0' && f <= '9') || (f >= 'A' && f <= 'Z') || (f >= 'a' && f <= 'z') ||
           (unsigned char)f >= 0x80;      // UTF-8 letters ("ГГГГ-ММ")
}

static void pin_paint(pin_ctx_t* c) {
    if (!c->lbl_value) return;
    if (c->format) {
        // "2026-MM": what is typed, then the rest of the mask. The rest
        // starts at the same byte offset: the typed part is ASCII, and the
        // mask's own letters are skipped whole (UTF-8 continuation bytes).
        char shown[PIN_SHOW * 3 + 8];
        size_t o = 0, f = 0, i = 0;
        for (; i < c->len && o + 1 < sizeof(shown); i++) {
            shown[o++] = c->buf[i];
            // step over one mask character (1..4 bytes)
            if (f < c->fmt_len) {
                f++;
                while (f < c->fmt_len && ((unsigned char)c->format[f] & 0xC0) == 0x80) f++;
            }
        }
        while (f < c->fmt_len && o + 1 < sizeof(shown)) shown[o++] = c->format[f++];
        shown[o] = '\0';
        lv_label_set_text(c->lbl_value, shown);
        mw_memzero(shown, sizeof(shown));
        return;
    }
    char shown[PIN_SHOW + 8];
    size_t from = 0, o = 0;
    if (c->len > PIN_SHOW) {
        from = c->len - (PIN_SHOW - 3);
        memcpy(shown, "...", 3);
        o = 3;
    }
    for (size_t i = from; i < c->len; i++) shown[o++] = c->mask ? '*' : c->buf[i];
    shown[o] = '\0';
    lv_label_set_text_fmt(c->lbl_value, "%s_", shown);
    mw_memzero(shown, sizeof(shown));
}

static void pin_finish(pin_ctx_t* c, int32_t r) {
    if (c->done) return;
    c->done = true;
    mw_ui_page_destroy(&c->page);
    mw_ui_modal_done(r);
}

// Mask position (in mask characters) of the next typed character.
static size_t fmt_pos(const pin_ctx_t* c) { return c->len; }

// The mask character at position `pos` (first byte), or 0 past its end.
static char fmt_at(const pin_ctx_t* c, size_t pos) {
    size_t f = 0;
    for (size_t k = 0; k < pos && f < c->fmt_len; k++) {
        f++;
        while (f < c->fmt_len && ((unsigned char)c->format[f] & 0xC0) == 0x80) f++;
    }
    return f < c->fmt_len ? c->format[f] : 0;
}

static void pin_put(pin_ctx_t* c, char ch) {
    if (c->len >= c->cap || c->len >= PIN_MAX) return;
    if (c->format) {
        // Separators first ("2026" + '1' -> "2026-1"), then the digit if the
        // mask still has a place for it.
        char f;
        while ((f = fmt_at(c, fmt_pos(c))) != 0 && !fmt_slot(f)) {
            if (c->len >= c->cap) return;
            c->buf[c->len++] = f;
            c->buf[c->len]   = '\0';
        }
        if (fmt_at(c, fmt_pos(c)) == 0 || c->len >= c->cap) {    // mask full
            pin_paint(c);
            return;
        }
    }
    c->buf[c->len++] = ch;
    c->buf[c->len]   = '\0';
    pin_paint(c);
}

static void pin_digit_cb(lv_event_t* e) {
    const int d = (int)(intptr_t)lv_event_get_user_data(e);
    pin_put(&s_pin, (char)('0' + d));
}

static void pin_dot_cb(lv_event_t* e) {
    MW_UNUSED(e);
    pin_ctx_t* c = &s_pin;
    if (memchr(c->buf, '.', c->len)) return;        // one dot per number
    if (c->len == 0) pin_put(c, '0');               // ".5" reads as "0.5"
    pin_put(c, '.');
}

static void pin_bksp_cb(lv_event_t* e) {
    MW_UNUSED(e);
    pin_ctx_t* c = &s_pin;
    if (c->len > 0) c->buf[--c->len] = '\0';
    // A separator the pad put in goes with the digit before it.
    while (c->format && c->len > 0 && !fmt_slot(fmt_at(c, c->len - 1)))
        c->buf[--c->len] = '\0';
    pin_paint(c);
}

static void pin_ok_cb(lv_event_t* e) {
    MW_UNUSED(e);
    // 2026-11-28: on the tiny pad (no room for another button) OK with
    // nothing typed switches to the letters.
    const mw_metrics_t* m = mw_metrics();
    if (s_pin.alt && s_pin.len == 0 && m->compact && m->buttons) {
        pin_finish(&s_pin, 2);
        return;
    }
    pin_finish(&s_pin, 1);
}
static void pin_alt_cb(lv_event_t* e)    { MW_UNUSED(e); pin_finish(&s_pin, 2); }
static void pin_cancel_cb(lv_event_t* e) { MW_UNUSED(e); pin_finish(&s_pin, 0); }
static void pin_escape(void* user)       { MW_UNUSED(user); pin_finish(&s_pin, 0); }

static lv_obj_t* pin_head_button(lv_obj_t* parent, const char* text, lv_coord_t w,
                                 lv_event_cb_t cb, lv_coord_t ext) {
    lv_obj_t* b = MW_BTN_CREATE(parent);
    mw_theme_button_fixed(b, w, mw_metrics()->bar_h);
    lv_obj_t* l = lv_label_create(b);
    lv_label_set_text(l, text);
    lv_obj_center(l);
    lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
    if (ext > 0) lv_obj_set_ext_click_area(b, ext);
    return b;
}

// 0.3.9: [<] [caption] [alt] [OK] - the same sizes and the same touch slack
// as the keyboard header (mw_kb_build_frame, keyboard_full.cpp), so the
// keyboard's [123] and the pad's [ABC] are one spot on the glass.
static void pin_build_head(pin_ctx_t* c, lv_obj_t* hb[3]) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* root = c->page.body;
    const lv_coord_t ext_top = m->touch ? m->pad : 0;
    lv_coord_t ext_bot = 0;
    if (m->touch) {
        ext_bot = (lv_coord_t)(m->bar_h / 5);
        if (ext_bot < 4) ext_bot = 4;
    }
    if (ext_top > 0) lv_obj_set_style_pad_top(root, 0, LV_PART_MAIN);

    lv_obj_t* head = lv_obj_create(root);
    lv_obj_remove_style_all(head);
    lv_obj_set_width(head, lv_pct(100));
    lv_obj_set_height(head, (lv_coord_t)(m->bar_h + ext_top + ext_bot));
    lv_obj_set_style_pad_top(head, ext_top, LV_PART_MAIN);
    lv_obj_set_style_pad_bottom(head, ext_bot, LV_PART_MAIN);
    lv_obj_set_flex_flow(head, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(head, LV_FLEX_ALIGN_START,
                          LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(head, m->gap, LV_PART_MAIN);
    MW_OBJ_CLEAR_FLAG(head, LV_OBJ_FLAG_SCROLLABLE);

    lv_coord_t icon_w = (lv_coord_t)(2 * (m->bar_h + m->bar_h / 3));
    {
        const lv_coord_t row_w = (lv_coord_t)(m->w - 2 * m->pad);
        const lv_coord_t cap   = (lv_coord_t)((row_w - 3 * m->gap) / 4);
        if (icon_w > cap) icon_w = cap;
        if (icon_w < m->bar_h) icon_w = m->bar_h;
    }
    const lv_coord_t ext = (ext_top > ext_bot) ? ext_top : ext_bot;
    hb[0] = pin_head_button(head, LV_SYMBOL_LEFT, icon_w, pin_cancel_cb, ext);

    lv_obj_t* cap = lv_label_create(head);
    lv_obj_add_style(cap, mw_style_dim(), LV_PART_MAIN);
    lv_label_set_long_mode(cap, LV_LABEL_LONG_DOT);
    lv_obj_set_width(cap, 0);
    {
        const lv_coord_t lh = (lv_coord_t)lv_font_get_line_height(m->font_small);
        lv_obj_set_height(cap, (lv_coord_t)(m->bar_h >= 2 * lh ? 2 * lh : lh));
    }
    lv_obj_set_flex_grow(cap, 1);
    lv_obj_set_style_text_align(cap, LV_TEXT_ALIGN_CENTER, LV_PART_MAIN);
    lv_label_set_text(cap, c->title ? c->title : "");

    hb[1] = pin_head_button(head, c->alt, icon_w, pin_alt_cb, ext);
    hb[2] = pin_head_button(head, LV_SYMBOL_OK, icon_w, pin_ok_cb, ext);
}

static void pin_build(void* arg) {
    pin_ctx_t* c = (pin_ctx_t*)arg;
    const mw_metrics_t* m = mw_metrics();
    c->done = false;

    // Three layouts, all sized from the room measured after everything else
    // is laid out:
    //   portrait   hint, value, 3x4 phone pad, [Cancel] footer;
    //   landscape  hint, value and [Cancel] in a left column, the 3x4 pad
    //              on the right;
    //   tiny       (128x64 with buttons) the hint is the title, the value
    //              sits left of a 6x2 pad, Back cancels.
    // 0.3.9: with a '.' key the pad is 3x5 (7x2 tiny) and OK fills the last
    // row; with an [alt] key the title row is the keyboard-style header and
    // its [<] replaces [Cancel].
    const bool tiny = m->compact && m->buttons;
    const bool side = tiny || m->landscape;
    const bool head = (c->alt != NULL) && !tiny;
    const int  cols = tiny ? (c->dot ? 7 : 6) : 3;
    const int  rows = tiny ? 2 : (c->dot ? 5 : 4);

    const char* ptitle = (tiny && c->hint && c->hint[0]) ? c->hint : c->title;
    mw_ui_page_create(&c->page, head ? NULL : ptitle, false);
    mw_ui_page_set_escape(&c->page, pin_escape, c);
    // The hint carries the code: small font so it fits one line.
    if (tiny && c->page.title) {
        lv_obj_set_style_text_font(c->page.title, m->font_small, LV_PART_MAIN);
        lv_obj_set_height(c->page.title, LV_SIZE_CONTENT);
    }

    lv_obj_t* hb[3] = { NULL, NULL, NULL };
    lv_obj_t* mainc = c->page.body;
    if (head) {
        pin_build_head(c, hb);
        mainc = lv_obj_create(c->page.body);
        lv_obj_remove_style_all(mainc);
        lv_obj_set_width(mainc, lv_pct(100));
        lv_obj_set_flex_grow(mainc, 1);
        lv_obj_set_flex_flow(mainc, LV_FLEX_FLOW_COLUMN);
        lv_obj_set_style_pad_row(mainc, m->gap, LV_PART_MAIN);
        MW_OBJ_CLEAR_FLAG(mainc, LV_OBJ_FLAG_SCROLLABLE);
    }

    lv_obj_t* info = mainc;
    if (side) {
        lv_obj_set_flex_flow(mainc, LV_FLEX_FLOW_ROW);
        lv_obj_set_style_pad_column(mainc, m->gap, LV_PART_MAIN);
        info = lv_obj_create(mainc);
        lv_obj_remove_style_all(info);
        lv_obj_set_size(info, lv_pct(tiny ? 30 : 40), lv_pct(100));
        lv_obj_set_flex_flow(info, LV_FLEX_FLOW_COLUMN);
        lv_obj_set_flex_align(info, tiny ? LV_FLEX_ALIGN_CENTER : LV_FLEX_ALIGN_START,
                              LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_START);
        lv_obj_set_style_pad_row(info, m->gap, LV_PART_MAIN);
        MW_OBJ_CLEAR_FLAG(info, LV_OBJ_FLAG_SCROLLABLE);
    }

    if (!tiny && c->hint && c->hint[0]) mw_ui_label(info, c->hint, NULL);

    c->lbl_value = mw_ui_label(info, "_", mw_style_mono());
    lv_obj_set_style_text_align(c->lbl_value, LV_TEXT_ALIGN_CENTER, LV_PART_MAIN);
    lv_obj_set_style_text_font(c->lbl_value, m->font_title, LV_PART_MAIN);

    lv_obj_t* grid = lv_obj_create(mainc);
    lv_obj_remove_style_all(grid);
    if (side) lv_obj_set_size(grid, 0, lv_pct(100));
    else      lv_obj_set_size(grid, lv_pct(100), 0);
    lv_obj_set_flex_grow(grid, 1);
    lv_obj_set_flex_flow(grid, LV_FLEX_FLOW_ROW_WRAP);
    lv_obj_set_style_pad_row(grid, m->gap, LV_PART_MAIN);
    lv_obj_set_style_pad_column(grid, m->gap, LV_PART_MAIN);
    MW_OBJ_CLEAR_FLAG(grid, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t* bc = NULL;
    if (tiny || head) {
        // No Cancel button: the Back key (and [<] in the header) cancels.
    } else if (side) {
        lv_obj_t* sp = lv_obj_create(info);
        lv_obj_remove_style_all(sp);
        lv_obj_set_width(sp, lv_pct(100));
        lv_obj_set_flex_grow(sp, 1);
        bc = mw_ui_button(info, T(STR_CANCEL), pin_cancel_cb, NULL);
        lv_obj_set_flex_grow(bc, 0);
        lv_obj_set_width(bc, lv_pct(100));
    } else {
        lv_obj_t* f = mw_ui_page_footer(&c->page);
        bc = mw_ui_button(f, T(STR_CANCEL), pin_cancel_cb, NULL);
        lv_obj_set_flex_grow(bc, 1);
    }

    lv_obj_update_layout(c->page.scr);
    const lv_coord_t gw = (lv_coord_t)lv_obj_get_content_width(grid);
    const lv_coord_t gh = (lv_coord_t)lv_obj_get_content_height(grid);
    lv_coord_t bw = (lv_coord_t)((gw - (cols - 1) * m->gap) / cols);
    lv_coord_t bh = (lv_coord_t)((gh - (rows - 1) * m->gap) / rows);
    if (bh > m->btn_h * 3 / 2) bh = (lv_coord_t)(m->btn_h * 3 / 2);
    if (bw < 8) bw = 8;
    if (bh < 8) bh = 8;
    // Exactly `cols` cells per row; the spare room is split on both sides.
    const lv_coord_t spare_w = (lv_coord_t)(gw - cols * bw - (cols - 1) * m->gap);
    const lv_coord_t spare_h = (lv_coord_t)(gh - rows * bh - (rows - 1) * m->gap);
    lv_obj_set_style_pad_left(grid, (lv_coord_t)(spare_w / 2), LV_PART_MAIN);
    lv_obj_set_style_pad_right(grid, (lv_coord_t)(spare_w - spare_w / 2), LV_PART_MAIN);
    lv_obj_set_style_pad_top(grid, (lv_coord_t)(spare_h / 2), LV_PART_MAIN);

    // caps[] index: 0..8 = digits 1..9, 9 = backspace, 10 = 0, 11 = OK,
    // 12 = '.'.
    static const char* const caps[13] = {
        "1", "2", "3", "4", "5", "6", "7", "8", "9", LV_SYMBOL_BACKSPACE, "0", LV_SYMBOL_OK, "."
    };
    static const uint8_t order_pad[12]  = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
    static const uint8_t order_tiny[12] = { 0, 1, 2, 3, 4, 9, 5, 6, 7, 8, 10, 11 };
    // 1 2 3 / 4 5 6 / 7 8 9 / . 0 <x / [   OK   ]
    static const uint8_t order_dot[13]      = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 10, 9, 11 };
    // 1 2 3 4 5 6 <x / 7 8 9 0 . [ OK ]
    static const uint8_t order_dot_tiny[13] = { 0, 1, 2, 3, 4, 5, 9, 6, 7, 8, 10, 12, 11 };
    const uint8_t* order = c->dot ? (tiny ? order_dot_tiny : order_dot)
                                  : (tiny ? order_tiny : order_pad);
    const int nkeys = c->dot ? 13 : 12;
    // OK takes what is left of the last row.
    const int ok_span = cols * rows - (nkeys - 1);
    lv_obj_t* first = NULL;
    for (int k = 0; k < nkeys; k++) {
        const int i = order[k];
        lv_obj_t* b;
        if (i == 9)       b = mw_ui_button(grid, caps[i], pin_bksp_cb, NULL);
        else if (i == 11) b = mw_ui_button(grid, caps[i], pin_ok_cb, NULL);
        else if (i == 12) b = mw_ui_button(grid, caps[i], pin_dot_cb, NULL);
        else {
            const int digit = (i == 10) ? 0 : i + 1;
            b = mw_ui_button(grid, caps[i], pin_digit_cb, (void*)(intptr_t)digit);
        }
        lv_obj_set_flex_grow(b, 0);
        lv_obj_set_style_pad_all(b, 0, LV_PART_MAIN);
        lv_obj_set_style_min_width(b, 0, LV_PART_MAIN);
        lv_obj_set_style_min_height(b, 0, LV_PART_MAIN);
        if (i == 11 && ok_span > 1)
            lv_obj_set_size(b, (lv_coord_t)(ok_span * bw + (ok_span - 1) * m->gap), bh);
        else
            lv_obj_set_size(b, bw, bh);
        if (tiny) {
            lv_obj_t* l = lv_obj_get_child(b, 0);
            if (l) {
                lv_obj_set_style_text_font(l, m->font_small, LV_PART_MAIN);
                lv_label_set_long_mode(l, LV_LABEL_LONG_CLIP);
                lv_obj_set_size(l, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
                lv_obj_center(l);
            }
        }
        if (i == 11 && !m->mono) lv_obj_set_style_bg_color(b, mw_palette()->accent, LV_PART_MAIN);
        mw_ui_focus_add(&c->page, b);
        if (!first) first = b;
    }
    for (int i = 0; i < 3; i++) if (hb[i]) mw_ui_focus_add(&c->page, hb[i]);
    if (bc) mw_ui_focus_add(&c->page, bc);

    if (first) lv_group_focus_obj(first);
    pin_paint(c);
}

mw_err_t mw_screen_pin_run(const char* title, const char* hint, char* out,
                           size_t out_cap, bool mask) {
    return mw_screen_pin_run_alt(title, hint, out, out_cap, mask, NULL, NULL);
}

mw_err_t mw_screen_pin_run_alt(const char* title, const char* hint, char* out,
                               size_t out_cap, bool mask, const char* alt_label,
                               bool* alt_out) {
    mw_pad_opts_t o;
    memset(&o, 0, sizeof(o));
    o.title     = title;
    o.hint      = hint;
    o.mask      = mask;
    o.alt_label = alt_label;
    return mw_screen_pad_run(&o, out, out_cap, alt_out);
}

mw_err_t mw_screen_pad_run(const mw_pad_opts_t* o, char* out, size_t out_cap,
                           bool* alt_out) {
    if (alt_out) *alt_out = false;
    if (!o || !out || out_cap < 2) return MW_ERR_INVALID_ARG;

    memset(&s_pin, 0, sizeof(s_pin));
    s_pin.cap   = out_cap - 1;
    if (s_pin.cap > PIN_MAX) s_pin.cap = PIN_MAX;
    // `initial` may be `out` itself: take it before `out` is cleared.
    if (o->initial) {
        size_t n = strlen(o->initial);
        if (n > s_pin.cap) n = s_pin.cap;
        memmove(s_pin.buf, o->initial, n);
        s_pin.buf[n] = '\0';
        s_pin.len = n;
    }
    out[0] = '\0';
    s_pin.alt   = alt_out ? o->alt_label : NULL;
    s_pin.title = o->title ? o->title : TX(XSTR_CODE_TITLE);
    s_pin.hint  = o->hint;
    s_pin.mask  = o->mask;
    s_pin.dot   = o->dot;
    s_pin.format  = (o->format && o->format[0]) ? o->format : NULL;
    s_pin.fmt_len = s_pin.format ? strlen(s_pin.format) : 0;

    const int32_t r = mw_ui_modal_call(pin_build, &s_pin);
    if (r == 1 || (r == 2 && alt_out)) snprintf(out, out_cap, "%s", s_pin.buf);
    mw_memzero(s_pin.buf, sizeof(s_pin.buf));
    s_pin.len = 0;
    if (r == 2 && alt_out) { *alt_out = true; return MW_OK; }
    return (r == 1) ? MW_OK : MW_ERR_ABORTED;
}

// ---------------------------------------------------------------------------
bool mw_ui_confirm_code(const char* title, const char* body) {
    // Four digits, first one never zero, so the number reads as a number.
    uint8_t rnd[4];
    mw_random_bytes(rnd, sizeof(rnd));
    char code[5];
    code[0] = (char)('1' + (rnd[0] % 9));
    for (int i = 1; i < 4; i++) code[i] = (char)('0' + (rnd[i] % 10));
    code[4] = '\0';

    char text[256];
    snprintf(text, sizeof(text), "%s\n\n", body ? body : "");
    size_t used = strlen(text);
    snprintf(text + used, sizeof(text) - used, TX(XSTR_CODE_PROMPT), code);
    mw_ui_message(title ? title : TX(XSTR_CODE_TITLE), text);

    char hint[48];
    snprintf(hint, sizeof(hint), TX(XSTR_CODE_ENTER), code);

    char typed[8];
    const mw_err_t e = mw_screen_pin_run(title ? title : TX(XSTR_CODE_TITLE),
                                         hint, typed, sizeof(typed), false);
    if (e != MW_OK) return false;

    const bool ok = (strcmp(typed, code) == 0);
    if (!ok) mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_CODE_WRONG));
    return ok;
}

// ---------------------------------------------------------------------------
void mw_ui_lockout_text(uint32_t ms, char* out, size_t cap) {
    char wait[32];
    const uint32_t sec = (ms + 999u) / 1000u;
    if (sec >= 3600u)
        snprintf(wait, sizeof(wait), TX(XSTR_WAIT_H), (unsigned)(sec / 3600u),
                 (unsigned)((sec % 3600u + 59u) / 60u));
    else if (sec >= 60u)
        snprintf(wait, sizeof(wait), TX(XSTR_WAIT_M), (unsigned)(sec / 60u), (unsigned)(sec % 60u));
    else
        snprintf(wait, sizeof(wait), TX(XSTR_WAIT_S), (unsigned)sec);
    snprintf(out, cap, TX(XSTR_PW_LOCKED), wait);
}
