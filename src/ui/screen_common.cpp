// ---------------------------------------------------------------------------
//  Shared screen furniture: the page/overlay frame, the status bar, the small
//  widget helpers and the three blocking helpers of ui.h (confirm / message /
//  progress) plus the generic chooser and the full-text viewer.
//
//  Everything named *_build / *_cb here runs on the LVGL task only. The
//  public helpers at the bottom marshal onto it (see lvgl_port.cpp).
// ---------------------------------------------------------------------------
#include "screen_common.h"
#include "../hal/log.h"
#include "logo_select.h"
#include "logo_raster.h"
#include "heart_raster.h"
#include "lz4_block.h"
#include "../wallet/dev_logo.h"
#include "../hal/psram_static.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__has_include)
#  if __has_include(<esp_heap_caps.h>)
#    include <esp_heap_caps.h>
#    define MW_LOGO_PSRAM 1
#  endif
#endif

// ---------------------------------------------------------------------------
// One page at a time on top of the root screen (TZ memory rule).
// ---------------------------------------------------------------------------
static mw_page_t* s_active_page = NULL;

// ---------------------------------------------------------------------------
// Modal cancellation (autolock, task 3) and the wake signal.
//
// Every modal builder registers how to close itself with a "cancelled"
// result; mw_ui_modal_done() drops the registration again. The autolock
// (lvgl_port.cpp) then closes whatever the crypto task is waiting on, without
// knowing what it is. Pages that register nothing are still closed through
// mw_ui_page_cancel_active().
// ---------------------------------------------------------------------------
static mw_ui_cancel_fn s_cancel_fn = NULL;
static volatile uint32_t s_wake_seq = 0;

void mw_ui_modal_set_cancel(mw_ui_cancel_fn fn) { s_cancel_fn = fn; }
void mw_ui_modal_clear_cancel(void)            { s_cancel_fn = NULL; }

void mw_ui_cancel_modal(void) {
    mw_ui_cancel_fn fn = s_cancel_fn;
    s_cancel_fn = NULL;
    MW_LOGD("ui", "cancel_modal fn=%p page=%p", (void*)fn, (void*)s_active_page);
    if (fn) { fn(); return; }
    mw_ui_page_cancel_active();
}

void     mw_ui_wake(void)     { s_wake_seq++; }
uint32_t mw_ui_wake_seq(void) { return s_wake_seq; }

// ---------------------------------------------------------------------------
// Per-screen focus memory.
// ---------------------------------------------------------------------------
static int s_focus_slot[MW_FOCUS_COUNT] = { 0 };

void mw_ui_focus_remember(mw_focus_slot_t slot, int index) {
    if ((unsigned)slot >= MW_FOCUS_COUNT) return;
    if (index < 0) index = 0;
    MW_LOGD("ui", "focus_remember slot=%d idx=%d", (int)slot, index);
    s_focus_slot[slot] = index;
}

int mw_ui_focus_restore(mw_focus_slot_t slot) {
    if ((unsigned)slot >= MW_FOCUS_COUNT) return 0;
    return s_focus_slot[slot];
}

// ---------------------------------------------------------------------------
// Status bar (TZ 4.2)
// ---------------------------------------------------------------------------
#define MW_STATUS_SLOTS 4
static lv_obj_t* s_status_slots[MW_STATUS_SLOTS];

static void status_del_cb(lv_event_t* e) {
    lv_obj_t* obj = MW_EVT_OBJ(e);
    for (int i = 0; i < MW_STATUS_SLOTS; i++) {
        if (s_status_slots[i] == obj) s_status_slots[i] = NULL;
    }
}

static const char* battery_symbol(int pct) {
    if (pct < 0)  return LV_SYMBOL_POWER;
    if (pct > 87) return LV_SYMBOL_BATTERY_FULL;
    if (pct > 62) return LV_SYMBOL_BATTERY_3;
    if (pct > 37) return LV_SYMBOL_BATTERY_2;
    if (pct > 12) return LV_SYMBOL_BATTERY_1;
    return LV_SYMBOL_BATTERY_EMPTY;
}

// ---- free memory (0.3.90) --------------------------------------------------
bool mw_ui_mem_free_kb(uint32_t* ram_kb, uint32_t* psram_kb) {
#if defined(MW_LOGO_PSRAM)                       // esp_heap_caps.h is there
    *ram_kb   = (uint32_t)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) / 1024u);
    *psram_kb = (uint32_t)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024u);
    return true;
#elif defined(MW_HOST_MEM_RAM_KB)                // host renders of the screens
    *ram_kb   = MW_HOST_MEM_RAM_KB;
    *psram_kb = MW_HOST_MEM_PSRAM_KB;
    return true;
#else
    *ram_kb = *psram_kb = 0;
    return false;
#endif
}

static void mem_size(char* out, size_t cap, uint32_t kb) {
    if (kb < 1000u) snprintf(out, cap, "%uK", (unsigned)kb);
    else            snprintf(out, cap, "%u.%uM", (unsigned)(kb / 1024u),
                             (unsigned)(kb % 1024u * 10u / 1024u));
}

static lv_coord_t text_width(const char* txt, const lv_font_t* font) {
    lv_point_t sz;
#if LVGL_VERSION_MAJOR >= 9
    lv_text_get_size(&sz, txt, font, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
#else
    lv_txt_get_size(&sz, txt, font, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
#endif
    return (lv_coord_t)sz.x;
}

// The longest wording that fits `room` pixels of the small font; "" when
// even the shortest does not.
static void mem_text(char* out, size_t cap, lv_coord_t room) {
    static const char* const k_fmt[] = { "RAM %s  PSRAM %s", "R %s  P %s", "%s/%s" };
    uint32_t ram = 0, psram = 0;
    out[0] = 0;
    if (!mw_ui_mem_free_kb(&ram, &psram)) return;
    char a[16], b[16];
    mem_size(a, sizeof(a), ram);
    mem_size(b, sizeof(b), psram);
    for (size_t i = 0; i < sizeof(k_fmt) / sizeof(k_fmt[0]); i++) {
        snprintf(out, cap, k_fmt[i], a, b);
        if (text_width(out, mw_metrics()->font_small) <= room) return;
    }
    out[0] = 0;
}

static void label_update(lv_obj_t* lbl, const char* txt) {
    if (strcmp(lv_label_get_text(lbl), txt) != 0) lv_label_set_text(lbl, txt);
}

static void status_paint(lv_obj_t* bar) {
    int  batt = -1;
    bool sd = false, usb = false;
    mw_ui_status_values(&batt, &sd, &usb);

    lv_obj_t* lbl = lv_obj_get_child(bar, 0);
    if (!lbl) return;

    char txt[64];
    if (mw_metrics()->compact) {
        snprintf(txt, sizeof(txt), "%s%s%s",
                 sd  ? LV_SYMBOL_SD_CARD : "",
                 usb ? LV_SYMBOL_USB     : "",
                 battery_symbol(batt));
    } else if (batt >= 0) {
        snprintf(txt, sizeof(txt), "%s %s %s %d%%",
                 sd  ? LV_SYMBOL_SD_CARD : " ",
                 usb ? LV_SYMBOL_USB     : " ",
                 battery_symbol(batt), batt);
    } else {
        snprintf(txt, sizeof(txt), "%s %s %s",
                 sd  ? LV_SYMBOL_SD_CARD : " ",
                 usb ? LV_SYMBOL_USB     : " ",
                 battery_symbol(batt));
    }
    label_update(lbl, txt);

    // Free RAM / PSRAM: at the left of the bar; on tiny panels (one row with
    // the title) between the title and the icons, if the title keeps its
    // whole width.
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* mem = lv_obj_get_child(bar, 1);
    if (!mem) return;
    lv_coord_t room = (lv_coord_t)(m->w - 2 * m->pad - text_width(txt, m->font_small) -
                                   (m->compact ? 4 : 8));
    if (m->compact) {
        lv_obj_t* title = lv_obj_get_child(lv_obj_get_parent(bar), 0);
        if (title && title != bar)
            room = (lv_coord_t)(room - m->gap - text_width(lv_label_get_text(title),
                                                           m->font_title));
    }
    char free_txt[48];
    mem_text(free_txt, sizeof(free_txt), room);
    label_update(mem, free_txt);
    if (free_txt[0]) MW_OBJ_CLEAR_FLAG(mem, LV_OBJ_FLAG_HIDDEN);
    else             lv_obj_add_flag(mem, LV_OBJ_FLAG_HIDDEN);
}

static lv_obj_t* status_widget(lv_obj_t* parent, bool inline_row) {
    const mw_metrics_t* m = mw_metrics();

    lv_obj_t* bar = lv_obj_create(parent);
    lv_obj_remove_style_all(bar);
    if (inline_row) {
        lv_obj_set_size(bar, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    } else {
        lv_obj_set_width(bar, lv_pct(100));
        lv_obj_set_height(bar, m->status_h);
        lv_obj_set_style_bg_color(bar, mw_palette()->surface, LV_PART_MAIN);
        lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, LV_PART_MAIN);
        lv_obj_set_style_pad_left(bar, m->pad, LV_PART_MAIN);
        lv_obj_set_style_pad_right(bar, m->pad, LV_PART_MAIN);
    }
    MW_OBJ_CLEAR_FLAG(bar, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t* lbl = lv_label_create(bar);
    lv_obj_add_style(lbl, mw_style_dim(), LV_PART_MAIN);
    if (!inline_row) lv_obj_align(lbl, LV_ALIGN_RIGHT_MID, 0, 0);
    lv_label_set_text(lbl, "");

    lv_obj_t* mem = lv_label_create(bar);            // child 1: free memory
    lv_obj_add_style(mem, mw_style_dim(), LV_PART_MAIN);
    lv_label_set_text(mem, "");
    if (inline_row) {
        lv_obj_set_flex_flow(bar, LV_FLEX_FLOW_ROW_REVERSE);   // memory, icons
        lv_obj_set_style_pad_column(bar, 4, LV_PART_MAIN);
    } else {
        lv_obj_align(mem, LV_ALIGN_LEFT_MID, 0, 0);
    }

    for (int i = 0; i < MW_STATUS_SLOTS; i++) {
        if (!s_status_slots[i]) { s_status_slots[i] = bar; break; }
    }
    lv_obj_add_event_cb(bar, status_del_cb, LV_EVENT_DELETE, NULL);

    status_paint(bar);
    return bar;
}

lv_obj_t* mw_ui_status_bar(lv_obj_t* parent) {
    return status_widget(parent, false);
}

// 0.3.91: free memory on the pages without a status bar that show work going
// on (progress, "Please wait"): small print at the right of the title, or on
// a line of its own under a title too long for that (`own_line` false: not
// shown then, the page needs every line for its text).
static lv_obj_t* page_mem_create(mw_page_t* p) {
    lv_obj_t* lbl = lv_label_create(p->scr);
    lv_obj_add_style(lbl, mw_style_dim(), LV_PART_MAIN);
    lv_obj_set_style_text_align(lbl, LV_TEXT_ALIGN_RIGHT, LV_PART_MAIN);
    lv_obj_set_style_pad_right(lbl, mw_metrics()->pad, LV_PART_MAIN);
    lv_label_set_text(lbl, "");
    lv_obj_move_to_index(lbl, 1);                    // title, this, body
    lv_obj_add_flag(lbl, LV_OBJ_FLAG_HIDDEN);
    return lbl;
}

static void page_mem_paint(mw_page_t* p, lv_obj_t* lbl, bool own_line) {
    if (!lbl || !p->scr || !p->title) return;
    const mw_metrics_t* m = mw_metrics();
    const lv_coord_t wide = (lv_coord_t)(m->w - 2 * m->pad);
    char txt[48];
    mem_text(txt, sizeof(txt),
             (lv_coord_t)(wide - 6 - text_width(lv_label_get_text(p->title), m->font_title)));
    const bool beside = txt[0] != 0;
    if (!beside && own_line) mem_text(txt, sizeof(txt), wide);
    if (!txt[0]) {
        lv_obj_add_flag(lbl, LV_OBJ_FLAG_HIDDEN);
        lv_obj_set_width(p->title, lv_pct(100));
        return;
    }
    label_update(lbl, txt);
    if (beside) {
        lv_obj_add_flag(lbl, LV_OBJ_FLAG_FLOATING);
        lv_obj_set_width(lbl, LV_SIZE_CONTENT);
        lv_obj_align(lbl, LV_ALIGN_TOP_RIGHT, 0,
                     (lv_coord_t)((lv_font_get_line_height(m->font_title) -
                                   lv_font_get_line_height(m->font_small)) / 2));
        lv_obj_set_width(p->title, (lv_coord_t)(m->w - 6 -
                                                text_width(txt, m->font_small)));
    } else {
        MW_OBJ_CLEAR_FLAG(lbl, LV_OBJ_FLAG_FLOATING);
        lv_obj_set_align(lbl, LV_ALIGN_DEFAULT);
        lv_obj_set_width(lbl, lv_pct(100));
        lv_obj_set_width(p->title, lv_pct(100));
    }
    MW_OBJ_CLEAR_FLAG(lbl, LV_OBJ_FLAG_HIDDEN);
}

static void work_pages_mem_paint(void);

void mw_ui_status_apply(void) {
    work_pages_mem_paint();
    for (int i = 0; i < MW_STATUS_SLOTS; i++) {
        if (s_status_slots[i]) status_paint(s_status_slots[i]);
    }
}

// ---------------------------------------------------------------------------
// Page / overlay frame
// ---------------------------------------------------------------------------
static void page_key_cb(lv_event_t* e) {
    mw_page_t* p = (mw_page_t*)lv_event_get_user_data(e);
    if (!p || !p->on_escape) return;
    uint32_t key = lv_event_get_key(e);
    if (key == LV_KEY_ESC) p->on_escape(p->escape_user);
}

static void page_body_init(mw_page_t* p, const char* title, bool with_status) {
    const mw_metrics_t* m = mw_metrics();

    lv_obj_remove_style_all(p->scr);
    lv_obj_add_style(p->scr, mw_style_page(), LV_PART_MAIN);
    lv_obj_set_size(p->scr, lv_pct(100), lv_pct(100));
    lv_obj_set_style_pad_all(p->scr, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_row(p->scr, m->gap, LV_PART_MAIN);
    lv_obj_set_flex_flow(p->scr, LV_FLEX_FLOW_COLUMN);
    MW_OBJ_CLEAR_FLAG(p->scr, LV_OBJ_FLAG_SCROLLABLE);

    const bool inline_status = with_status && m->compact;

    if (with_status && !m->compact && m->status_h > 0) {
        p->status = mw_ui_status_bar(p->scr);
    }

    if (inline_status) {
        lv_obj_t* row = lv_obj_create(p->scr);
        lv_obj_remove_style_all(row);
        lv_obj_set_width(row, lv_pct(100));
        lv_obj_set_height(row, LV_SIZE_CONTENT);
        lv_obj_set_style_pad_left(row, m->pad, LV_PART_MAIN);
        lv_obj_set_style_pad_right(row, m->pad, LV_PART_MAIN);
        lv_obj_set_style_pad_column(row, m->gap, LV_PART_MAIN);
        lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
        lv_obj_set_flex_align(row, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                              LV_FLEX_ALIGN_CENTER);
        MW_OBJ_CLEAR_FLAG(row, LV_OBJ_FLAG_SCROLLABLE);

        p->title = lv_label_create(row);
        lv_obj_add_style(p->title, mw_style_title(), LV_PART_MAIN);
        lv_label_set_long_mode(p->title, LV_LABEL_LONG_DOT);
        lv_obj_set_flex_grow(p->title, 1);
        lv_label_set_text(p->title, (title && title[0]) ? title : "");

        p->status = status_widget(row, true);
    } else if (title && title[0]) {
        p->title = lv_label_create(p->scr);
        lv_obj_add_style(p->title, mw_style_title(), LV_PART_MAIN);
        lv_label_set_long_mode(p->title, LV_LABEL_LONG_DOT);
        lv_obj_set_width(p->title, lv_pct(100));
        // One line: a long title ends in '...' instead of wrapping.
        lv_obj_set_height(p->title, (lv_coord_t)lv_font_get_line_height(m->font_title));
        lv_obj_set_style_pad_left(p->title, m->pad, LV_PART_MAIN);
        lv_obj_set_style_pad_right(p->title, m->pad, LV_PART_MAIN);
        lv_label_set_text(p->title, title);
    }

    // 0.3.10: a finger still on the glass from the tap that opened this page
    // must not press what now lies under it. LVGL looks for a new object
    // under a pressed pointer whose object was deleted, so the [OK] that ends
    // one PIN pad pressed the [OK] of the next pad at the same spot, and the
    // repeat came back empty ("PIN не совпадают"). The rest of this press is
    // ignored; the next tap works as usual.
    for (lv_indev_t* in = lv_indev_get_next(NULL); in; in = lv_indev_get_next(in)) {
        if (lv_indev_get_type(in) == LV_INDEV_TYPE_POINTER &&
            lv_indev_get_state(in) == LV_INDEV_STATE_PRESSED)
            lv_indev_wait_release(in);
    }

    p->body = lv_obj_create(p->scr);
    lv_obj_remove_style_all(p->body);
    lv_obj_set_width(p->body, lv_pct(100));
    lv_obj_set_flex_grow(p->body, 1);
    lv_obj_set_style_min_height(p->body, 16, LV_PART_MAIN);
    lv_obj_set_style_pad_all(p->body, m->pad, LV_PART_MAIN);
    lv_obj_set_style_pad_row(p->body, m->gap, LV_PART_MAIN);
    lv_obj_set_flex_flow(p->body, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_clip_corner(p->body, true, LV_PART_MAIN);
    MW_OBJ_CLEAR_FLAG(p->body, LV_OBJ_FLAG_SCROLLABLE);

    p->prev_group = mw_ui_group_current();
    p->group      = lv_group_create();
    mw_ui_group_activate(p->group);
}

void mw_ui_page_create(mw_page_t* p, const char* title, bool with_status) {
    if (!p) return;
    MW_LOGD("page", "create p=%p title=%s active=%p",
           (void*)p, title ? title : "(null)", (void*)s_active_page);
    if (s_active_page) mw_ui_page_destroy(s_active_page);

    memset(p, 0, sizeof(*p));
    p->prev    = MW_SCR_ACT();
    p->scr     = lv_obj_create(NULL);
    p->overlay = false;
    page_body_init(p, title, with_status);
    MW_LOGD("page", "create: scr=%p prev=%p group=%p prev_group=%p",
           (void*)p->scr, (void*)p->prev, (void*)p->group, (void*)p->prev_group);
    MW_SCR_LOAD(p->scr);
    s_active_page = p;
    MW_LOGD("page", "create done");
}

// ---------------------------------------------------------------------------
// Overlay: a full screen of its own, NOT a child of the active screen.
//
// The previous revision created the overlay as a child of MW_SCR_ACT(). That
// makes the overlay inherit the parent's flex layout and padding, and on a
// 240x240 panel those few pixels are enough to push the footer (and its
// buttons) off the visible area - the user sees only the text and has to
// press the buttons blindly.
//
// The overlay is now a standalone screen loaded with MW_SCR_LOAD, exactly
// like a page. prev keeps the screen to restore on destroy.
// ---------------------------------------------------------------------------
void mw_ui_overlay_create(mw_page_t* p, const char* title) {
    if (!p) return;
    MW_LOGD("page", "overlay_create p=%p title=%s",
           (void*)p, title ? title : "(null)");
    memset(p, 0, sizeof(*p));
    p->prev    = MW_SCR_ACT();
    p->scr     = lv_obj_create(NULL);
    p->overlay = true;
    page_body_init(p, title, false);
    MW_SCR_LOAD(p->scr);
    MW_LOGD("page", "overlay_create done scr=%p group=%p prev=%p",
           (void*)p->scr, (void*)p->group, (void*)p->prev);
}

void mw_ui_page_destroy(mw_page_t* p) {
    if (!p || !p->scr) return;
    MW_LOGD("page", "destroy p=%p scr=%p group=%p prev_group=%p overlay=%d",
           (void*)p, (void*)p->scr, (void*)p->group,
           (void*)p->prev_group, (int)p->overlay);

    lv_group_t* restore = p->prev_group;
    lv_obj_t*   scr     = p->scr;
    lv_obj_t*   prev    = p->prev;
    const bool  overlay = p->overlay;

    p->scr = p->body = p->title = p->status = p->footer = NULL;
    p->on_escape = NULL;
    if (s_active_page == p) s_active_page = NULL;

    if (mw_ui_group_current() == p->group) {
        mw_ui_group_activate(restore);
    }
    if (p->group) {
        // Empty the group before deleting it: LVGL 9's lv_group_delete walks
        // the object list and may fire DEFOCUSED on objects whose user_data
        // has already been reset by the page_destroy path. Removing them
        // first keeps that walk harmless.
        uint32_t n = lv_group_get_obj_count(p->group);
        while (n--) {
            lv_obj_t* o = lv_group_get_obj_by_index(p->group, 0);
            if (o) lv_group_remove_obj(o);
            else break;
        }
        MW_GROUP_DEL(p->group);
        p->group = NULL;
    }

    // Hide the page BEFORE switching away: otherwise LVGL can render it and
    // the target screen in the same frame, which shows up as a flicker.
    lv_obj_add_flag(scr, LV_OBJ_FLAG_HIDDEN);
    MW_OBJ_CLEAR_FLAG(scr, LV_OBJ_FLAG_CLICKABLE);

    // Both pages and overlays are standalone screens now, so both restore
    // prev when destroyed.
    if (prev) {
        MW_SCR_LOAD(prev);
    }
    MW_UNUSED(overlay);

    MW_OBJ_DEL_ASYNC(scr);
    // 0.3.44: once LVGL has freed the page, wipe what it left in the pool.
    mw_ui_secret_scrub_later();
}

void mw_ui_page_cancel_active(void) {
    if (!s_active_page) return;
    mw_ui_set_button_hook(NULL, NULL);
    mw_ui_page_destroy(s_active_page);
    mw_ui_modal_done(-1);
}

lv_obj_t* mw_ui_page_footer(mw_page_t* p) {
    if (!p || !p->scr) return NULL;
    if (p->footer) return p->footer;

    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* f = lv_obj_create(p->scr);
    lv_obj_remove_style_all(f);
    lv_obj_set_width(f, lv_pct(100));
    lv_obj_set_height(f, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_all(f, m->pad, LV_PART_MAIN);
    lv_obj_set_style_pad_column(f, m->gap, LV_PART_MAIN);
    lv_obj_set_flex_flow(f, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(f, LV_FLEX_ALIGN_SPACE_EVENLY,
                          LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    MW_OBJ_CLEAR_FLAG(f, LV_OBJ_FLAG_SCROLLABLE);
    p->footer = f;
    return f;
}

// 0.3.6: the row the user came back to is focused (highlighted) AND scrolled
// into view - on touch screens too, where rows do not scroll on focus.
void mw_ui_focus_show(lv_obj_t* row) {
    if (!row) return;
    lv_obj_update_layout(lv_obj_get_screen(row));
    lv_group_focus_obj(row);
    lv_obj_scroll_to_view_recursive(row, LV_ANIM_OFF);
}

void mw_ui_focus_add(mw_page_t* p, lv_obj_t* obj) {
    if (!p || !p->group || !obj) return;
    lv_group_add_obj(p->group, obj);
    lv_obj_add_event_cb(obj, page_key_cb, LV_EVENT_KEY, p);
}

void mw_ui_page_set_escape(mw_page_t* p, void (*cb)(void*), void* user) {
    if (!p) return;
    p->on_escape   = cb;
    p->escape_user = user;
}

// ---------------------------------------------------------------------------
// Widget helpers
// ---------------------------------------------------------------------------
lv_obj_t* mw_ui_label(lv_obj_t* parent, const char* text, lv_style_t* style) {
    lv_obj_t* l = lv_label_create(parent);
    if (style) lv_obj_add_style(l, style, LV_PART_MAIN);
    lv_label_set_long_mode(l, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(l, lv_pct(100));
    lv_obj_set_height(l, LV_SIZE_CONTENT);
    lv_label_set_text(l, text ? text : "");
    return l;
}

static void press_note_cb(lv_event_t* e);           // below, with the list guards
static void button_click_guard_cb(lv_event_t* e);

lv_obj_t* mw_ui_button(lv_obj_t* parent, const char* text,
                       lv_event_cb_t cb, void* user) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* b = MW_BTN_CREATE(parent);
    mw_theme_button(b);
    lv_obj_set_height(b, m->btn_h);
    lv_obj_set_width(b, LV_SIZE_CONTENT);
    lv_obj_set_flex_grow(b, 1);
    lv_obj_add_flag(b, LV_OBJ_FLAG_EVENT_BUBBLE);

    // Narrow side padding so three footer buttons fit their captions on a
    // 240 px panel; a caption that still does not fit gets '...' on one line.
    lv_obj_set_style_pad_left(b, m->pad, LV_PART_MAIN);
    lv_obj_set_style_pad_right(b, m->pad, LV_PART_MAIN);

    lv_obj_t* l = lv_label_create(b);
    lv_label_set_long_mode(l, LV_LABEL_LONG_DOT);
    lv_label_set_text(l, text ? text : "");
    lv_obj_set_width(l, lv_pct(100));
    lv_obj_set_height(l, (lv_coord_t)lv_font_get_line_height(m->slim ? m->font_small
                                                                      : m->font_body));
    lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, LV_PART_MAIN);
    lv_obj_center(l);
    if (m->slim) {
        lv_obj_set_style_pad_ver(b, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_left(b, 1, LV_PART_MAIN);
        lv_obj_set_style_pad_right(b, 1, LV_PART_MAIN);
    }

    if (cb) {
        lv_obj_add_event_cb(b, press_note_cb, LV_EVENT_PRESSED, NULL);
        lv_obj_add_event_cb(b, button_click_guard_cb, LV_EVENT_CLICKED, NULL);  // first
        lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, user);
    }
    return b;
}

// 0.3.6: a finger that scrolls a list and slides off the glass must not
// open a row. Every scroll of a list stamps the time; a click on a row that
// comes within MW_SCROLL_CLICK_GUARD_MS of it is dropped (with some touch
// chips the lift at the edge arrives as a fresh tap, see hal/touch.cpp).
#define MW_SCROLL_CLICK_GUARD_MS 300u
static uint32_t s_list_scroll_ms;
static void list_scroll_cb(lv_event_t* e) {
    MW_UNUSED(e);
    s_list_scroll_ms = lv_tick_get();
}
// 0.3.6: a press is a click only when the finger stayed where it came down.
// LVGL starts a scroll only after MW scroll_limit (16 px, lvgl_port.cpp, kept
// high so tap jitter does not eat clicks); a finger that slid less than that
// - a small scroll, or a list that fits and does not scroll at all - used to
// open the row. Now more than MW_CLICK_SLOP_PX between press and release
// cancels the click (rows and buttons).
#define MW_CLICK_SLOP_PX 8
static lv_point_t s_press_pt;
static bool       s_press_ptr;
static void press_note_cb(lv_event_t* e) {
    lv_indev_t* in = lv_event_get_indev(e);
    s_press_ptr = in && lv_indev_get_type(in) == LV_INDEV_TYPE_POINTER;
    if (s_press_ptr) lv_indev_get_point(in, &s_press_pt);
}
static bool press_moved(lv_event_t* e) {
    if (!s_press_ptr) return false;
    lv_indev_t* in = lv_event_get_indev(e);
    if (!in || lv_indev_get_type(in) != LV_INDEV_TYPE_POINTER) return false;
    lv_point_t p;
    lv_indev_get_point(in, &p);
    const int32_t dx = (int32_t)p.x - s_press_pt.x, dy = (int32_t)p.y - s_press_pt.y;
    return dx * dx + dy * dy > MW_CLICK_SLOP_PX * MW_CLICK_SLOP_PX;
}
static void row_click_guard_cb(lv_event_t* e) {
    if (lv_tick_elaps(s_list_scroll_ms) < MW_SCROLL_CLICK_GUARD_MS) {
        MW_LOGD("ui", "row click right after a scroll: ignored");
        lv_event_stop_processing(e);
    } else if (press_moved(e)) {
        MW_LOGD("ui", "row click after the finger moved: ignored");
        lv_event_stop_processing(e);
    }
}
static void button_click_guard_cb(lv_event_t* e) {
    if (press_moved(e)) {
        MW_LOGD("ui", "button click after the finger moved: ignored");
        lv_event_stop_processing(e);
    }
}

lv_obj_t* mw_ui_list(lv_obj_t* parent) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* list = lv_list_create(parent);
    lv_obj_add_event_cb(list, list_scroll_cb, LV_EVENT_SCROLL, NULL);
    lv_obj_set_width(list, lv_pct(100));
    lv_obj_set_flex_grow(list, 1);
    lv_obj_set_style_bg_color(list, mw_palette()->bg, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(list, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(list, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(list, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_row(list, m->mono ? 0 : 2, LV_PART_MAIN);
    lv_obj_set_style_radius(list, 0, LV_PART_MAIN);
    return list;
}

lv_obj_t* mw_ui_list_row(lv_obj_t* list, const char* icon, const char* text,
                         lv_event_cb_t cb, void* user) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* row = MW_LIST_ADD_BTN(list, icon, text ? text : "");
    if (!row) return NULL;
    lv_obj_set_style_min_height(row, m->row_h, LV_PART_MAIN);
    lv_obj_set_style_bg_color(row, mw_palette()->surface, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(row, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_text_color(row, mw_palette()->text, LV_PART_MAIN);
    lv_obj_set_style_text_font(row, m->font_body, LV_PART_MAIN);
    lv_obj_set_style_radius(row, m->mono ? 0 : 4, LV_PART_MAIN);
    if (m->compact) {
        // 0.3.50: the theme's list padding made one row taller than the
        // whole list box on 128x64 (the text sat below the visible part).
        lv_obj_set_style_pad_ver(row, 1, LV_PART_MAIN);
        lv_obj_set_style_pad_hor(row, 2, LV_PART_MAIN);
        lv_obj_set_style_pad_column(row, 2, LV_PART_MAIN);
    }
    lv_obj_add_style(row, mw_style_focus(), LV_PART_MAIN | LV_STATE_FOCUSED);
    lv_obj_add_style(row, mw_style_pressed(), LV_PART_MAIN | LV_STATE_PRESSED);
    // 0.3.50: on 1-bit panels the LVGL default theme's FOCUS_KEY style
    // (white text on the primary colour, which is white there) won over the
    // focus style: a focused menu row was a white bar with white text
    // (128x64 render). Black text for that state, set locally.
    if (m->mono) {
        lv_obj_set_style_text_color(row, mw_palette()->focus_text,
                                    LV_PART_MAIN | LV_STATE_FOCUS_KEY);
        lv_obj_set_style_transform_width(row, 0, LV_PART_MAIN | LV_STATE_FOCUS_KEY);
    }
    lv_obj_add_flag(row, LV_OBJ_FLAG_EVENT_BUBBLE);
    if (cb) {
        lv_obj_add_event_cb(row, press_note_cb, LV_EVENT_PRESSED, NULL);
        lv_obj_add_event_cb(row, row_click_guard_cb, LV_EVENT_CLICKED, NULL);  // first
        lv_obj_add_event_cb(row, cb, LV_EVENT_CLICKED, user);
    }
    return row;
}

lv_coord_t mw_ui_free_height(lv_obj_t* column) {
    // A probe is used instead of growing the real object: LVGL keeps a size
    // taken from flex_grow even after the grow is reset to 0.
    lv_obj_t* probe = lv_obj_create(column);
    lv_obj_remove_style_all(probe);
    lv_obj_set_size(probe, 1, 0);
    lv_obj_set_flex_grow(probe, 1);
    lv_obj_update_layout(lv_obj_get_screen(column));
    const lv_coord_t h = (lv_coord_t)lv_obj_get_height(probe);
    MW_OBJ_DEL(probe);
    return h;
}

lv_obj_t* mw_ui_bar(lv_obj_t* parent) {
    const mw_metrics_t* m = mw_metrics();
    lv_obj_t* bar = lv_bar_create(parent);
    lv_obj_set_width(bar, lv_pct(100));
    lv_obj_set_height(bar, m->compact ? 6 : 12);
    lv_bar_set_range(bar, 0, 1000);
    lv_bar_set_value(bar, 0, LV_ANIM_OFF);
    lv_obj_set_style_bg_color(bar, mw_palette()->surface, LV_PART_MAIN);
    lv_obj_set_style_bg_color(bar, mw_palette()->accent, LV_PART_INDICATOR);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, LV_PART_INDICATOR);
    return bar;
}

// ===========================================================================
//  Blocking helpers of ui.h
// ===========================================================================

// 0.3.18: a long text shows a scroll bar on the right instead of arrows
// under it: always visible while there is more text than room (LVGL draws
// none when it all fits), in the accent colour, a few pixels wide by the
// panel size, with the text kept clear of it.
static void scrollbar_style(lv_obj_t* box) {
    const mw_metrics_t* m = mw_metrics();
    lv_coord_t w = (lv_coord_t)(m->pad < 3 ? 3 : m->pad);
    lv_obj_set_scrollbar_mode(box, LV_SCROLLBAR_MODE_AUTO);
    const lv_style_selector_t sel[2] = {
        (lv_style_selector_t)LV_PART_SCROLLBAR,
        (lv_style_selector_t)LV_PART_SCROLLBAR | LV_STATE_SCROLLED };
    for (int i = 0; i < 2; i++) {
        lv_obj_set_style_bg_color(box, mw_palette()->accent, sel[i]);
        lv_obj_set_style_bg_opa(box, LV_OPA_COVER, sel[i]);
        lv_obj_set_style_width(box, w, sel[i]);
        lv_obj_set_style_radius(box, m->mono ? 0 : w / 2, sel[i]);
        lv_obj_set_style_pad_right(box, 0, sel[i]);
        lv_obj_set_style_pad_ver(box, 0, sel[i]);
        lv_obj_set_style_min_height(box, (lv_coord_t)(w * 4), sel[i]);
    }
    lv_coord_t room = (lv_coord_t)(w + (m->pad < 2 ? 2 : m->pad));
    if (lv_obj_get_style_pad_right(box, LV_PART_MAIN) < room)
        lv_obj_set_style_pad_right(box, room, LV_PART_MAIN);
}

// Buttons scroll a text box by a page with LEFT/RIGHT, which the footer
// buttons do not use (UP/DOWN arrive as PREV/NEXT and LVGL moves the focus
// with them without sending a KEY event to the object).
static void scroll_keys(lv_event_t* e, lv_obj_t* box, bool pages,
                        const lv_font_t* font) {
    if (!box) return;
    const uint32_t k = lv_event_get_key(e);
    const int32_t line = 3 * lv_font_get_line_height(font);
    const int32_t page = lv_obj_get_content_height(box) * 4 / 5;
    int32_t dy = 0;
    if (k == LV_KEY_UP || k == LV_KEY_PREV)   dy = line;
    if (k == LV_KEY_DOWN || k == LV_KEY_NEXT) dy = -line;
    if (pages && k == LV_KEY_LEFT)  dy = page;
    if (pages && k == LV_KEY_RIGHT) dy = -page;
    if (!dy) return;
    if (dy > 0 && lv_obj_get_scroll_top(box) <= 0) return;
    if (dy < 0 && lv_obj_get_scroll_bottom(box) <= 0) return;
    lv_obj_scroll_by_bounded(box, 0, dy, LV_ANIM_ON);
    lv_event_stop_processing(e);
}
static void scroll_keys_pages_cb(lv_event_t* e) {
    scroll_keys(e, (lv_obj_t*)lv_event_get_user_data(e), true,
                mw_metrics()->font_body);
}

// 0.3.46, boards without LEFT/RIGHT (button_modes.h): UP/DOWN scroll the
// text of the focused dialog first and move the focus only at its end,
// otherwise a long message or confirm could never be read to the bottom.
static void textview_key_cb(lv_event_t* e);
static lv_obj_t* textview_box_of(void* user);

bool mw_ui_scroll_focused_text(int dir) {
#if LVGL_VERSION_MAJOR >= 9
    lv_group_t* g = mw_ui_group_current();
    lv_obj_t* f = g ? lv_group_get_focused(g) : NULL;
    if (!f) return false;
    lv_obj_t* box = NULL;
    const lv_font_t* font = mw_metrics()->font_body;
    const uint32_t n = lv_obj_get_event_count(f);
    for (uint32_t i = 0; i < n && !box; i++) {
        lv_event_dsc_t* d = lv_obj_get_event_dsc(f, i);
        const lv_event_cb_t cb = lv_event_dsc_get_cb(d);
        if (cb == scroll_keys_pages_cb) {
            box = (lv_obj_t*)lv_event_dsc_get_user_data(d);
        } else if (cb == textview_key_cb) {
            box  = textview_box_of(lv_event_dsc_get_user_data(d));
            font = mw_metrics()->font_mono;
        }
    }
    if (!box || !lv_obj_is_valid(box)) return false;
    const int32_t lh   = lv_font_get_line_height(font);
    const int32_t page = lv_obj_get_content_height(box) * 4 / 5;
    int32_t step = 3 * lh;
    if (step > page) step = page;                // 128x64: under two lines show
    if (step < lh) step = lh;
    if (dir < 0) {
        if (lv_obj_get_scroll_top(box) <= 0) return false;
        lv_obj_scroll_by_bounded(box, 0, step, LV_ANIM_ON);
    } else {
        if (lv_obj_get_scroll_bottom(box) <= 0) return false;
        lv_obj_scroll_by_bounded(box, 0, -step, LV_ANIM_ON);
    }
    return true;
#else
    MW_UNUSED(dir);
    return false;
#endif
}

static lv_obj_t* make_scroll_body(lv_obj_t* parent, const char* text,
                                   const char* title = NULL) {
    // The box takes the space the parent has left for it, but never more:
    // a long text otherwise stretches the body, pushes the footer off the
    // panel, and the buttons become invisible. flex_grow + max_height 100%
    // is the combination that keeps the box bounded and scrollable.
    lv_obj_t* box = lv_obj_create(parent);
    lv_obj_remove_style_all(box);
    lv_obj_set_width(box, lv_pct(100));
    lv_obj_set_flex_grow(box, 1);
    lv_obj_set_style_max_height(box, lv_pct(100), LV_PART_MAIN);
    lv_obj_add_flag(box, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_dir(box, LV_DIR_VER);
    lv_obj_set_style_pad_all(box, 0, LV_PART_MAIN);
    scrollbar_style(box);
    // 0.3.18: clickable (not focusable), so a finger on the text drags it,
    // as in the text viewer since 0.3.5.
    lv_obj_add_flag(box, LV_OBJ_FLAG_CLICKABLE);
    MW_OBJ_CLEAR_FLAG(box, LV_OBJ_FLAG_CLICK_FOCUSABLE);
    lv_obj_set_flex_flow(box, LV_FLEX_FLOW_COLUMN);

    // 0.3.50, slim (128x64 + buttons): the title is the first line of the
    // text and scrolls away with it, instead of a fixed row over a 2-line box.
    if (title && title[0]) {
        lv_obj_t* t = lv_label_create(box);
        lv_obj_add_style(t, mw_style_title(), LV_PART_MAIN);
        lv_obj_set_width(t, lv_pct(100));
        lv_label_set_text(t, title);
        lv_obj_add_flag(t, LV_OBJ_FLAG_EVENT_BUBBLE);
    }

    lv_obj_t* lbl = mw_ui_label(box, text, NULL);
    lv_obj_set_width(lbl, lv_pct(100));
    lv_obj_set_height(lbl, LV_SIZE_CONTENT);
    lv_obj_add_flag(lbl, LV_OBJ_FLAG_EVENT_BUBBLE);

    return box;
}

// ---------------- confirm --------------------------------------------------
typedef struct {
    const char* title;
    const char* body;
    const char* ok;
    const char* cancel;
    const char* check;          // label of an optional check box (NULL: none)
    bool        checked;
    lv_obj_t*   cb;
    mw_page_t   page;
    bool        done;
} confirm_ctx_t;

static confirm_ctx_t s_confirm;

static void confirm_finish(confirm_ctx_t* c, int32_t r) {
    if (c->done) return;
    c->done = true;
    if (c->cb) c->checked = lv_obj_has_state(c->cb, LV_STATE_CHECKED);
    c->cb = NULL;
    mw_ui_page_destroy(&c->page);
    mw_ui_modal_done(r);
}
static void confirm_ok_cb(lv_event_t* e) {
    confirm_finish((confirm_ctx_t*)lv_event_get_user_data(e), 1);
}
static void confirm_cancel_cb(lv_event_t* e) {
    confirm_finish((confirm_ctx_t*)lv_event_get_user_data(e), 0);
}
static void confirm_escape(void* user) {
    confirm_finish((confirm_ctx_t*)user, 0);
}
static void confirm_cancel_now(void) { confirm_finish(&s_confirm, 0); }

static void confirm_build(void* arg) {
    confirm_ctx_t* c = (confirm_ctx_t*)arg;
    c->done = false;
    const bool slim = mw_metrics()->slim;
    mw_ui_overlay_create(&c->page, slim ? NULL : c->title);
    mw_ui_page_set_escape(&c->page, confirm_escape, c);
    mw_ui_modal_set_cancel(confirm_cancel_now);

    lv_obj_t* box = make_scroll_body(c->page.body, c->body, slim ? c->title : NULL);

    // 0.3.5: an optional check box under the text (touch: tap it; buttons:
    // it takes the focus like the buttons, SELECT toggles it).
    c->cb = NULL;
    if (c->check) {
        lv_obj_t* cb = lv_checkbox_create(c->page.body);
        lv_checkbox_set_text(cb, c->check);
        lv_obj_set_width(cb, lv_pct(100));
        lv_obj_set_style_text_font(cb, mw_metrics()->font_body, LV_PART_MAIN);
        lv_obj_set_style_text_color(cb, mw_palette()->text, LV_PART_MAIN);
        lv_obj_set_style_pad_ver(cb, mw_metrics()->gap, LV_PART_MAIN);
        if (c->checked) lv_obj_add_state(cb, LV_STATE_CHECKED);
        c->cb = cb;
    }

    lv_obj_t* f  = mw_ui_page_footer(&c->page);
    if (!f) return;

    lv_obj_t* bc = mw_ui_button(f, c->cancel, confirm_cancel_cb, c);
    lv_obj_t* bo = mw_ui_button(f, c->ok, confirm_ok_cb, c);
    lv_obj_set_flex_grow(bc, 1);
    lv_obj_set_flex_grow(bo, 1);
    // 0.3.18: left/right on either button scroll a long text by a page.
    lv_obj_add_event_cb(bc, scroll_keys_pages_cb, LV_EVENT_KEY, box);
    lv_obj_add_event_cb(bo, scroll_keys_pages_cb, LV_EVENT_KEY, box);

    // Only the buttons (and the check box) take the focus. The scrolling
    // text has no action, and a focus on it makes the dialog look like it
    // has no controls at all on a small panel.
    if (c->cb) mw_ui_focus_add(&c->page, c->cb);
    mw_ui_focus_add(&c->page, bc);
    mw_ui_focus_add(&c->page, bo);
    lv_group_focus_obj(bc);

    MW_LOGD("confirm", "scr=%p h=%d body=%p h=%d box=%p h=%d footer=%p h=%d bc=%p bo=%p focus=%p",
           (void*)c->page.scr, (int)lv_obj_get_height(c->page.scr),
           (void*)c->page.body, (int)lv_obj_get_height(c->page.body),
           (void*)box, (int)lv_obj_get_height(box),
           (void*)f, (int)lv_obj_get_height(f),
           (void*)bc, (void*)bo,
           (void*)lv_group_get_focused(c->page.group));
}

bool mw_ui_confirm(const char* title, const char* body,
                   const char* ok, const char* cancel) {
    s_confirm.title  = title  ? title  : T(STR_CONFIRM);
    s_confirm.body   = body   ? body   : "";
    s_confirm.ok     = ok     ? ok     : T(STR_CONFIRM);
    s_confirm.cancel = cancel ? cancel : T(STR_CANCEL);
    s_confirm.check  = NULL;
    s_confirm.checked = false;
    s_confirm.cb     = NULL;
    s_confirm.done   = false;
    return mw_ui_modal_call(confirm_build, &s_confirm) == 1;
}

bool mw_ui_confirm_check(const char* title, const char* body, const char* ok,
                         const char* cancel, const char* check, bool* checked) {
    s_confirm.title  = title  ? title  : T(STR_CONFIRM);
    s_confirm.body   = body   ? body   : "";
    s_confirm.ok     = ok     ? ok     : T(STR_CONFIRM);
    s_confirm.cancel = cancel ? cancel : T(STR_CANCEL);
    s_confirm.check  = check;
    s_confirm.checked = checked ? *checked : false;
    s_confirm.cb     = NULL;
    s_confirm.done   = false;
    const bool yes = mw_ui_modal_call(confirm_build, &s_confirm) == 1;
    if (checked) *checked = s_confirm.checked;
    s_confirm.check = NULL;
    return yes;
}

// ---------------- message --------------------------------------------------
typedef struct {
    const char* title;
    const char* body;
    uint32_t    timeout_ms;   // 0 = wait for the user
    mw_page_t   page;
    lv_timer_t* timer;
    bool        done;
} message_ctx_t;

static message_ctx_t s_message;

static void message_close(message_ctx_t* c) {
    if (c->done) return;
    c->done = true;
    if (c->timer) {
        lv_timer_delete(c->timer);
        c->timer = NULL;
    }
    mw_ui_page_destroy(&c->page);
    mw_ui_modal_done(0);
}
static void message_ok_cb(lv_event_t* e) {
    message_close((message_ctx_t*)lv_event_get_user_data(e));
}
static void message_escape(void* user) {
    message_close((message_ctx_t*)user);
}
static void message_timeout_cb(lv_timer_t* t) {
    message_ctx_t* c = (message_ctx_t*)lv_timer_get_user_data(t);
    if (c) message_close(c);
}
static void message_cancel_now(void) { message_close(&s_message); }

static void message_build(void* arg) {
    message_ctx_t* c = (message_ctx_t*)arg;
    c->done = false;
    const bool slim = mw_metrics()->slim;
    mw_ui_overlay_create(&c->page, slim ? NULL : c->title);
    mw_ui_page_set_escape(&c->page, message_escape, c);
    mw_ui_modal_set_cancel(message_cancel_now);

    lv_obj_t* box = make_scroll_body(c->page.body, c->body, slim ? c->title : NULL);

    lv_obj_t* f = mw_ui_page_footer(&c->page);
    if (!f) return;

    lv_obj_t* b = mw_ui_button(f, TX(XSTR_OK), message_ok_cb, c);
    lv_obj_set_flex_grow(b, 1);
    lv_obj_add_event_cb(b, scroll_keys_pages_cb, LV_EVENT_KEY, box);  // before the page's

    mw_ui_focus_add(&c->page, b);
    lv_group_focus_obj(b);

    if (c->timeout_ms > 0) {
        c->timer = lv_timer_create(message_timeout_cb, c->timeout_ms, c);
    } else {
        c->timer = NULL;
    }
}

void mw_ui_message(const char* title, const char* body) {
    s_message.title      = title ? title : TX(XSTR_APP_NAME);
    s_message.body       = body  ? body  : "";
    s_message.timeout_ms = 0;
    s_message.timer      = NULL;
    s_message.done       = false;
    (void)mw_ui_modal_call(message_build, &s_message);
}

void mw_ui_message_timeout(const char* title, const char* body,
                           uint32_t timeout_ms) {
    s_message.title      = title ? title : TX(XSTR_APP_NAME);
    s_message.body       = body  ? body  : "";
    s_message.timeout_ms = timeout_ms;
    s_message.timer      = NULL;
    s_message.done       = false;
    (void)mw_ui_modal_call(message_build, &s_message);
}

// ---------------- progress -------------------------------------------------
typedef struct {
    char      title[48];
    // 2026-12-13: was char[64] on one line, which cut the sound-exchange page
    // to "Code for the PC: ..." (no instructions, no microphone meter). Now
    // up to PROGRESS_DETAIL_MAX in PSRAM; a detail with '\n' gets the room of
    // the logo and wraps (progress_job).
    char*     detail;
    int       permille;
    mw_page_t page;
    lv_obj_t* area;            // the logo's room
    bool      multi;           // detail is shown on several lines
    lv_obj_t* bar;
    lv_obj_t* lbl_detail;
    lv_obj_t* lbl_pct;
    lv_obj_t* lbl_mem;         // free RAM / PSRAM
    bool      open;
    // Cancel support (mw_ui_progress_cancellable). `cancelled` is written on
    // the LVGL task and read from the crypto task; a plain volatile bool is
    // enough for a one-way flag on the S3.
    bool           cancellable;
    volatile bool  cancelled;
} progress_ctx_t;

#define PROGRESS_DETAIL_MAX 512
static progress_ctx_t s_progress;

// ---- the logo on the progress page ----------------------------------------
// Which logos the build carries: logo_select.h (LOGO= of coldpunk.conf);
// which one is shown: Settings > Logo (mw_settings_t.logo, 0.3.20).
//   sticker  raw: straight from flash, no RAM; lz4: unpacked (lz4_block.c)
//            into PSRAM while the page is open
//   heart    drawn (heart_raster.c) into PSRAM at the page's size
//   coin     the round symbol drawn (logo_raster.c) into PSRAM likewise
//   punk     drawn by heart_raster.c too (img_punk.c, 0.3.25)
// The PSRAM buffers (w*h*3 bytes: 186 KB for the 256 px sticker) never come
// from the internal heap, which the crypto task needs while this page is up,
// nor from LVGL's 48 KB pool. 0.3.20: the logo comes last - it takes PSRAM
// only when MW_LOGO_PSRAM_RESERVE stays free after it for the work the page
// shows (signing, an SD update read into PSRAM); otherwise no logo. A
// sticker taller than the room is drawn scaled down.
// 0.3.21: after a login the device's own logo (Settings > Logo > from the
// SD card, wallet/dev_logo.h) takes the place of all three: its packed form
// (at most 64 KB) is kept in PSRAM from the login on, opened on the crypto
// task (mw_ui_logo_custom_reload), and unpacked for the page like the
// sticker, under the same reserve rule; scaled to the room both ways.
#define MW_LOGO_SHOW_MIN 64
#define MW_LOGO_SHOW_MAX 320
#define MW_LOGO_PSRAM_RESERVE (1024u * 1024u)
// Whether the build carries logo `pick` (MW_LOGO_PICK_*; Settings lists
// only these).
bool mw_ui_logo_available(int pick) {
    switch (pick) {
    case MW_LOGO_PICK_STICKER: return MW_LOGO_HAS_STICKER;
    case MW_LOGO_PICK_HEART:
    case MW_LOGO_PICK_COIN:
    case MW_LOGO_PICK_PUNK:    return MW_LOGO_HAS_VECTOR && LVGL_VERSION_MAJOR >= 9;
    default:                   return false;
    }
}

// The logo to show: Settings > Logo when the build carries it, else the
// default (the sticker, else the heart); -1: none.
int mw_ui_logo_pick(void) {
    const mw_settings_t* st = mw_ui_settings();
    const int p = st ? (int)st->logo : MW_LOGO_PICK_DEFAULT;
    if (mw_ui_logo_available(p)) return p;
    if (mw_ui_logo_available(MW_LOGO_PICK_STICKER)) return MW_LOGO_PICK_STICKER;
    if (mw_ui_logo_available(MW_LOGO_PICK_HEART))   return MW_LOGO_PICK_HEART;
    return -1;
}

#define MW_LOGO_ANY (MW_LOGO_KIND != MW_LOGO_NONE || MW_LOGO_HAS_CUSTOM)

// PSRAM for a logo, only when the reserve stays free after it (NULL: none).
__attribute__((unused)) static void* logo_alloc(size_t need) {
#if defined(MW_LOGO_PSRAM)
    const uint32_t caps = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
    const size_t free_now = heap_caps_get_free_size(caps);
    if (need > heap_caps_get_largest_free_block(caps) ||
        free_now < need + MW_LOGO_PSRAM_RESERVE) {
        MW_LOGD("ui", "logo: %u bytes would leave less than %u of %u free PSRAM",
                (unsigned)need, (unsigned)MW_LOGO_PSRAM_RESERVE, (unsigned)free_now);
        return NULL;
    }
    return heap_caps_malloc(need, caps);
#else
    return malloc(need);                                 // host build
#endif
}
__attribute__((unused)) static void logo_release(void* p) {
#if defined(MW_LOGO_PSRAM)
    if (p) heap_caps_free(p);
#else
    free(p);
#endif
}

// ---- the device's own logo (0.3.21) ----
// The packed picture (mw_devlogo_open), kept from the login on; changed only
// by the crypto task, read by the LVGL task under the LVGL lock.
static uint8_t* s_custom_blob = NULL;
static size_t   s_custom_len  = 0;
static int      s_custom_w, s_custom_h;

void mw_ui_logo_custom_reload(void) {
#if MW_LOGO_HAS_CUSTOM
    mw_ui_lock();
    uint8_t* old = s_custom_blob;
    s_custom_blob = NULL;
    s_custom_len = 0;
    mw_ui_unlock();
    logo_release(old);
    if (!mw_devlogo_present()) return;
    uint8_t* blob = NULL;
    size_t len = 0;
    int w = 0, h = 0;
    mw_err_t e = mw_devlogo_open(logo_alloc, &blob, &len);
    if (e == MW_OK) e = mw_devlogo_info(blob, len, &w, &h);
    if (e != MW_OK) {
        MW_LOGE("ui", "own logo not opened (%d)", (int)e);
        logo_release(blob);
        return;
    }
    mw_ui_lock();
    s_custom_blob = blob;
    s_custom_len = len;
    s_custom_w = w;
    s_custom_h = h;
    mw_ui_unlock();
#endif
}

bool mw_ui_logo_custom_set(void) {
    return MW_LOGO_HAS_CUSTOM && s_custom_blob != NULL;
}

void* mw_ui_logo_psram(size_t n)      { return logo_alloc(n); }
void  mw_ui_logo_psram_free(void* p)  { logo_release(p); }

uint8_t* mw_ui_logo_custom_pixels(int* w, int* h) {
    if (!w || !h) return NULL;
    uint8_t* px = NULL;
    mw_ui_lock();
    if (s_custom_blob) {
        px = (uint8_t*)logo_alloc((size_t)s_custom_w * (size_t)s_custom_h * 3u);
        if (px && mw_devlogo_unpack(s_custom_blob, s_custom_len, px) != MW_OK) {
            logo_release(px);
            px = NULL;
        }
        *w = s_custom_w;
        *h = s_custom_h;
    }
    mw_ui_unlock();
    return px;
}

// Shown only while someone is logged in.
__attribute__((unused)) static bool custom_shown(void) {
    return s_custom_blob != NULL && mw_secure_user_key_present();
}

#if LVGL_VERSION_MAJOR >= 9 && MW_LOGO_ANY
static uint8_t*       s_logo_buf = NULL;
static lv_image_dsc_t s_logo_dsc;
static bool           s_logo_custom = false;    // the one logo_make() made

static void logo_free(void) {
    if (!s_logo_buf) return;
    logo_release(s_logo_buf);
    s_logo_buf = NULL;
}

static void logo_dsc(int w, int h, const uint8_t* data) {
    memset(&s_logo_dsc, 0, sizeof(s_logo_dsc));
    s_logo_dsc.header.magic  = LV_IMAGE_HEADER_MAGIC;
    s_logo_dsc.header.cf     = LV_COLOR_FORMAT_RGB565A8;
    s_logo_dsc.header.w      = (uint32_t)w;
    s_logo_dsc.header.h      = (uint32_t)h;
    s_logo_dsc.header.stride = (uint32_t)(w * 2);
    s_logo_dsc.data_size     = (uint32_t)((size_t)w * (size_t)h * 3u);
    s_logo_dsc.data          = data;
}

// The logo for a square of `room` px (already capped to SHOW_MAX), or NULL.
static const lv_image_dsc_t* logo_make(int room) {
    logo_free();
    s_logo_custom = false;
    if (room < MW_LOGO_SHOW_MIN) return NULL;
    if (custom_shown()) {
        const size_t need = (size_t)s_custom_w * (size_t)s_custom_h * 3u;
        s_logo_buf = (uint8_t*)logo_alloc(need);
        if (!s_logo_buf) return NULL;
        if (mw_devlogo_unpack(s_custom_blob, s_custom_len, s_logo_buf) != MW_OK) {
            logo_free();
            return NULL;
        }
        logo_dsc(s_custom_w, s_custom_h, s_logo_buf);
        s_logo_custom = true;
        return &s_logo_dsc;
    }
    const int pick = mw_ui_logo_pick();
#if MW_LOGO_HAS_STICKER
    if (pick == MW_LOGO_PICK_STICKER) {
#  if MW_LOGO_KIND == MW_LOGO_RAW
        logo_dsc(MW_LOGO_W, MW_LOGO_H, mw_logo_sticker_map);
        return &s_logo_dsc;
#  else
        const size_t need = (size_t)MW_LOGO_RAW_BYTES;
        s_logo_buf = (uint8_t*)logo_alloc(need);
        if (!s_logo_buf) return NULL;
        if (mw_lz4_block_decode(mw_logo_sticker_lz4, sizeof(mw_logo_sticker_lz4),
                                s_logo_buf, need) != (long)need) {
            MW_LOGD("ui", "logo: bad LZ4 data");
            logo_free();
            return NULL;
        }
        logo_dsc(MW_LOGO_W, MW_LOGO_H, s_logo_buf);
        return &s_logo_dsc;
#  endif
    }
#endif
#if MW_LOGO_HAS_VECTOR
    if (pick == MW_LOGO_PICK_HEART || pick == MW_LOGO_PICK_COIN || pick == MW_LOGO_PICK_PUNK) {
        const int n = room;
        // The heart and the punk: heart_raster.c, the same buffer size.
        const bool heart = (pick != MW_LOGO_PICK_COIN);
        if (n > (heart ? MW_HEART_MAX_PX : MW_LOGO_MAX_PX)) return NULL;
        s_logo_buf = (uint8_t*)logo_alloc(heart ? mw_heart_raster_bytes(n) : mw_logo_raster_bytes(n));
        if (!s_logo_buf) return NULL;
        const int r = pick == MW_LOGO_PICK_HEART ? mw_heart_raster(s_logo_buf, n)
                    : pick == MW_LOGO_PICK_PUNK  ? mw_punk_raster(s_logo_buf, n)
                                                 : mw_logo_raster(s_logo_buf, n);
        if (r != 0) {
            logo_free();
            return NULL;
        }
        logo_dsc(n, n, s_logo_buf);
        return &s_logo_dsc;
    }
#endif
    return NULL;
}

// The image goes with its page. Nothing draws between LVGL refreshes (the
// software renderer finishes every task before lv_timer_handler returns) and
// the image cache is off (LV_CACHE_DEF_SIZE 0), so the pixels can go now.
static void logo_del_cb(lv_event_t* e) {
    MW_UNUSED(e);
    logo_free();
}
#endif

static void progress_del_cb(lv_event_t* e) {
    MW_UNUSED(e);
    s_progress.open       = false;
    s_progress.bar        = NULL;
    s_progress.lbl_detail = NULL;
    s_progress.lbl_pct    = NULL;
    s_progress.lbl_mem    = NULL;
    s_progress.page.scr   = NULL;
}

static void progress_cancel_cb(lv_event_t* e) {
    MW_UNUSED(e);
    s_progress.cancelled = true;
}

static void progress_escape(void* user) {
    MW_UNUSED(user);
    s_progress.cancelled = true;
}

// Several lines of text (the sound exchange's code) on a 64 px high panel
// keep the whole page.
static void progress_mem_paint(progress_ctx_t* c) {
    page_mem_paint(&c->page, c->lbl_mem,
                   !(mw_metrics()->slim && strchr(c->detail, '\n')));
}

static void progress_job(void* arg) {
    progress_ctx_t* c = (progress_ctx_t*)arg;

    if (!c->open) {
        // Title, the Monero logo in the middle of the free room, and at the
        // bottom edge: the stage line, the bar with its percentage, Cancel.
        const mw_metrics_t* m = mw_metrics();
        mw_ui_overlay_create(&c->page, c->title);
        lv_obj_add_event_cb(c->page.scr, progress_del_cb, LV_EVENT_DELETE, NULL);

        c->lbl_mem = page_mem_create(&c->page);
        progress_mem_paint(c);                       // before the logo takes the room

        lv_obj_t* area = lv_obj_create(c->page.body);
        c->area = area;
        c->multi = false;
        lv_obj_remove_style_all(area);
        lv_obj_set_width(area, lv_pct(100));
        lv_obj_set_flex_grow(area, 1);
        MW_OBJ_CLEAR_FLAG(area, LV_OBJ_FLAG_SCROLLABLE);

        c->lbl_detail = mw_ui_label(c->page.body, "", mw_style_dim());
        lv_label_set_long_mode(c->lbl_detail, LV_LABEL_LONG_DOT);
        lv_obj_set_height(c->lbl_detail,
                          (lv_coord_t)lv_font_get_line_height(m->font_small));

        lv_obj_t* row = lv_obj_create(c->page.body);
        lv_obj_remove_style_all(row);
        lv_obj_set_size(row, lv_pct(100), LV_SIZE_CONTENT);
        lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
        lv_obj_set_flex_align(row, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                              LV_FLEX_ALIGN_CENTER);
        lv_obj_set_style_pad_column(row, m->gap * 2, LV_PART_MAIN);
        MW_OBJ_CLEAR_FLAG(row, LV_OBJ_FLAG_SCROLLABLE);
        c->bar = mw_ui_bar(row);
        lv_obj_set_width(c->bar, 0);
        lv_obj_set_flex_grow(c->bar, 1);
        c->lbl_pct = lv_label_create(row);
        lv_obj_add_style(c->lbl_pct, mw_style_dim(), LV_PART_MAIN);
        lv_label_set_text(c->lbl_pct, "100%");
        lv_obj_set_width(c->lbl_pct, LV_SIZE_CONTENT);

        if (c->cancellable) {
            lv_obj_t* footer = mw_ui_page_footer(&c->page);
            lv_obj_t* btn = mw_ui_button(footer, T(STR_CANCEL), progress_cancel_cb, NULL);
            mw_ui_focus_add(&c->page, btn);
            mw_ui_page_set_escape(&c->page, progress_escape, NULL);
        }

        // The Monero logo (logo_select.h) as large as the free room allows:
        // the sticker at its own size or scaled down, the vector symbol at
        // the room's size (64..320 px). None on monochrome panels, when 64 px
        // does not fit, or when its PSRAM buffer cannot be had.
#if LVGL_VERSION_MAJOR >= 9 && MW_LOGO_ANY
        if (!m->mono) {
            lv_obj_update_layout(c->page.scr);
            lv_coord_t room = lv_obj_get_content_height(area);
            const lv_coord_t wide = lv_obj_get_content_width(area);
            if (wide < room) room = wide;
            room = (lv_coord_t)(room - 2 * m->gap);          // keep a margin
            if (room > MW_LOGO_SHOW_MAX) room = MW_LOGO_SHOW_MAX;
            const lv_image_dsc_t* logo = logo_make(room);
            if (logo) {
                lv_obj_t* img = lv_image_create(area);
                lv_image_set_src(img, logo);
                lv_obj_add_event_cb(img, logo_del_cb, LV_EVENT_DELETE, NULL);
                const lv_coord_t big = (lv_coord_t)(logo->header.w > logo->header.h
                                                    ? logo->header.w : logo->header.h);
                if (big > room || (s_logo_custom && big < room)) {
                    // Shrink to fit (256 = 1:1); the owner's own picture
                    // also grows to the room. The widget keeps the
                    // picture's own size, so centring stays right.
                    lv_image_set_scale(img, (uint32_t)(256 * room / big));
                }
                lv_obj_center(img);
            }
        }
#endif

        c->open = true;
    } else if (c->page.title) {
        lv_label_set_text(c->page.title, c->title);
    }

    progress_mem_paint(c);
    if (c->bar)        lv_bar_set_value(c->bar, c->permille, LV_ANIM_OFF);
    if (c->lbl_pct)    lv_label_set_text_fmt(c->lbl_pct, "%d%%", c->permille / 10);
    if (c->lbl_detail) {
        const bool multi = strchr(c->detail, '\n') != NULL;
        if (multi != c->multi) {
            c->multi = multi;
            if (multi) {
                // several lines: they take the logo's room, "..." if still too long
                if (c->area) lv_obj_add_flag(c->area, LV_OBJ_FLAG_HIDDEN);
                lv_obj_set_width(c->lbl_detail, lv_pct(100));
                lv_obj_set_flex_grow(c->lbl_detail, 1);
            } else {
                if (c->area) MW_OBJ_CLEAR_FLAG(c->area, LV_OBJ_FLAG_HIDDEN);
                lv_obj_set_flex_grow(c->lbl_detail, 0);
                lv_obj_set_height(c->lbl_detail,
                                  (lv_coord_t)lv_font_get_line_height(mw_metrics()->font_small));
            }
        }
        lv_label_set_text(c->lbl_detail, c->detail);
    }
}

void mw_ui_progress(const char* title, int permille, const char* detail) {
    if (permille < 0)    permille = 0;
    if (permille > 1000) permille = 1000;
    snprintf(s_progress.title, sizeof(s_progress.title), "%s",
             title ? title : TX(XSTR_PROCESSING));
    if (!s_progress.detail) s_progress.detail = (char*)mw_psram_static(PROGRESS_DETAIL_MAX);
    snprintf(s_progress.detail, PROGRESS_DETAIL_MAX, "%s",
             detail ? detail : "");
    s_progress.permille = permille;
    mw_ui_async_call(progress_job, &s_progress);
}

static void progress_close_job(void* arg) {
    MW_UNUSED(arg);
    if (s_progress.open) mw_ui_page_destroy(&s_progress.page);
    s_progress.open = false;
}

void mw_ui_progress_close(void) {
    mw_ui_sync_call(progress_close_job, NULL);
}

bool mw_ui_progress_is_open(void) { return s_progress.open; }
bool mw_ui_page_is_active(void) { return s_active_page != NULL; }

// ---------------------------------------------------------------------------
// "Please wait" (0.3.2): put up by the UI task by itself when the crypto task
// has been working for a while with nothing on the screen - between two
// dialogs, or after a progress page closed - and taken down before the next
// job of the crypto task runs (lvgl_port.cpp). Nothing waits on it.
// ---------------------------------------------------------------------------
static mw_page_t s_busy_page;
static bool      s_busy_open;
static lv_obj_t* s_busy_mem;

static void busy_del_cb(lv_event_t* e) {
    MW_UNUSED(e);
    s_busy_open = false;
    s_busy_mem  = NULL;
    s_busy_page.scr = NULL;
}

// Once a second, with the status bar; the progress page also repaints its
// numbers with every step.
static void work_pages_mem_paint(void) {
    if (s_progress.open) progress_mem_paint(&s_progress);
    if (s_busy_open)     page_mem_paint(&s_busy_page, s_busy_mem, true);
}

void mw_ui_busy_show_job(void) {
    if (s_busy_open || s_progress.open) return;
    const mw_metrics_t* m = mw_metrics();
    mw_ui_overlay_create(&s_busy_page, TX(XSTR_BUSY));
    lv_obj_add_event_cb(s_busy_page.scr, busy_del_cb, LV_EVENT_DELETE, NULL);
    s_busy_mem = page_mem_create(&s_busy_page);
    page_mem_paint(&s_busy_page, s_busy_mem, true);
    lv_obj_t* area = lv_obj_create(s_busy_page.body);
    lv_obj_remove_style_all(area);
    lv_obj_set_width(area, lv_pct(100));
    lv_obj_set_flex_grow(area, 1);
    MW_OBJ_CLEAR_FLAG(area, LV_OBJ_FLAG_SCROLLABLE);
#if LVGL_VERSION_MAJOR >= 9 && LV_USE_SPINNER
    lv_obj_update_layout(s_busy_page.scr);
    lv_coord_t side = lv_obj_get_content_height(area);
    const lv_coord_t wide = lv_obj_get_content_width(area);
    if (wide < side) side = wide;
    side = (lv_coord_t)(side / 2);
    if (side >= 16) {
        lv_obj_t* sp = lv_spinner_create(area);
        lv_spinner_set_anim_params(sp, 1000, 60);
        lv_obj_set_size(sp, side, side);
        lv_obj_center(sp);
        if (!m->mono) lv_obj_set_style_arc_color(sp, mw_palette()->accent, LV_PART_INDICATOR);
    }
#endif
    MW_UNUSED(m);
    s_busy_open = true;
}

void mw_ui_busy_hide_job(void) {
    if (!s_busy_open) return;
    mw_ui_page_destroy(&s_busy_page);
    s_busy_open = false;
}

void mw_ui_progress_cancellable(bool on) {
    s_progress.cancellable = on;
    s_progress.cancelled   = false;
}

bool mw_ui_progress_cancelled(void) {
    return s_progress.cancelled;
}

// ---------------- chooser --------------------------------------------------
typedef struct {
    const char*        title;
    const char* const* items;
    int                count;
    int                initial;
    mw_page_t          page;
    bool               done;
} choose_ctx_t;

static choose_ctx_t s_choose;

static void choose_finish(int32_t r) {
    if (s_choose.done) return;
    s_choose.done = true;
    mw_ui_page_destroy(&s_choose.page);
    mw_ui_modal_done(r);
}
static void choose_item_cb(lv_event_t* e) {
    const int idx = (int)(intptr_t)lv_event_get_user_data(e);
    mw_ui_focus_remember(MW_FOCUS_CHOOSE, idx);
    choose_finish(idx);
}
static void choose_cancel_cb(lv_event_t* e) { MW_UNUSED(e); choose_finish(-1); }
static void choose_escape(void* user)       { MW_UNUSED(user); choose_finish(-1); }
static void choose_cancel_now(void)          { choose_finish(-1); }

static void choose_build(void* arg) {
    choose_ctx_t* c = (choose_ctx_t*)arg;
    c->done = false;
    mw_ui_overlay_create(&c->page, c->title);
    mw_ui_page_set_escape(&c->page, choose_escape, c);
    mw_ui_modal_set_cancel(choose_cancel_now);

    lv_obj_t* list = mw_ui_list(c->page.body);
    lv_obj_t* focus_row = NULL;
    // The current value when the caller gives one, else the last pick.
    const int focus_target = (c->initial >= 0 && c->initial < c->count)
                                 ? c->initial : mw_ui_focus_restore(MW_FOCUS_CHOOSE);

    for (int i = 0; i < c->count; i++) {
        lv_obj_t* row = mw_ui_list_row(list, NULL, c->items[i], choose_item_cb,
                                       (void*)(intptr_t)i);
        mw_ui_focus_add(&c->page, row);
        if (row && i == focus_target) focus_row = row;
    }

    // 0.3.50, slim: no [Cancel] row - BACK cancels, and the list gets a row.
    // 0.3.53: kept when there is no BACK key (2 / 3 buttons).
    lv_obj_t* f = (mw_metrics()->slim && mw_ui_has_back_key()) ? NULL
                                                              : mw_ui_page_footer(&c->page);
    if (f) {
        lv_obj_t* b = mw_ui_button(f, T(STR_CANCEL), choose_cancel_cb, c);
        lv_obj_set_flex_grow(b, 1);
        mw_ui_focus_add(&c->page, b);
    }

    if (focus_row)      mw_ui_focus_show(focus_row);
    else if (c->count)  lv_group_focus_obj(lv_obj_get_child(list, 0));
}

int mw_ui_choose(const char* title, const char* const* items, int count,
                 int initial) {
    if (!items || count <= 0) return -1;
    s_choose.title   = title ? title : "";
    s_choose.items   = items;
    s_choose.count   = count;
    s_choose.initial = initial;
    s_choose.done    = false;
    return (int)mw_ui_modal_call(choose_build, &s_choose);
}

// ---------------- full text viewer (TZ 12.3 full address) ------------------
typedef struct {
    const char* title;
    const char* text;
    mw_page_t   page;
    lv_obj_t*   box;
    bool        done;
} textview_ctx_t;

static textview_ctx_t s_textview;
static lv_obj_t* textview_box_of(void* user) {
    return user ? ((textview_ctx_t*)user)->box : NULL;
}

static void textview_close(void) {
    if (s_textview.done) return;
    s_textview.done = true;
    mw_ui_page_destroy(&s_textview.page);
    mw_ui_modal_done(0);
}
static void textview_cb(lv_event_t* e)     { MW_UNUSED(e); textview_close(); }
static void textview_escape(void* user)    { MW_UNUSED(user); textview_close(); }
static void textview_cancel_now(void)       { textview_close(); }

// 0.3.5: buttons scroll the text (the Close button has the focus): up/down a
// few lines, left/right a page.
static void textview_key_cb(lv_event_t* e) {
    textview_ctx_t* c = (textview_ctx_t*)lv_event_get_user_data(e);
    if (!c || !c->box) return;
    const uint32_t k = lv_event_get_key(e);
    const int32_t line = 3 * lv_font_get_line_height(mw_metrics()->font_mono);
    const int32_t page = lv_obj_get_content_height(c->box) * 4 / 5;
    int32_t dy = 0;
    if (k == LV_KEY_UP || k == LV_KEY_PREV)   dy = line;
    if (k == LV_KEY_DOWN || k == LV_KEY_NEXT) dy = -line;
    if (k == LV_KEY_LEFT)  dy = page;
    if (k == LV_KEY_RIGHT) dy = -page;
    if (!dy) return;
    // Not past either end.
    if (dy > 0 && lv_obj_get_scroll_top(c->box) <= 0) return;
    if (dy < 0 && lv_obj_get_scroll_bottom(c->box) <= 0) return;
    lv_obj_scroll_by_bounded(c->box, 0, dy, LV_ANIM_ON);
    lv_event_stop_processing(e);
}

static void textview_build(void* arg) {
    textview_ctx_t* c = (textview_ctx_t*)arg;
    c->done = false;
    mw_ui_overlay_create(&c->page, c->title);
    mw_ui_page_set_escape(&c->page, textview_escape, c);
    mw_ui_modal_set_cancel(textview_cancel_now);

    lv_obj_t* box = lv_obj_create(c->page.body);
    lv_obj_remove_style_all(box);
    lv_obj_add_style(box, mw_style_card(), LV_PART_MAIN);
    lv_obj_set_width(box, lv_pct(100));
    lv_obj_set_flex_grow(box, 1);
    lv_obj_set_style_max_height(box, lv_pct(100), LV_PART_MAIN);
    lv_obj_add_flag(box, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_dir(box, LV_DIR_VER);
    scrollbar_style(box);
    // 0.3.5: clickable, or a finger on the text found nothing to drag and the
    // long lists (signed transactions) did not scroll.
    lv_obj_add_flag(box, LV_OBJ_FLAG_CLICKABLE);
    MW_OBJ_CLEAR_FLAG(box, LV_OBJ_FLAG_CLICK_FOCUSABLE);
    c->box = box;

    lv_obj_t* l = mw_ui_label(box, c->text, mw_style_mono());
    lv_obj_add_flag(l, LV_OBJ_FLAG_EVENT_BUBBLE);

    lv_obj_t* f = mw_ui_page_footer(&c->page);
    if (!f) return;
    lv_obj_t* b = mw_ui_button(f, TX(XSTR_CLOSE), textview_cb, c);
    lv_obj_set_flex_grow(b, 1);
    lv_obj_add_event_cb(b, textview_key_cb, LV_EVENT_KEY, c);   // before the page's
    mw_ui_focus_add(&c->page, b);
    lv_group_focus_obj(b);
}

void mw_ui_text_view(const char* title, const char* text) {
    s_textview.title = title ? title : "";
    s_textview.text  = text  ? text  : "";
    s_textview.box   = NULL;
    s_textview.done  = false;
    (void)mw_ui_modal_call(textview_build, &s_textview);
}