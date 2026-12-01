// ---------------------------------------------------------------------------
//  The device's own logo (0.3.21, wallet/dev_logo.h): Settings > Logo > own
//  logo from the SD card / remove it, and the picture shown right after a
//  login, so the owner sees at once that this is their device.
//
//      ┌──────────────────────────────┐
//      │  Logo of this device         │
//      │                              │
//      │          [ picture ]         │
//      │                              │
//      │  Only your device shows it.  │
//      │            [ OK ]            │
//      └──────────────────────────────┘
//
//  One per device (owner, 2026-12-01: one per account would cost too much
//  storage). The flows run on the crypto task; the page on the LVGL task.
// ---------------------------------------------------------------------------
#include "screen_common.h"
#include "logo_select.h"
#include "../hal/log.h"
#include "../hal/display_drivers.h"   // mw_sd_* of the file screens
#include "../wallet/dev_logo.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if MW_LOGO_HAS_CUSTOM && LVGL_VERSION_MAJOR >= 9

// How long the picture stays after a login without a tap.
#define MW_LOGO_GREET_MS 4000u
// BMP files listed at most, of the card root's files read.
#define MW_LOGO_BMP_MAX 32
#define MW_LOGO_SD_SCAN 64

// ---- the page ----------------------------------------------------------------
typedef struct {
    mw_page_t      page;
    const char*    title;
    const char*    note;
    const char*    ok;
    const char*    cancel;       // NULL: only OK
    uint32_t       timeout_ms;   // 0: wait for the user
    lv_image_dsc_t dsc;
    lv_timer_t*    timer;
    bool           done;
} pic_ctx_t;

static pic_ctx_t s_pic;

static void pic_finish(int32_t r) {
    if (s_pic.done) return;
    s_pic.done = true;
    if (s_pic.timer) {
        lv_timer_delete(s_pic.timer);
        s_pic.timer = NULL;
    }
    mw_ui_page_destroy(&s_pic.page);
    mw_ui_modal_done(r);
}
static void pic_ok_cb(lv_event_t* e)     { MW_UNUSED(e); pic_finish(1); }
static void pic_cancel_cb(lv_event_t* e) { MW_UNUSED(e); pic_finish(0); }
static void pic_escape(void* user)       { MW_UNUSED(user); pic_finish(s_pic.cancel ? 0 : 1); }
static void pic_cancel_now(void)         { pic_finish(0); }
static void pic_timer_cb(lv_timer_t* t)  { MW_UNUSED(t); pic_finish(1); }

static void pic_build(void* arg) {
    pic_ctx_t* c = (pic_ctx_t*)arg;
    const mw_metrics_t* m = mw_metrics();
    c->done = false;
    mw_ui_page_create(&c->page, c->title, false);
    mw_ui_page_set_escape(&c->page, pic_escape, c);
    mw_ui_modal_set_cancel(pic_cancel_now);

    lv_obj_t* area = lv_obj_create(c->page.body);
    lv_obj_remove_style_all(area);
    lv_obj_set_width(area, lv_pct(100));
    lv_obj_set_flex_grow(area, 1);
    MW_OBJ_CLEAR_FLAG(area, LV_OBJ_FLAG_SCROLLABLE);

    if (c->note && c->note[0]) {
        lv_obj_t* l = mw_ui_label(c->page.body, c->note, mw_style_dim());
        lv_obj_set_width(l, lv_pct(100));
        lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, LV_PART_MAIN);
    }

    lv_obj_t* f = mw_ui_page_footer(&c->page);
    lv_obj_t* ok = NULL;
    if (f) {
        if (c->cancel) {
            lv_obj_t* b = mw_ui_button(f, c->cancel, pic_cancel_cb, NULL);
            lv_obj_set_flex_grow(b, 1);
            mw_ui_focus_add(&c->page, b);
        }
        ok = mw_ui_button(f, c->ok, pic_ok_cb, NULL);
        lv_obj_set_flex_grow(ok, 1);
        mw_ui_focus_add(&c->page, ok);
        lv_group_focus_obj(ok);
    }

    // The picture as large as the room allows, either way.
    lv_obj_update_layout(c->page.scr);
    lv_coord_t room = lv_obj_get_content_height(area);
    const lv_coord_t wide = lv_obj_get_content_width(area);
    if (wide < room) room = wide;
    room = (lv_coord_t)(room - 2 * m->gap);
    if (c->dsc.data && room > 16) {
        lv_obj_t* img = lv_image_create(area);
        lv_image_set_src(img, &c->dsc);
        const lv_coord_t big = (lv_coord_t)(c->dsc.header.w > c->dsc.header.h
                                            ? c->dsc.header.w : c->dsc.header.h);
        if (big != room) lv_image_set_scale(img, (uint32_t)(256 * room / big));
        lv_obj_center(img);
    }

    c->timer = c->timeout_ms ? lv_timer_create(pic_timer_cb, c->timeout_ms, NULL) : NULL;
}

// Shows w x h RGB565A8 pixels; true for OK (or the timeout).
static bool pic_show(const uint8_t* px, int w, int h, const char* title, const char* note,
                     const char* ok, const char* cancel, uint32_t timeout_ms) {
    memset(&s_pic, 0, sizeof s_pic);
    s_pic.title = title;
    s_pic.note = note;
    s_pic.ok = ok;
    s_pic.cancel = cancel;
    s_pic.timeout_ms = timeout_ms;
    s_pic.dsc.header.magic  = LV_IMAGE_HEADER_MAGIC;
    s_pic.dsc.header.cf     = LV_COLOR_FORMAT_RGB565A8;
    s_pic.dsc.header.w      = (uint32_t)w;
    s_pic.dsc.header.h      = (uint32_t)h;
    s_pic.dsc.header.stride = (uint32_t)(w * 2);
    s_pic.dsc.data_size     = (uint32_t)((size_t)w * (size_t)h * 3u);
    s_pic.dsc.data          = px;
    const bool r = mw_ui_modal_call(pic_build, &s_pic) == 1;
    memset(&s_pic.dsc, 0, sizeof s_pic.dsc);
    return r;
}

// ---- after a login -------------------------------------------------------------
void mw_ui_logo_greet(void) {
    mw_ui_logo_custom_reload();
    int w = 0, h = 0;
    uint8_t* px = mw_ui_logo_custom_pixels(&w, &h);
    if (!px) return;                 // none, or no memory for it now: no picture
    pic_show(px, w, h, TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_GREET), TX(XSTR_OK), NULL,
             MW_LOGO_GREET_MS);
    mw_ui_logo_psram_free(px);
}

// ---- from the SD card ------------------------------------------------------------
static mw_err_t sd_rd(void* ctx, uint8_t* buf, size_t len) {
    MW_UNUSED(ctx);
    while (len) {
        size_t got = 0;
        const mw_err_t e = mw_sd_stream_read(buf, len, &got);
        if (e != MW_OK) return e;
        if (!got) return MW_ERR_IO;
        buf += got;
        len -= got;
    }
    return MW_OK;
}

static bool is_bmp(const char* name) {
    const size_t n = strlen(name);
    if (n < 5) return false;
    const char* x = name + n - 4;
    return x[0] == '.' && (x[1] == 'b' || x[1] == 'B') && (x[2] == 'm' || x[2] == 'M') &&
           (x[3] == 'p' || x[3] == 'P');
}

// Decodes `name` at `side` px into px (side*side*3 bytes).
static mw_err_t bmp_read(const char* name, int side, uint8_t* px, int* w, int* h, bool* al) {
    uint32_t size = 0;
    mw_err_t e = mw_sd_stream_open(name, &size);
    if (e != MW_OK) return e;
    e = mw_bmp_fit(sd_rd, NULL, side, px, w, h, al);
    mw_sd_stream_close();
    return e;
}

static const char* bmp_error(mw_err_t e) {
    switch (e) {
    case MW_ERR_MAGIC:
    case MW_ERR_FORMAT:        return TX(XSTR_OWNLOGO_NOT_BMP);
    case MW_ERR_NOT_SUPPORTED: return TX(XSTR_OWNLOGO_KIND);
    case MW_ERR_RANGE:         return TX(XSTR_OWNLOGO_SIZE);
    case MW_ERR_MEMORY:        return TX(XSTR_OWNLOGO_NO_MEM);
    default:                   return T(STR_ERR_GENERIC);
    }
}

static void from_sd(void) {
    if (mw_sd_ensure() != MW_OK) {
        mw_sd_release();
        mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
        return;
    }
    mw_sd_entry_t* all = (mw_sd_entry_t*)calloc(MW_LOGO_SD_SCAN, sizeof(mw_sd_entry_t));
    if (!all) {
        mw_sd_release();
        mw_ui_message(TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_NO_MEM));
        return;
    }
    int found = 0, n = 0;
    if (mw_sd_list_files("/", all, MW_LOGO_SD_SCAN, &found) != MW_OK) found = 0;
    for (int i = 0; i < found && i < MW_LOGO_SD_SCAN; i++) {
        if (!is_bmp(all[i].name) || all[i].size < 26) continue;
        if (n != i) all[n] = all[i];
        if (++n == MW_LOGO_BMP_MAX) break;
    }
    if (n == 0) {
        free(all);
        mw_sd_release();
        mw_ui_message(TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_NO_FILES));
        return;
    }
    const char* items[MW_LOGO_BMP_MAX];
    for (int i = 0; i < n; i++) items[i] = all[i].name;
    const int pick = mw_ui_choose(TX(XSTR_OWNLOGO_PICK), items, n, 0);
    char name[MW_SD_ENTRY_NAME];
    if (pick >= 0) snprintf(name, sizeof name, "%s", all[pick].name);
    free(all);
    if (pick < 0) { mw_sd_release(); return; }

    const size_t room = mw_devlogo_room();
    if (!room) {
        mw_sd_release();
        mw_ui_message(TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_NO_ROOM));
        return;
    }
    // The panel's logo size; smaller while the file would not fit.
    int side = MW_LOGO_CUSTOM_PX;
    uint8_t* px = (uint8_t*)mw_ui_logo_psram((size_t)side * (size_t)side * 3u);
    if (!px) {
        mw_sd_release();
        mw_ui_message(TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_NO_MEM));
        return;
    }
    mw_ui_progress(TX(XSTR_OWNLOGO_TITLE), 0, TX(XSTR_PROCESSING));
    int w = 0, h = 0;
    bool al = false;
    mw_err_t e = bmp_read(name, side, px, &w, &h, &al);
    mw_ui_progress_close();
    if (e != MW_OK) {
        mw_sd_release();
        mw_ui_logo_psram_free(px);
        MW_LOGE("ui", "own logo: %s not read (%d)", name, (int)e);
        mw_ui_message(TX(XSTR_OWNLOGO_TITLE), bmp_error(e));
        return;
    }
    // As it will look after a login; nothing is written before Keep.
    if (!pic_show(px, w, h, TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_KEEP_Q),
                  TX(XSTR_OWNLOGO_KEEP), T(STR_CANCEL), 0)) {
        mw_sd_release();
        mw_ui_logo_psram_free(px);
        return;
    }
    mw_ui_progress(TX(XSTR_OWNLOGO_TITLE), 500, TX(XSTR_SAVING));
    for (;;) {
        e = mw_devlogo_save(px, w, h, al, room);
        if (e != MW_ERR_RANGE) break;
        // Too large for the room: the same picture smaller.
        side = side * 3 / 4;
        if (side < MW_DEVLOGO_MIN_SIDE) break;
        const mw_err_t r = bmp_read(name, side, px, &w, &h, &al);
        if (r != MW_OK) { e = r; break; }
    }
    mw_ui_progress_close();
    mw_sd_release();
    mw_ui_logo_psram_free(px);
    mw_ui_logo_custom_reload();
    if (e != MW_OK) {
        MW_LOGE("ui", "own logo from %s not saved (%d)", name, (int)e);
        const char* why = e == MW_ERR_RANGE           ? TX(XSTR_OWNLOGO_NO_ROOM)
                        : e == MW_ERR_NOT_SUPPORTED   ? TX(XSTR_OWNLOGO_NO_KEY)
                        : e == MW_ERR_MEMORY          ? TX(XSTR_OWNLOGO_NO_MEM)
                                                      : TX(XSTR_OWNLOGO_FAIL);
        mw_ui_message(TX(XSTR_OWNLOGO_TITLE), why);
    }
}

void mw_ui_logo_custom_menu(void) {
    for (;;) {
        const bool have = mw_devlogo_present();
        const char* items[3];
        int n = 0;
        items[n++] = TX(XSTR_OWNLOGO_FROM_SD);
        const int show = have ? n : -1;
        if (have) items[n++] = TX(XSTR_OWNLOGO_SHOW);
        const int drop = have ? n : -1;
        if (have) items[n++] = TX(XSTR_OWNLOGO_REMOVE);
        const int i = mw_ui_choose(TX(XSTR_OWNLOGO_TITLE), items, n, 0);
        if (i < 0) return;
        if (i == 0) {
            from_sd();
        } else if (i == show) {
            mw_ui_logo_custom_reload();
            int w = 0, h = 0;
            uint8_t* px = mw_ui_logo_custom_pixels(&w, &h);
            if (!px) {
                mw_ui_message(TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_NO_MEM));
                continue;
            }
            pic_show(px, w, h, TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_GREET), TX(XSTR_OK),
                     NULL, 0);
            mw_ui_logo_psram_free(px);
        } else if (i == drop) {
            if (!mw_ui_confirm(TX(XSTR_OWNLOGO_TITLE), TX(XSTR_OWNLOGO_REMOVE_Q),
                               TX(XSTR_OWNLOGO_REMOVE), T(STR_CANCEL)))
                continue;
            const mw_err_t e = mw_devlogo_remove();
            mw_ui_logo_custom_reload();
            if (e != MW_OK) mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_OWNLOGO_FAIL));
        }
    }
}

#else   // no own logo on this board (monochrome panel, no PSRAM)

void mw_ui_logo_greet(void) {}
void mw_ui_logo_custom_menu(void) {}

#endif
