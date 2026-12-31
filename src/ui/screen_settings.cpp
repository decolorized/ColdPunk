// ---------------------------------------------------------------------------
//  Settings (TZ 4.2 "Экран настроек", task2 items 1, 3, 4, 6).
//
//      ┌──────────────────────────────┐
//      │                 SD USB  85%  │
//      │ Настройки                    │
//      │ ┌──────────────────────────┐ │
//      │ │ Тип клавиатуры  Полная   │ │
//      │ │ Раскладка       QWERTY   │ │
//      │ │ Яркость         80%      │ │
//      │ │ Автоблокировка  5 мин    │ │
//      │ │ Проверка сенсора         │ │  (калибровка: только XPT2046)
//      │ │ Форматировать SD         │ │
//      │ │ Язык            Русский  │ │
//      │ │ Сеть            Mainnet  │ │
//      │ │ Отладочный лог  Выкл     │ │
//      │ │ Сменить пароль устройства│ │
//      │ │ Об устройстве            │ │
//      │ │ Сброс устройства         │ │
//      │ └──────────────────────────┘ │
//      │        [← Назад]             │
//      └──────────────────────────────┘
//
//  Every change goes through mw_ui_settings_store(), i.e. mw_settings_save(),
//  so nothing is kept only in RAM. The screen is a loop of single modals -
//  pick a row, handle it, rebuild - which keeps modals from nesting and keeps
//  at most two LVGL screens alive.
//
//  Destructive rows (format, reset) and the eFuse burn go through
//  mw_ui_confirm_code(): the user types a number shown on screen.
//
//  Touch: a capacitive panel has a fixed map and gets a "Touch test" page
//  (crosses, a dot under the reported point, raw -> logical readout); only a
//  resistive XPT2046 gets "Touch calibration".
//
//  Focus memory: the row the user picked is stored in MW_FOCUS_SETTINGS and
//  restored the next time settings_build() runs. s_set_actions[] maps the row
//  index back to the SET_* action, because the list of rows is dynamic.
// ---------------------------------------------------------------------------
#include "../hal/psram_static.h"
#include "../hal/secure_mem.h"
#include "../config/build_info.h"
#include "screen_common.h"
#include "logo_select.h"
#include "../wallet/file_store.h"
#include "../hal/log.h"
#include "../config/app_config.h"
#include "../transfer/transfer.h"
#include "../wallet/device_auth.h"
#include "../wallet/wallet_store.h"
#include "../wallet/ki_cache.h"
#include "../wallet/secure_storage.h"
#include "../wallet/flash_layout.h"
#include "../wallet/fw_update.h"
#include "../wallet/dev_backup.h"
#include "../wallet/ext_pack.h"
#include "../wallet/efuse_counter.h"
#include "../wallet/pairs.h"
#include "../wallet/session.h"
#include "../crypto/random.h"
#include "../crypto/memzero.h"
#include "../hal/touch_map.h"
#include "../hal/display_drivers.h"
#include "../hal/audio.h"
#include "../hal/ble.h"
#include "../hal/mem_guard.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    SET_BACK = 0, SET_KB, SET_LAYOUT, SET_BRIGHT, SET_AUTOLOCK, SET_CALIB,
    SET_FORMAT, SET_LANG, SET_NET, SET_DEBUG, SET_PASSWORD, SET_ABOUT,
    SET_EFUSE, SET_RESET, SET_TOUCH_TEST, SET_USER_ADD, SET_USER_DELETE, SET_ACCOUNT,
    SET_BALANCE, SET_LOCK_FLASH, SET_BOOT_ONLY, SET_GAME, SET_FW_CHECK, SET_PT_UPDATE,
    SET_SPACE, SET_FW_SD, SET_ROTATE, SET_LOGO,
    SET_WIPE_PW,                                       // 0.3.22
    SET_WIPE_LIMIT,                                    // 0.3.22
    SET_BACKUP,                                        // 0.3.27
    SET_EFC,                                           // 0.3.28
    SET_AUDIO_VOL,                                     // 0.3.38
    SET_BLE_PWR,                                       // 0.3.39
    SET_BLE_NAME,                                      // 0.3.39
    SET_PAIRS,                                         // 0.3.41
    SET_EXT                                            // 0.3.58
};

// 0.3.20: the logos of the progress page, in the order Settings lists them.
// 0.3.25: + the punk.
#define MW_LOGO_PICKS 4
static const int s_logo_picks[MW_LOGO_PICKS] = { MW_LOGO_PICK_STICKER, MW_LOGO_PICK_HEART,
                                                 MW_LOGO_PICK_COIN, MW_LOGO_PICK_PUNK };
static const char* logo_name(int pick) {
    switch (pick) {
    case MW_LOGO_PICK_STICKER: return TX(XSTR_LOGO_STICKER);
    case MW_LOGO_PICK_HEART:   return TX(XSTR_LOGO_HEART);
    case MW_LOGO_PICK_COIN:    return TX(XSTR_LOGO_COIN);
    case MW_LOGO_PICK_PUNK:    return TX(XSTR_LOGO_PUNK);
    default:                   return TX(XSTR_NO);
    }
}

// The logged-in account's name, read on the crypto task before each build.
static char s_account[MW_ACCOUNT_NAME_LEN];
// The account's balance tracking (v0.3) and whether flashing is locked,
// read on the crypto task too.
static bool s_balance_on;
static bool s_flash_locked;
static bool s_boot_only;
// 2026-11: the old single-slot partition table can be updated here.
static bool s_pt_update;
// 0.3.28: the eFuse counter's state, read on the crypto task (the first
// read scans the bootloader).
static mw_efc_state_t s_efc_state;
static unsigned       s_efc_why;
static int            s_efc_left;

typedef struct {
    mw_page_t     page;
    mw_settings_t s;
} set_ctx_t;

static set_ctx_t s_set;

// 0.3.21: Settings open on a list of groups; a group shows its own rows.
// An action not listed in set_group_of() lands in "System", so a row added
// later is never lost.
enum { SETG_SCREEN = 0, SETG_INPUT, SETG_SECURITY, SETG_ACCOUNT, SETG_FIRMWARE,
       SETG_SYSTEM, SETG_COUNT };
#define SET_GROUP_BASE 100            // row action of group g: SET_GROUP_BASE + g
static int s_group = -1;              // -1: the list of groups
static int s_group_focus = 0;         // row of the group last opened

static int set_group_of(int action) {
    switch (action) {
    case SET_BRIGHT: case SET_ROTATE: case SET_LOGO: case SET_CALIB: case SET_TOUCH_TEST:
        return SETG_SCREEN;
    case SET_KB: case SET_LAYOUT: case SET_LANG:
        return SETG_INPUT;
    case SET_PASSWORD: case SET_WIPE_PW: case SET_WIPE_LIMIT: case SET_EFC: case SET_AUTOLOCK: case SET_GAME: case SET_EFUSE:
    case SET_BOOT_ONLY: case SET_LOCK_FLASH:
        return SETG_SECURITY;
    case SET_ACCOUNT: case SET_USER_ADD: case SET_USER_DELETE: case SET_BALANCE:
    case SET_SPACE:
        return SETG_ACCOUNT;
    case SET_ABOUT: case SET_FW_CHECK: case SET_FW_SD: case SET_PT_UPDATE: case SET_BACKUP:
        return SETG_FIRMWARE;
    default:
        return SETG_SYSTEM;
    }
}

static const char* set_group_name(int g) {
    switch (g) {
    case SETG_SCREEN:   return TX(XSTR_SETG_SCREEN);
    case SETG_INPUT:    return TX(XSTR_SETG_INPUT);
    case SETG_SECURITY: return TX(XSTR_SETG_SECURITY);
    case SETG_ACCOUNT:  return TX(XSTR_SETG_ACCOUNT);
    case SETG_FIRMWARE: return TX(XSTR_SETG_FIRMWARE);
    default:            return TX(XSTR_SETG_SYSTEM);
    }
}

// Row index -> SET_* action. Filled by settings_build() on every rebuild.
#define SET_MAX_ROWS 28
static int s_set_actions[SET_MAX_ROWS];
static int s_set_count = 0;

static const char* net_name(mw_network_t n) {
    switch (n) {
    case MW_NET_TESTNET:  return TX(XSTR_NET_TEST);
    case MW_NET_STAGENET: return TX(XSTR_NET_STAGE);
    case MW_NET_MAINNET:
    default:              return TX(XSTR_NET_MAIN);
    }
}

// ---------------------------------------------------------------------------
static void set_row_cb(lv_event_t* e) {
    const int idx = (int)(intptr_t)lv_event_get_user_data(e);
    if (idx < 0 || idx >= s_set_count) return;
    // Remember the ROW INDEX, not the SET_* action: the two do not match, and
    // the row list is dynamic (some rows exist only on some boards).
    mw_ui_focus_remember(MW_FOCUS_SETTINGS, idx);
    const int action = s_set_actions[idx];
    MW_LOGD("settings", "row_cb idx=%d action=%d", idx, action);
    mw_ui_page_destroy(&s_set.page);
    mw_ui_modal_done(action);
}

static void set_back_cb(lv_event_t* e) {
    MW_UNUSED(e);
    mw_ui_page_destroy(&s_set.page);
    mw_ui_modal_done(SET_BACK);
}

static void set_escape(void* user) {
    MW_UNUSED(user);
    mw_ui_page_destroy(&s_set.page);
    mw_ui_modal_done(SET_BACK);
}

static void settings_build(void* arg) {
    set_ctx_t* c = (set_ctx_t*)arg;
    char buf[32];

    mw_ui_page_create(&c->page, s_group < 0 ? T(STR_MAIN_SETTINGS) : set_group_name(s_group),
                      true);
    mw_ui_page_set_escape(&c->page, set_escape, c);

    lv_obj_t* list = mw_ui_list(c->page.body);
    const int focus_target = mw_ui_focus_restore(MW_FOCUS_SETTINGS);
    lv_obj_t* focus_row = NULL;

    s_set_count = 0;

    auto add_row = [&](const char* icon, const char* key, const char* value, int action) {
        if (s_set_count >= SET_MAX_ROWS) return;
        char line[80];
        if (value && value[0]) snprintf(line, sizeof(line), "%s: %s", key, value);
        else                   snprintf(line, sizeof(line), "%s", key);
        const int idx = s_set_count;
        s_set_actions[idx] = action;
        lv_obj_t* row = mw_ui_list_row(list, icon, line, set_row_cb,
                                       (void*)(intptr_t)idx);
        mw_ui_focus_add(&c->page, row);
        if (idx == focus_target) focus_row = row;
        s_set_count++;
    };
    // The rows below go only into their own group's page.
    auto add = [&](const char* icon, const char* key, const char* value, int action) {
        if (s_group >= 0 && set_group_of(action) == s_group) add_row(icon, key, value, action);
    };
    if (s_group < 0) {
        static const char* const icons[SETG_COUNT] = {
            LV_SYMBOL_EYE_OPEN, LV_SYMBOL_KEYBOARD, LV_SYMBOL_CHARGE,
            LV_SYMBOL_HOME, LV_SYMBOL_DOWNLOAD, LV_SYMBOL_SETTINGS };
        for (int g = 0; g < SETG_COUNT; g++)
            add_row(icons[g], set_group_name(g), NULL, SET_GROUP_BASE + g);
    }

    add(LV_SYMBOL_KEYBOARD, T(STR_SETTINGS_KEYBOARD),
        (c->s.keyboard == KEYBOARD_SCROLL) ? TX(XSTR_KB_SCROLL) : TX(XSTR_KB_FULL),
        SET_KB);

    // 0.3.6: the layout applies to both keyboards (the scroll strip too), so
    // boards without touch get the choice as well.
    add(LV_SYMBOL_KEYBOARD, TX(XSTR_KB_LAYOUT),
        (c->s.kb_layout == KB_LAYOUT_ABC) ? TX(XSTR_KB_ABC) : TX(XSTR_KB_QWERTY),
        SET_LAYOUT);

    snprintf(buf, sizeof(buf), "%d%%", (int)c->s.brightness);
    add(LV_SYMBOL_EYE_OPEN, T(STR_SETTINGS_BRIGHTNESS), buf, SET_BRIGHT);

    if (c->s.autolock_min == 0) snprintf(buf, sizeof(buf), "%s", TX(XSTR_NO));
    else snprintf(buf, sizeof(buf), TX(XSTR_MINUTES), (int)c->s.autolock_min);
    add(LV_SYMBOL_POWER,    T(STR_SETTINGS_AUTOLOCK),   buf, SET_AUTOLOCK);

    // 0.3.11: screen rotation (not on the 128x64 OLEDs).
    if (mw_ui_rotation_supported()) {
        snprintf(buf, sizeof(buf), TX(XSTR_ROT_DEG), 90 * (int)(c->s.rotation & 3));
        add(LV_SYMBOL_REFRESH, TX(XSTR_ROTATION), buf, SET_ROTATE);
    }

    // 0.3.20: the progress page's logo, when the build carries more than one;
    // 0.3.21: or the device's own logo is possible (logo_custom.cpp).
    {
        int avail = 0;
        for (int i = 0; i < MW_LOGO_PICKS; i++) avail += mw_ui_logo_available(s_logo_picks[i]) ? 1 : 0;
        if (avail > 1 || MW_LOGO_HAS_CUSTOM) {
            const int cur = (c->s.logo != MW_LOGO_PICK_DEFAULT &&
                             mw_ui_logo_available(c->s.logo)) ? (int)c->s.logo
                                                              : mw_ui_logo_pick();
            add(LV_SYMBOL_IMAGE, TX(XSTR_LOGO),
                mw_ui_logo_custom_set() ? TX(XSTR_LOGO_OWN) : logo_name(cur), SET_LOGO);
        }
    }

    if (mw_hal_caps()->has_touch) {
        if (mw_touch_needs_calibration())
            add(LV_SYMBOL_EDIT, T(STR_SETTINGS_CALIBRATE), NULL, SET_CALIB);
        else
            add(LV_SYMBOL_EDIT, TX(XSTR_TOUCH_TEST), NULL, SET_TOUCH_TEST);
    }
    if (mw_hal_caps()->has_sd) {
        add(LV_SYMBOL_SD_CARD, T(STR_SETTINGS_FORMAT_SD), NULL, SET_FORMAT);
    }

    add(LV_SYMBOL_BELL,     TX(XSTR_SETTINGS_LANG),
        (mw_i18n_get() == MW_LANG_EN) ? TX(XSTR_LANG_EN) : TX(XSTR_LANG_RU),
        SET_LANG);

    add(LV_SYMBOL_SHUFFLE,  TX(XSTR_SETTINGS_NETWORK),
        net_name(c->s.network), SET_NET);

    // 0.3.38: upper limit of the speaker in the sound exchange (§8.3).
    if (mw_hal_caps()->has_audio && mw_audio_available()) {
        snprintf(buf, sizeof(buf), "%u%%", mw_audio_vol_pct(c->s.audio_vol));
        add(LV_SYMBOL_AUDIO, TX(XSTR_AU_MAX_VOL), buf, SET_AUDIO_VOL);
    }
    // 0.3.39: Bluetooth power and name mode (ble_link.md §14.4), only in a
    // build with the BLE link. Applied at the next start of the radio.
    if (mw_ble_available()) {
        const unsigned p = mw_ble_power_of(c->s.ble_opts);
        add(LV_SYMBOL_BLUETOOTH, TX(XSTR_BLE_PWR),
            p == MW_BLE_PWR_LOW ? TX(XSTR_BLE_PWR_LOW)
                                : p == MW_BLE_PWR_HIGH ? TX(XSTR_BLE_PWR_HIGH) : TX(XSTR_BLE_PWR_NORMAL),
            SET_BLE_PWR);
        add(LV_SYMBOL_BLUETOOTH, TX(XSTR_BLE_NAME),
            mw_ble_no_id(c->s.ble_opts) ? TX(XSTR_BLE_NAME_NOID) : TX(XSTR_BLE_NAME_ID), SET_BLE_NAME);
    }
    // 0.3.41: PCs remembered by the wireless links (no code for them).
    if (mw_ble_available() || (mw_hal_caps()->has_audio && mw_audio_available()))
        add(LV_SYMBOL_LIST, TX(XSTR_PAIRS_TITLE), NULL, SET_PAIRS);

    add(LV_SYMBOL_LIST,     TX(XSTR_DEBUG_LOG),
        c->s.debug_log ? TX(XSTR_ON) : TX(XSTR_OFF), SET_DEBUG);
    add(LV_SYMBOL_EYE_CLOSE, TX(XSTR_SET_GAME),
        c->s.game ? TX(XSTR_ON) : TX(XSTR_OFF), SET_GAME);

    add(LV_SYMBOL_CHARGE,   TX(XSTR_PW_CHANGE), NULL, SET_PASSWORD);
    // 0.3.21: no "set / not set" on the row: nothing shows whether one exists.
    if (mw_device_auth_users_possible())
        add(LV_SYMBOL_TRASH, TX(XSTR_WIPE_PW), NULL, SET_WIPE_PW);
    snprintf(buf, sizeof(buf), "%d", mw_device_auth_wipe_limit());
    add(LV_SYMBOL_WARNING, TX(XSTR_WIPE_LIMIT), buf, SET_WIPE_LIMIT);
    if (!(s_efc_why & MW_EFC_WHY_HW)) {                              // 0.3.28
        const char* v;
        switch (s_efc_state) {
        case MW_EFC_ACTIVE:  snprintf(buf, sizeof(buf), TX(XSTR_EFC_ST_ON), s_efc_left); v = buf; break;
        case MW_EFC_OFFERED: v = TX(XSTR_OFF); break;
        case MW_EFC_OFF:     v = TX(XSTR_EFC_ST_OFF); break;
        default:             v = TX(XSTR_EFC_ST_NA); break;
        }
        add(LV_SYMBOL_WARNING, TX(XSTR_EFC_TITLE), v, SET_EFC);
    }
    add(LV_SYMBOL_EDIT,     TX(XSTR_ACCOUNT_NAME), s_account, SET_ACCOUNT);
    add(LV_SYMBOL_PLUS,     TX(XSTR_USER_ADD), NULL, SET_USER_ADD);
    add(LV_SYMBOL_CLOSE,    TX(XSTR_USER_DELETE), NULL, SET_USER_DELETE);
    add(LV_SYMBOL_LIST,     TX(XSTR_SET_BALANCE),
        s_balance_on ? TX(XSTR_ON) : TX(XSTR_OFF), SET_BALANCE);
    add(LV_SYMBOL_DRIVE,    TX(XSTR_FREE_SPACE), NULL, SET_SPACE);   // 2026-11-28

    add(LV_SYMBOL_FILE,     TX(XSTR_SETTINGS_ABOUT), NULL, SET_ABOUT);
    add(LV_SYMBOL_OK,       TX(XSTR_FW_CHECK), NULL, SET_FW_CHECK);
    if (mw_hal_caps()->has_sd)                                       // 2026-11-28
        add(LV_SYMBOL_DOWNLOAD, TX(XSTR_FWU_TITLE), NULL, SET_FW_SD);
    if (mw_hal_caps()->has_sd)                                       // 0.3.27
        add(LV_SYMBOL_SD_CARD, TX(XSTR_BK_TITLE), NULL, SET_BACKUP);
    if (mw_hal_caps()->has_sd && mw_ext_known())                     // 0.3.58
        add(LV_SYMBOL_UPLOAD, TX(XSTR_EXT_TITLE), NULL, SET_EXT);
    if (s_pt_update)
        add(LV_SYMBOL_WARNING, TX(XSTR_PT_UPDATE), NULL, SET_PT_UPDATE);

    if (mw_secure_key_status() != MW_OK) {
        add(LV_SYMBOL_WARNING, TX(XSTR_EFUSE_PROVISION), NULL, SET_EFUSE);
    } else {
        snprintf(buf, sizeof(buf), "KEY%d", mw_secure_key_block());
        add(LV_SYMBOL_SETTINGS, TX(XSTR_EFUSE_BLOCKS), buf, SET_EFUSE);
    }

    add(LV_SYMBOL_USB,      TX(XSTR_BOOTONLY),
        s_boot_only ? TX(XSTR_ON) : NULL, SET_BOOT_ONLY);
    add(LV_SYMBOL_STOP,     TX(XSTR_JTAG_LOCK),
        s_flash_locked ? TX(XSTR_ON) : NULL, SET_LOCK_FLASH);
    add(LV_SYMBOL_TRASH,    T(STR_SETTINGS_RESET), NULL, SET_RESET);

    lv_obj_t* f = mw_ui_page_footer(&c->page);
    lv_obj_t* b = mw_ui_button(f, T(STR_BACK), set_back_cb,
                               (void*)(intptr_t)SET_BACK);
    lv_obj_set_flex_grow(b, 1);
    mw_ui_focus_add(&c->page, b);

    if (focus_row) {
        MW_LOGD("settings", "restore focus to row %d", focus_target);
        mw_ui_focus_show(focus_row);
    }
}

// ---------------------------------------------------------------------------
//  Brightness: a live slider, because a preset list would be a poor fit for a
//  setting the user judges with their eyes.
// ---------------------------------------------------------------------------
typedef struct {
    mw_page_t page;
    lv_obj_t* slider;
    lv_obj_t* lbl;
    uint8_t   value;
    uint8_t   original;
} bright_ctx_t;

static bright_ctx_t s_bright;

#define MW_BRIGHT_MIN  5      // never go fully dark
#define MW_BRIGHT_STEP 5      // the - / + buttons

static void bright_apply(int v) {
    if (v < MW_BRIGHT_MIN) v = MW_BRIGHT_MIN;
    if (v > 100) v = 100;
    s_bright.value = (uint8_t)v;
    mw_display_backlight(s_bright.value);
    if (s_bright.lbl) lv_label_set_text_fmt(s_bright.lbl, "%d%%",
                                            (int)s_bright.value);
}
static void bright_changed_cb(lv_event_t* e) {
    MW_UNUSED(e);
    bright_apply((int)lv_slider_get_value(s_bright.slider));
}
// 0.3.17: - / + in steps of 5, snapped to the step (63 -> 60 / 65), so the
// ends are always reachable even where the touch panel cannot report its
// outermost pixels.
static void bright_step_cb(lv_event_t* e) {
    const int dir = (int)(intptr_t)lv_event_get_user_data(e);
    int v = (int)s_bright.value;
    v = (dir > 0) ? (v / MW_BRIGHT_STEP + 1) * MW_BRIGHT_STEP
                  : ((v + MW_BRIGHT_STEP - 1) / MW_BRIGHT_STEP - 1) * MW_BRIGHT_STEP;
    if (v < MW_BRIGHT_MIN) v = MW_BRIGHT_MIN;
    if (v > 100) v = 100;
    lv_slider_set_value(s_bright.slider, v, LV_ANIM_OFF);
    bright_apply(v);
}
static void bright_ok_cb(lv_event_t* e) {
    MW_UNUSED(e);
    mw_ui_page_destroy(&s_bright.page);
    mw_ui_modal_done(1);
}
static void bright_cancel_cb(lv_event_t* e) {
    MW_UNUSED(e);
    mw_display_backlight(s_bright.original);
    mw_ui_page_destroy(&s_bright.page);
    mw_ui_modal_done(0);
}
static void bright_escape(void* user) {
    MW_UNUSED(user);
    bright_cancel_cb(NULL);
}

static void bright_build(void* arg) {
    bright_ctx_t* c = (bright_ctx_t*)arg;
    mw_ui_page_create(&c->page, T(STR_SETTINGS_BRIGHTNESS), true);
    mw_ui_page_set_escape(&c->page, bright_escape, c);

    c->lbl = mw_ui_label(c->page.body, "", NULL);

    // 0.3.17: [-] slider [+] in one row. The slider no longer runs to the
    // panel edge (its knob stuck out over it and the outermost pixels of
    // some touch panels never report): the buttons and a gap of about a
    // knob keep it clear, and a taller click area makes it easy to grab.
    const mw_metrics_t* m = mw_metrics();
    lv_coord_t gap = (lv_coord_t)m->btn_h;   // the knob overhangs the bar
    if (gap < 16) gap = 16;
    lv_obj_t* row = lv_obj_create(c->page.body);
    lv_obj_remove_style_all(row);
    lv_obj_set_width(row, lv_pct(100));
    lv_obj_set_height(row, LV_SIZE_CONTENT);
    lv_obj_set_style_pad_hor(row, m->pad, LV_PART_MAIN);
    lv_obj_set_style_pad_ver(row, (lv_coord_t)(m->btn_h / 4), LV_PART_MAIN);
    lv_obj_set_style_pad_column(row, gap, LV_PART_MAIN);
    lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(row, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER);
    MW_OBJ_CLEAR_FLAG(row, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t* minus = mw_ui_button(row, LV_SYMBOL_MINUS, bright_step_cb,
                                   (void*)(intptr_t)-1);
    lv_obj_set_flex_grow(minus, 0);
    lv_obj_set_width(minus, (lv_coord_t)(m->btn_h * 3 / 2));

    c->slider = lv_slider_create(row);
    lv_obj_set_width(c->slider, 1);
    lv_obj_set_flex_grow(c->slider, 1);
    lv_obj_set_ext_click_area(c->slider, (lv_coord_t)(gap / 2));
    lv_slider_set_range(c->slider, MW_BRIGHT_MIN, 100);
    lv_slider_set_value(c->slider, c->value, LV_ANIM_OFF);
    lv_obj_add_event_cb(c->slider, bright_changed_cb, LV_EVENT_VALUE_CHANGED,
                        NULL);

    lv_obj_t* plus = mw_ui_button(row, LV_SYMBOL_PLUS, bright_step_cb,
                                  (void*)(intptr_t)1);
    lv_obj_set_flex_grow(plus, 0);
    lv_obj_set_width(plus, (lv_coord_t)(m->btn_h * 3 / 2));

    mw_ui_focus_add(&c->page, minus);
    mw_ui_focus_add(&c->page, c->slider);
    mw_ui_focus_add(&c->page, plus);
    lv_group_focus_obj(c->slider);

    lv_label_set_text_fmt(c->lbl, "%d%%", (int)c->value);

    lv_obj_t* f  = mw_ui_page_footer(&c->page);
    lv_obj_t* bc = mw_ui_button(f, T(STR_CANCEL), bright_cancel_cb, NULL);
    lv_obj_t* bo = mw_ui_button(f, T(STR_SAVE),   bright_ok_cb,     NULL);
    lv_obj_set_flex_grow(bc, 1);
    lv_obj_set_flex_grow(bo, 1);
    mw_ui_focus_add(&c->page, bc);
    mw_ui_focus_add(&c->page, bo);
}

static bool brightness_dialog(uint8_t* value) {
    memset(&s_bright, 0, sizeof(s_bright));
    s_bright.value    = (*value < 5) ? 80 : *value;
    s_bright.original = s_bright.value;
    const bool ok = (mw_ui_modal_call(bright_build, &s_bright) == 1);
    if (ok) *value = s_bright.value;
    return ok;
}

// ---------------------------------------------------------------------------
//  Screen rotation (0.3.11). The new rotation is applied at once; a page then
//  asks whether to keep it and counts down. No answer (a touch map that is
//  off in the new orientation, a panel that shows nothing) puts the old one
//  back, so a bad choice cannot lock the user out.
// ---------------------------------------------------------------------------
#define MW_ROT_KEEP_S 15

typedef struct {
    mw_page_t   page;
    lv_obj_t*   lbl;
    lv_timer_t* timer;
    int         left;
    bool        done;
} rot_keep_ctx_t;

static rot_keep_ctx_t s_rot_keep;

static void rot_keep_close(int32_t result) {
    rot_keep_ctx_t* c = &s_rot_keep;
    if (c->done) return;
    c->done = true;
    if (c->timer) { lv_timer_delete(c->timer); c->timer = NULL; }
    mw_ui_page_destroy(&c->page);
    mw_ui_modal_done(result);
}
static void rot_keep_text(rot_keep_ctx_t* c) {
    if (c->lbl) lv_label_set_text_fmt(c->lbl, TX(XSTR_ROT_KEEP_Q), c->left);
}
static void rot_keep_tick(lv_timer_t* t) {
    MW_UNUSED(t);
    rot_keep_ctx_t* c = &s_rot_keep;
    if (c->done) return;
    if (--c->left <= 0) { rot_keep_close(0); return; }
    rot_keep_text(c);
}
static void rot_keep_yes_cb(lv_event_t* e) { MW_UNUSED(e); rot_keep_close(1); }
static void rot_keep_no_cb(lv_event_t* e)  { MW_UNUSED(e); rot_keep_close(0); }
static void rot_keep_escape(void* user)    { MW_UNUSED(user); rot_keep_close(0); }
static void rot_keep_cancel(void)          { rot_keep_close(0); }

static void rot_keep_build(void* arg) {
    rot_keep_ctx_t* c = (rot_keep_ctx_t*)arg;
    c->done  = false;
    c->left  = MW_ROT_KEEP_S;
    mw_ui_page_create(&c->page, TX(XSTR_ROTATION), true);
    mw_ui_page_set_escape(&c->page, rot_keep_escape, c);
    mw_ui_modal_set_cancel(rot_keep_cancel);

    c->lbl = mw_ui_label(c->page.body, "", NULL);
    lv_obj_set_width(c->lbl, lv_pct(100));
    lv_label_set_long_mode(c->lbl, LV_LABEL_LONG_WRAP);
    rot_keep_text(c);

    lv_obj_t* f  = mw_ui_page_footer(&c->page);
    lv_obj_t* bn = mw_ui_button(f, TX(XSTR_ROT_UNDO), rot_keep_no_cb,  NULL);
    lv_obj_t* by = mw_ui_button(f, TX(XSTR_ROT_KEEP), rot_keep_yes_cb, NULL);
    lv_obj_set_flex_grow(bn, 1);
    lv_obj_set_flex_grow(by, 1);
    mw_ui_focus_add(&c->page, bn);
    mw_ui_focus_add(&c->page, by);
    lv_group_focus_obj(by);
    c->timer = lv_timer_create(rot_keep_tick, 1000, c);
}

// Applies `want` and asks to keep it. True when the user kept it; on any
// other outcome the rotation is back at `cur`.
static bool rotation_try(uint8_t cur, uint8_t want) {
    if (mw_ui_set_rotation(want) != MW_OK) {
        mw_ui_set_rotation(cur);
        return false;
    }
    memset(&s_rot_keep, 0, sizeof(s_rot_keep));
    const bool keep = (mw_ui_modal_call(rot_keep_build, &s_rot_keep) == 1);
    if (!keep) mw_ui_set_rotation(cur);
    MW_LOGI("settings", "rotation +%d %s", (int)want, keep ? "kept" : "undone");
    return keep;
}

// ---------------------------------------------------------------------------
//  eFuse provisioning (TZ 8.1) - irreversible, so behind the typed number.
// ---------------------------------------------------------------------------
void mw_efuse_blocks_text(char* out, size_t cap) {
    mw_key_block_info_t b[MW_SECURE_KEY_BLOCKS];
    size_t n = 0;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (mw_secure_key_blocks(b) != MW_OK) return;
    for (int i = 0; i < MW_SECURE_KEY_BLOCKS && n < cap; ++i) {
        const int w = snprintf(out + n, cap - n, "%sKEY%d %s %s%s", i ? "\n" : "", i,
                               b[i].wallet_key ? "*" : " ", b[i].purpose,
                               b[i].read_protected ? " R" : "");
        if (w < 0) break;
        n += (size_t)w;
    }
}

bool mw_screen_efuse_provision_run(void) {
    if (mw_secure_key_status() == MW_OK) return true;   // already burned
    // RNG degraded mode: the key is permanent; one made by a failed generator
    // could be predictable for ever. Refused (owner's decision, 2026-11).
    if (!mw_random_healthy()) {
        MW_LOGE("settings", "eFuse provisioning refused: RNG fault");
        mw_ui_message(TX(XSTR_RNG_FAULT_TITLE), TX(XSTR_RNG_FAULT_EFUSE));
        return false;
    }

    const int blk = mw_secure_key_target_block();
    if (blk < 0) {
        char list[200], body[320];
        mw_efuse_blocks_text(list, sizeof(list));
        snprintf(body, sizeof(body), TX(XSTR_EFUSE_NO_BLOCK), list);
        MW_LOGE("settings", "no free eFuse key block");
        mw_ui_message(T(STR_ERR_GENERIC), body);
        return false;
    }
    char warn[480];
    snprintf(warn, sizeof(warn), TX(XSTR_EFUSE_WARN1), blk);
    if (!mw_ui_confirm(TX(XSTR_EFUSE_PROVISION), warn, T(STR_NEXT), T(STR_CANCEL))) {
        return false;
    }
    if (!mw_ui_confirm_code(TX(XSTR_EFUSE_PROVISION), TX(XSTR_EFUSE_WARN2))) {
        return false;
    }

    const mw_err_t e = mw_secure_key_provision();
    if (e == MW_OK) {
        MW_LOGI("settings", "eFuse HMAC key provisioned in BLOCK_KEY%d", mw_secure_key_block());
        mw_ui_message_timeout(T(STR_SUCCESS), TX(XSTR_EFUSE_DONE), 2000);
        return true;
    }
    MW_LOGE("settings", "eFuse provisioning failed: %s", mw_err_str(e));
    mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
    return false;
}

// ---------------------------------------------------------------------------
//  Touch test (capacitive panels): crosses at the four corners and the
//  centre, a dot under the reported point and a "raw x,y -> x,y" readout.
//  The coordinate trace (debug log only) is on while this page exists and
//  is turned off by the page's own delete handler, whatever closed it.
// ---------------------------------------------------------------------------
typedef struct {
    mw_page_t   page;
    lv_obj_t*   layer;
    lv_obj_t*   dot;
    lv_obj_t*   readout;
    lv_timer_t* timer;
    int32_t     last_rx, last_ry, last_x, last_y;
    bool        last_pressed, shown;
} touch_test_ctx_t;

static touch_test_ctx_t s_tt;

#define TT_DOT 10
#define TT_ARM 8          // half-length of a cross arm

static lv_obj_t* tt_rect(lv_obj_t* parent, int32_t x, int32_t y, int32_t w,
                         int32_t h, lv_color_t col) {
    lv_obj_t* o = lv_obj_create(parent);
    lv_obj_remove_style_all(o);
    lv_obj_clear_flag(o, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_clear_flag(o, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(o, LV_OBJ_FLAG_IGNORE_LAYOUT);
    lv_obj_set_style_bg_color(o, col, 0);
    lv_obj_set_style_bg_opa(o, LV_OPA_COVER, 0);
    lv_obj_set_pos(o, x, y);
    lv_obj_set_size(o, w, h);
    return o;
}

static void tt_cross(lv_obj_t* parent, int32_t cx, int32_t cy) {
    const lv_color_t c = mw_palette()->text;
    tt_rect(parent, cx - TT_ARM, cy, 2 * TT_ARM + 1, 1, c);
    tt_rect(parent, cx, cy - TT_ARM, 1, 2 * TT_ARM + 1, c);
}

// Latest sample: the driver's own (with raw values) on the device; the LVGL
// pointer on a build whose driver does not report (host simulator).
static bool tt_sample(int32_t* rx, int32_t* ry, int32_t* x, int32_t* y,
                      bool* pressed, bool* have_raw) {
    mw_touch_debug_t d;
    if (mw_touch_debug_last(&d)) {
        *rx = d.raw_x; *ry = d.raw_y; *x = d.x; *y = d.y;
        *pressed = d.pressed; *have_raw = true;
        return true;
    }
#if LVGL_VERSION_MAJOR >= 9
    for (lv_indev_t* in = lv_indev_get_next(NULL); in; in = lv_indev_get_next(in)) {
        if (lv_indev_get_type(in) != LV_INDEV_TYPE_POINTER) continue;
        lv_point_t p;
        lv_indev_get_point(in, &p);
        *rx = 0; *ry = 0; *x = p.x; *y = p.y;
        *pressed = (lv_indev_get_state(in) == LV_INDEV_STATE_PRESSED);
        *have_raw = false;
        return true;
    }
#endif
    return false;
}

static void tt_timer_cb(lv_timer_t* t) {
    MW_UNUSED(t);
    int32_t rx, ry, x, y;
    bool pressed, have_raw;
    if (!tt_sample(&rx, &ry, &x, &y, &pressed, &have_raw)) return;
    if (!pressed && !s_tt.shown) return;        // nothing touched yet
    if (s_tt.shown && pressed == s_tt.last_pressed && rx == s_tt.last_rx &&
        ry == s_tt.last_ry && x == s_tt.last_x && y == s_tt.last_y) return;
    s_tt.shown = true;
    s_tt.last_rx = rx; s_tt.last_ry = ry; s_tt.last_x = x; s_tt.last_y = y;
    s_tt.last_pressed = pressed;

    lv_obj_set_pos(s_tt.dot, x - TT_DOT / 2, y - TT_DOT / 2);
    lv_obj_set_style_bg_color(s_tt.dot, pressed ? mw_palette()->accent
                                                : mw_palette()->text_dim, 0);
    lv_obj_clear_flag(s_tt.dot, LV_OBJ_FLAG_HIDDEN);
    if (have_raw)
        lv_label_set_text_fmt(s_tt.readout, "raw %d,%d -> %d,%d",
                              (int)rx, (int)ry, (int)x, (int)y);
    else
        lv_label_set_text_fmt(s_tt.readout, "raw - -> %d,%d", (int)x, (int)y);
}

static void tt_layer_deleted_cb(lv_event_t* e) {
    MW_UNUSED(e);
    mw_touch_trace(false);
    if (s_tt.timer) {
        lv_timer_delete(s_tt.timer);
        s_tt.timer = NULL;
    }
    s_tt.layer = NULL;
    s_tt.dot   = NULL;
}

static void tt_done_cb(lv_event_t* e) {
    MW_UNUSED(e);
    mw_ui_page_destroy(&s_tt.page);
    mw_ui_modal_done(0);
}

static void tt_escape(void* user) {
    MW_UNUSED(user);
    tt_done_cb(NULL);
}

static void touch_test_build(void* arg) {
    touch_test_ctx_t* c = (touch_test_ctx_t*)arg;
    mw_ui_page_create(&c->page, TX(XSTR_TOUCH_TEST), false);
    mw_ui_page_set_escape(&c->page, tt_escape, c);

    lv_obj_t* hint = mw_ui_label(c->page.body, TX(XSTR_TOUCH_TEST_HINT), NULL);
    lv_obj_set_width(hint, lv_pct(100));
    lv_label_set_long_mode(hint, LV_LABEL_LONG_WRAP);
    c->readout = mw_ui_label(c->page.body, TX(XSTR_TOUCH_TEST_WAIT), NULL);

    // Done sits in the middle third, clear of the corner crosses, so testing
    // a bottom corner does not close the page.
    const int32_t w = (int32_t)mw_hal_caps()->width;
    const int32_t h = (int32_t)mw_hal_caps()->height;
    lv_obj_t* f = mw_ui_page_footer(&c->page);
    lv_obj_set_flex_align(f, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                          LV_FLEX_ALIGN_CENTER);
    lv_obj_t* b = mw_ui_button(f, T(STR_DONE), tt_done_cb, NULL);
    lv_obj_set_flex_grow(b, 0);
    lv_obj_set_width(b, w / 3);
    mw_ui_focus_add(&c->page, b);

    // Drawing layer over the whole screen. Nothing on it is clickable, so
    // taps still reach the Done button underneath.
    c->layer = lv_obj_create(c->page.scr);
    lv_obj_remove_style_all(c->layer);
    lv_obj_clear_flag(c->layer, LV_OBJ_FLAG_CLICKABLE);
    lv_obj_clear_flag(c->layer, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(c->layer, LV_OBJ_FLAG_IGNORE_LAYOUT);
    lv_obj_add_flag(c->layer, LV_OBJ_FLAG_FLOATING);
    lv_obj_set_pos(c->layer, 0, 0);
    lv_obj_set_size(c->layer, w, h);

    tt_cross(c->layer, 12, 12);
    tt_cross(c->layer, w - 13, 12);
    tt_cross(c->layer, 12, h - 13);
    tt_cross(c->layer, w - 13, h - 13);
    tt_cross(c->layer, w / 2, h / 2);

    c->dot = tt_rect(c->layer, 0, 0, TT_DOT, TT_DOT, mw_palette()->accent);
    lv_obj_set_style_radius(c->dot, LV_RADIUS_CIRCLE, 0);
    lv_obj_add_flag(c->dot, LV_OBJ_FLAG_HIDDEN);

    lv_obj_add_event_cb(c->layer, tt_layer_deleted_cb, LV_EVENT_DELETE, NULL);
    c->timer = lv_timer_create(tt_timer_cb, 30, NULL);
    mw_touch_trace(true);
}

static void touch_test_run(void) {
    memset(&s_tt, 0, sizeof(s_tt));
    (void)mw_ui_modal_call(touch_test_build, &s_tt);
    mw_touch_trace(false);
}

// ---------------------------------------------------------------------------
//  Device password change (task2 item 1)
//
//  The old password is verified as soon as it is typed, so a correct one
//  always resets the failed-attempt counter even when the new password is
//  then cancelled or mistyped. A bad new password re-asks only the new one.
// ---------------------------------------------------------------------------
// 0.3.45: `label` names the typed line ("Password: ..."); NULL = "Password".
static mw_err_t ask_password(const char* title, char* out, size_t cap,
                             const char* label = NULL) {
    mw_kb_ctx_t kc;
    memset(&kc, 0, sizeof(kc));
    kc.mode       = MW_KB_MODE_FREE_TEXT;
    kc.type       = mw_ui_settings()->keyboard;
    kc.title      = title;
    kc.label      = label ? label : TX(XSTR_FLD_PASSWORD);
    kc.allow_back = false;
    return mw_kb_run(&kc, out, cap);
}

// Shows why a device-password check failed. Wrong, locked and empty are user
// outcomes; anything else is a fault and is logged.
static void show_auth_error(mw_err_t e) {
    char msg[192];
    if (e == MW_ERR_DECRYPT || e == MW_ERR_EXISTS) {
        snprintf(msg, sizeof(msg), "%s",
                 e == MW_ERR_EXISTS ? TX(XSTR_PW_TAKEN) : "");
        size_t n = strlen(msg);
        if (e == MW_ERR_DECRYPT)
            snprintf(msg, sizeof(msg), TX(XSTR_PW_WRONG), (int)mw_device_auth_failed_attempts());
        n = strlen(msg);
        if (mw_device_auth_child_pin_due()) {
            snprintf(msg + n, sizeof(msg) - n, "\n");
            n = strlen(msg);
            snprintf(msg + n, sizeof(msg) - n, TX(XSTR_PW_LEFT), mw_device_auth_attempts_left());
            n = strlen(msg);
        }
        const uint32_t ms = mw_device_auth_lockout_ms();
        if (ms) {
            snprintf(msg + n, sizeof(msg) - n, "\n");
            n = strlen(msg);
            mw_ui_lockout_text(ms, msg + n, sizeof(msg) - n);
        }
        mw_ui_message(T(STR_ERR_GENERIC), msg);
    } else if (e == MW_ERR_ABORTED) {
        mw_ui_lockout_text(mw_device_auth_lockout_ms(), msg, sizeof(msg));
        mw_ui_message(T(STR_ERR_GENERIC), msg);
    } else if (e == MW_ERR_INVALID_ARG) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_EMPTY));
    } else if (e == MW_ERR_TOO_MANY) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_USER_FULL));
    } else if (e == MW_ERR_NOT_SUPPORTED) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_USER_NA));
    } else {
        MW_LOGE("settings", "device password check failed: %s", mw_err_str(e));
        mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
    }
}

// Asks for the new password and its repeat until they agree and follow the
// length rule. False when the user cancels.
static bool ask_new_password(char* new_pw, char* again, size_t cap) {
    for (;;) {
        mw_memzero(new_pw, cap);
        mw_memzero(again, cap);
        if (ask_password(TX(XSTR_PW_NEW), new_pw, cap) != MW_OK) return false;
        const size_t n = strlen(new_pw);
        if (n < MW_DEVICE_PW_MIN_NEW || n > MW_DEVICE_PW_MAX) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_RULES));
            continue;
        }
        if (mw_device_pw_weak(new_pw) &&
            !mw_ui_confirm(TX(XSTR_PW_TITLE), TX(XSTR_PW_WEAK), TX(XSTR_YES), TX(XSTR_NO))) {
            continue;
        }
        if (ask_password(TX(XSTR_PW_REPEAT), again, cap) != MW_OK) return false;
        if (strcmp(new_pw, again) != 0) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_MISMATCH));
            continue;
        }
        return true;
    }
}

static void change_password(void) {
    char old_pw[MW_DEVICE_PW_MAX + 1];
    char new_pw[MW_DEVICE_PW_MAX + 1];
    char again[MW_DEVICE_PW_MAX + 1];
    memset(old_pw, 0, sizeof(old_pw));
    memset(new_pw, 0, sizeof(new_pw));
    memset(again, 0, sizeof(again));

    if (!mw_device_auth_is_set()) {
        mw_ui_message(TX(XSTR_PW_TITLE), TX(XSTR_PW_REQUIRED));
        return;
    }

    // A running delay would refuse even the correct password: say so before
    // anything is typed, then go back to Settings.
    const uint32_t wait_ms = mw_device_auth_lockout_ms();
    if (wait_ms) {
        char msg[96];
        mw_ui_lockout_text(wait_ms, msg, sizeof(msg));
        mw_ui_message_timeout(T(STR_ERR_GENERIC), msg, wait_ms);
        return;
    }

    do {
        if (ask_password(TX(XSTR_PW_OLD), old_pw, sizeof(old_pw)) != MW_OK) break;

        mw_ui_progress(TX(XSTR_PW_CHECKING), 0, TX(XSTR_PW_STAGE_CHECK));
        mw_flow_auth_progress_on(TX(XSTR_PW_CHECKING));
        // Checks this user's password; never logs another user in.
        mw_err_t e = mw_device_auth_check(old_pw);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e != MW_OK) {
            show_auth_error(e);
            break;
        }

        if (!ask_new_password(new_pw, again, sizeof(new_pw))) break;

        mw_ui_progress(TX(XSTR_PW_CHANGE), 0, TX(XSTR_PW_STAGE_CHECK));
        mw_flow_auth_progress_on(TX(XSTR_PW_CHANGE));
        e = mw_device_auth_change(old_pw, new_pw);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();

        if (e == MW_OK) {
            MW_LOGI("settings", "device password changed, wallets re-keyed");
            mw_ui_message(T(STR_SUCCESS), TX(XSTR_PW_CHANGED));
        } else {
            show_auth_error(e);
        }
    } while (0);

    mw_memzero(old_pw, sizeof(old_pw));
    mw_memzero(new_pw, sizeof(new_pw));
    mw_memzero(again, sizeof(again));
    mw_session_wipe_input();
}

// ---------------------------------------------------------------------------
//  Wipe password (0.3.21, device_auth.h): set, replace or remove, after the
//  account's own password.
// ---------------------------------------------------------------------------
static void wipe_password(void) {
    char cur[MW_DEVICE_PW_MAX + 1];
    char pw[MW_DEVICE_PW_MAX + 1];
    char again[MW_DEVICE_PW_MAX + 1];
    memset(cur, 0, sizeof(cur));
    memset(pw, 0, sizeof(pw));
    memset(again, 0, sizeof(again));
    const uint32_t wait_ms = mw_device_auth_lockout_ms();
    if (wait_ms) {
        char msg[96];
        mw_ui_lockout_text(wait_ms, msg, sizeof(msg));
        mw_ui_message_timeout(T(STR_ERR_GENERIC), msg, wait_ms);
        return;
    }
    const char* items[] = { TX(XSTR_WIPE_SET), TX(XSTR_WIPE_CLEAR) };
    mw_ui_message(TX(XSTR_WIPE_PW), TX(XSTR_WIPE_HINT));
    const int what = mw_ui_choose(TX(XSTR_WIPE_PW), items, 2, 0);
    do {
        if (what < 0) break;
        if (ask_password(TX(XSTR_PW_OLD), cur, sizeof(cur)) != MW_OK) break;
        mw_err_t e;
        if (what == 0) {
            bool got = false;
            for (;;) {
                mw_memzero(pw, sizeof(pw));
                mw_memzero(again, sizeof(again));
                if (ask_password(TX(XSTR_WIPE_NEW), pw, sizeof(pw)) != MW_OK) break;
                const size_t n = strlen(pw);
                if (n < MW_DEVICE_PW_MIN_NEW || n > MW_DEVICE_PW_MAX) {
                    mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_RULES));
                    continue;
                }
                if (ask_password(TX(XSTR_PW_REPEAT), again, sizeof(again)) != MW_OK) break;
                if (strcmp(pw, again) != 0) {
                    mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_MISMATCH));
                    continue;
                }
                got = true;
                break;
            }
            if (!got) break;
            mw_ui_progress(TX(XSTR_WIPE_PW), 0, TX(XSTR_PW_STAGE_CHECK));
            mw_flow_auth_progress_on(TX(XSTR_WIPE_PW));
            e = mw_device_auth_wipe_set(cur, pw);
        } else {
            mw_ui_progress(TX(XSTR_WIPE_PW), 0, TX(XSTR_PW_STAGE_CHECK));
            mw_flow_auth_progress_on(TX(XSTR_WIPE_PW));
            e = mw_device_auth_wipe_clear(cur);
        }
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e == MW_OK) {
            mw_ui_message(T(STR_SUCCESS), TX(what == 0 ? XSTR_WIPE_DONE : XSTR_WIPE_CLEARED));
        } else if (e == MW_ERR_EXISTS) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_WIPE_TAKEN));
        } else if (e == MW_ERR_INVALID_ARG && what == 0) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_RULES));
        } else {
            show_auth_error(e);
        }
    } while (0);
    mw_memzero(cur, sizeof(cur));
    mw_memzero(pw, sizeof(pw));
    mw_memzero(again, sizeof(again));
    mw_session_wipe_input();
}

// ---------------------------------------------------------------------------
//  0.3.28: the eFuse counter of wrong-password series (efuse_counter.h).
//  Enabling and turning off burn eFuse bits: power check, the on-screen code
//  and the password, in that order. Turning off can be forced after a login
//  (mw_settings_efc_force_off): then nothing but turning off leads on.
// ---------------------------------------------------------------------------
static void efc_error(mw_err_t e) {
    char msg[160];
    if (e == MW_ERR_RANGE) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_EFC_POWER));
    } else if (e == MW_ERR_IO) {
        snprintf(msg, sizeof(msg), TX(XSTR_EFC_IO), mw_err_str(e));
        mw_ui_message(T(STR_ERR_GENERIC), msg);
    } else {
        show_auth_error(e);
    }
}

// One round: code, password, burn. MW_ERR_ABORTED when the user backed out
// (or a delay after wrong passwords is running; shown here).
static mw_err_t efc_round(bool enable) {
    char pw[MW_DEVICE_PW_MAX + 1];
    memset(pw, 0, sizeof(pw));
    const bool burns = enable || !mw_efc_arb();
    if (burns && !mw_efc_power_ok()) return MW_ERR_RANGE;
    const uint32_t wait_ms = mw_device_auth_lockout_ms();
    if (wait_ms) {                         // a delay after wrong passwords
        show_auth_error(MW_ERR_ABORTED);
        return MW_ERR_ABORTED;
    }
    const mw_xstr_id_t q = enable ? XSTR_EFC_ENABLE_Q : (mw_efc_arb() ? XSTR_EFC_OFF_Q_ARB : XSTR_EFC_OFF_Q);
    if (!mw_ui_confirm_code(TX(XSTR_EFC_TITLE), TX(q)))
        return MW_ERR_ABORTED;
    if (ask_password(TX(XSTR_PW_OLD), pw, sizeof(pw)) != MW_OK) return MW_ERR_ABORTED;
    mw_ui_progress(TX(XSTR_EFC_TITLE), 0, TX(XSTR_PW_STAGE_CHECK));
    mw_flow_auth_progress_on(TX(XSTR_EFC_TITLE));
    const mw_err_t e = enable ? mw_device_auth_efc_enable(pw) : mw_device_auth_efc_off(pw);
    mw_flow_auth_progress_off();
    mw_ui_progress_close();
    mw_memzero(pw, sizeof(pw));
    mw_session_wipe_input();
    return e;
}

static void efc_unavailable(unsigned why) {
    char msg[640];
    static const struct { unsigned bit; mw_xstr_id_t s; } R[] = {
        { MW_EFC_WHY_NO_SB, XSTR_EFC_R_SB }, { MW_EFC_WHY_NO_FE, XSTR_EFC_R_FE },
        { MW_EFC_WHY_ARB, XSTR_EFC_R_ARB },  { MW_EFC_WHY_USED, XSTR_EFC_R_USED },
        { MW_EFC_WHY_WRDIS, XSTR_EFC_R_WRDIS }, { MW_EFC_WHY_HW, XSTR_EFC_R_HW },
    };
    snprintf(msg, sizeof(msg), "%s", TX(XSTR_EFC_NA));
    for (size_t i = 0; i < sizeof(R) / sizeof(R[0]); ++i) {
        if (!(why & R[i].bit)) continue;
        const size_t n = strlen(msg);
        snprintf(msg + n, sizeof(msg) - n, "\n%s", TX(R[i].s));
    }
    mw_ui_message(TX(XSTR_EFC_TITLE), msg);
}

void mw_settings_efuse_counter(void) {
    unsigned why = 0;
    char msg[900];
    const mw_efc_state_t st = mw_efc_state(&why);
    if (st == MW_EFC_UNAVAILABLE) { efc_unavailable(why); return; }
    if (st == MW_EFC_OFF) { mw_ui_message(TX(XSTR_EFC_TITLE), TX(XSTR_EFC_OFF_TEXT)); return; }
    if (st == MW_EFC_OFFERED) {
        snprintf(msg, sizeof(msg), TX(XSTR_EFC_ABOUT), MW_EFC_SERIES, MW_EFC_FORCE_LEFT);
        if (!mw_ui_confirm(TX(XSTR_EFC_TITLE), msg, TX(XSTR_EFC_ENABLE), T(STR_CANCEL))) return;
        const mw_err_t e = efc_round(true);
        if (e == MW_OK) {
            MW_LOGI("settings", "eFuse counter enabled");
            snprintf(msg, sizeof(msg), TX(XSTR_EFC_ENABLED), MW_EFC_SERIES);
            mw_ui_message(T(STR_SUCCESS), msg);
        } else if (e != MW_ERR_ABORTED) {
            efc_error(e);
        }
        return;
    }
    snprintf(msg, sizeof(msg), TX(XSTR_EFC_ACTIVE), mw_efc_left(), MW_EFC_SERIES);
    if (!mw_ui_confirm(TX(XSTR_EFC_TITLE), msg, TX(XSTR_EFC_TURN_OFF), T(STR_BACK))) return;
    const mw_err_t e = efc_round(false);
    if (e == MW_OK) {
        MW_LOGI("settings", "eFuse counter turned off");
        mw_ui_message(T(STR_SUCCESS), TX(XSTR_EFC_OFF_DONE));
    } else if (e != MW_ERR_ABORTED) {
        efc_error(e);
    }
}

// After a login (flows.cpp): no way on until the counter is off. The owner
// turns it off personally (0.3.28, owner 2026-12-02: never automatically),
// after a page that says why, what happens if it stays on, and what turning
// off means (never on again on this board). "Read again" shows the page
// again; there is no other way out. Only a fault that no retry can fix (the
// burn or the record failing, not a wrong password, a delay or low power)
// lets the owner go on; the question then comes again after the next login.
void mw_settings_efc_force_off(void) {
    MW_PSRAM_STATIC(char, msg, [2600]);               // long texts; not on the task stack
    for (;;) {
        if (!mw_efc_must_turn_off()) return;
        const bool arb = mw_efc_arb();
        if (arb) snprintf(msg, sizeof(msg), "%s", TX(XSTR_EFC_FORCE_ARB));
        else     snprintf(msg, sizeof(msg), TX(XSTR_EFC_FORCE_FEW), mw_efc_left(), MW_EFC_SERIES);
        MW_LOGE("settings", "eFuse counter must be turned off (%s)", arb ? "anti-rollback" : "few left");
        mw_ui_message(TX(XSTR_EFC_TITLE), msg);
        if (!mw_ui_confirm(TX(XSTR_EFC_TITLE), TX(XSTR_EFC_FORCE_GO),
                           TX(XSTR_EFC_FORCE_YES), TX(XSTR_EFC_FORCE_AGAIN)))
            continue;
        const mw_err_t e = efc_round(false);
        if (e == MW_OK) {
            mw_ui_message(T(STR_SUCCESS), TX(XSTR_EFC_OFF_TEXT));
            return;
        }
        if (e == MW_ERR_ABORTED) continue;          // backed out, or a delay
        efc_error(e);
        if (e == MW_ERR_IO || e == MW_ERR_NOT_SUPPORTED) {
            MW_LOGE("settings", "eFuse counter could not be turned off: %s", mw_err_str(e));
            return;
        }
    }
}

// ---------------------------------------------------------------------------
//  Users (v9): each user has its own password and sees only its own wallets.
//  Adding happens from inside a session; the new user types its password.
// ---------------------------------------------------------------------------
static bool lockout_note(void) {
    const uint32_t wait_ms = mw_device_auth_lockout_ms();
    if (!wait_ms) return false;
    char msg[96];
    mw_ui_lockout_text(wait_ms, msg, sizeof(msg));
    mw_ui_message_timeout(T(STR_ERR_GENERIC), msg, wait_ms);
    return true;
}

// Asks for an account name until it fits (1..15 bytes). False on cancel.
static bool ask_account_name(char* out, size_t cap) {
    for (;;) {
        mw_memzero(out, cap);
        if (ask_password(TX(XSTR_ACCOUNT_NAME), out, cap, TX(XSTR_FLD_NAME)) != MW_OK) return false;
        const size_t n = strlen(out);
        bool vis = false;
        for (size_t i = 0; i < n; i++) if (out[i] != ' ') vis = true;
        if (n >= 1 && n < MW_ACCOUNT_NAME_LEN && vis) return true;
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_ACCOUNT_RULES));
    }
}

static void rename_account(void) {
    char name[MW_ACCOUNT_NAME_LEN + 8];
    if (!ask_account_name(name, sizeof(name))) return;
    const mw_err_t e = mw_wallet_store_account_rename(name);
    if (e == MW_OK) mw_ui_message_timeout(T(STR_MAIN_SETTINGS), TX(XSTR_SETTINGS_SAVED), 1500);
    else            mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
}

static void add_user(void) {
    char pw[MW_DEVICE_PW_MAX + 1];
    char again[MW_DEVICE_PW_MAX + 1];
    memset(pw, 0, sizeof(pw));
    memset(again, 0, sizeof(again));
    if (!mw_device_auth_users_possible()) {
        mw_ui_message(TX(XSTR_USER_ADD), TX(XSTR_USER_NA));
        return;
    }
    if (lockout_note()) return;
    if (!mw_ui_confirm(TX(XSTR_USER_ADD), TX(XSTR_USER_ADD_HINT), TX(XSTR_OK), T(STR_CANCEL)))
        return;
    char name[MW_ACCOUNT_NAME_LEN + 8];
    memset(name, 0, sizeof(name));
    if (!ask_account_name(name, sizeof(name))) return;
    if (ask_new_password(pw, again, sizeof(pw))) {
        mw_ui_progress(TX(XSTR_USER_ADD), 0, TX(XSTR_PW_STAGE_NEW));
        mw_flow_auth_progress_on(TX(XSTR_USER_ADD));
        const mw_err_t e = mw_device_auth_add_user(pw, name);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e == MW_OK) {
            MW_LOGI("settings", "user added");
            mw_ui_message(T(STR_SUCCESS), TX(XSTR_USER_ADDED));
        } else {
            show_auth_error(e);
        }
    }
    mw_memzero(pw, sizeof(pw));
    mw_memzero(again, sizeof(again));
    mw_session_wipe_input();
}

// true when the user is gone (the shell locks the device).
static bool delete_user(void) {
    char pw[MW_DEVICE_PW_MAX + 1];
    memset(pw, 0, sizeof(pw));
    bool gone = false;
    if (lockout_note()) return false;
    if (!mw_ui_confirm(TX(XSTR_USER_DELETE), TX(XSTR_USER_DEL_WARN), TX(XSTR_YES), TX(XSTR_NO)))
        return false;
    if (!mw_ui_confirm_code(TX(XSTR_USER_DELETE), T(STR_RESET_CONFIRM))) return false;
    if (ask_password(TX(XSTR_PW_ENTER), pw, sizeof(pw)) == MW_OK) {
        mw_ui_progress(TX(XSTR_USER_DELETE), 0, TX(XSTR_PW_STAGE_CHECK));
        mw_flow_auth_progress_on(TX(XSTR_USER_DELETE));
        const mw_err_t e = mw_device_auth_delete_user(pw);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e == MW_OK) {
            MW_LOGI("settings", "user deleted");
            mw_ui_message(T(STR_SUCCESS), TX(XSTR_USER_DELETED));
            gone = true;
        } else {
            show_auth_error(e);
        }
    }
    mw_memzero(pw, sizeof(pw));
    mw_session_wipe_input();
    return gone;
}

// 0.3.41: the paired PCs (wallet/pairs.c). A row removes one PC after a
// question; "Remove all" also drops the device's pairing key (the file goes).
static void pairs_page(void) {
    // 0.3.44: holds the device's pairing key: internal RAM only.
    mw_pair_table_t* t = (mw_pair_table_t*)mw_secure_alloc(sizeof *t);
    if (!t) return;
    int focus = 0;
    for (;;) {
        if (mw_pairs_load(t) != MW_OK) {
            mw_ui_message(TX(XSTR_PAIRS_TITLE), TX(XSTR_PAIRS_LOAD_ERR));
            break;
        }
        if (t->n <= 0) {
            mw_ui_message(TX(XSTR_PAIRS_TITLE), TX(XSTR_PAIRS_NONE));
            break;
        }
        char labels[MW_PAIR_MAX][MW_PAIR_NAME_MAX + 24];
        const char* items[MW_PAIR_MAX + 1];
        int n = 0;
        for (int i = 0; i < t->n && i < MW_PAIR_MAX; i++) {
            const uint8_t* id = t->pc[i].pc_id;
            snprintf(labels[i], sizeof labels[i], "%s  %02x%02x%02x%02x",
                     t->pc[i].name[0] ? t->pc[i].name : "?", id[0], id[1], id[2], id[3]);
            items[n++] = labels[i];
        }
        items[n++] = TX(XSTR_PAIRS_DEL_ALL);
        const int i = mw_ui_choose(TX(XSTR_PAIRS_TITLE), items, n, focus < n ? focus : 0);
        if (i < 0) break;
        focus = i;
        char q[256];
        if (i == n - 1) {
            snprintf(q, sizeof q, TX(XSTR_PAIRS_DEL_ALL_Q), t->n);
            if (!mw_ui_confirm(TX(XSTR_PAIRS_TITLE), q, TX(XSTR_YES), TX(XSTR_NO))) continue;
            t->n = 0;
        } else {
            char hex[20];
            const uint8_t* id = t->pc[i].pc_id;
            snprintf(hex, sizeof hex, "%02x%02x%02x%02x%02x%02x%02x%02x",
                     id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]);
            snprintf(q, sizeof q, TX(XSTR_PAIRS_DEL_Q), t->pc[i].name[0] ? t->pc[i].name : "?", hex);
            if (!mw_ui_confirm(TX(XSTR_PAIRS_TITLE), q, TX(XSTR_YES), TX(XSTR_NO))) continue;
            uint8_t idc[MW_PAIR_ID_LEN];
            memcpy(idc, id, sizeof idc);
            mw_pair_remove(t, idc);
        }
        if (mw_pairs_save(t) != MW_OK) {
            mw_ui_message(TX(XSTR_PAIRS_TITLE), TX(XSTR_PAIR_SAVE_ERR));
            break;
        }
        MW_LOGI("settings", "paired PCs: %d left", t->n);
        focus = 0;
    }
    mw_secure_free(t, sizeof *t);
}

// Balance tracking of this account (v0.3): off erases what was gathered.
static void toggle_balance(void) {
    const uint8_t opts = mw_wallet_store_opts();
    const bool on = !(opts & MW_ACC_OPT_NO_BALANCE);
    const char* items[] = { TX(XSTR_OFF), TX(XSTR_ON) };
    const int i = mw_ui_choose(TX(XSTR_SET_BALANCE), items, 2, on ? 1 : 0);
    if (i < 0 || (i == 1) == on) return;
    mw_err_t e;
    if (i == 0) {
        if (!mw_ui_confirm(TX(XSTR_SET_BALANCE), TX(XSTR_BAL_OFF_Q), TX(XSTR_YES), TX(XSTR_NO)))
            return;
        e = mw_wallet_store_set_opts((uint8_t)(opts | MW_ACC_OPT_NO_BALANCE));
        if (e == MW_OK) {
            // Every wallet's typed-in balance goes too.
            // 0.3.45: internal RAM only (a plain malloc of this size goes
            // to PSRAM first; the copy holds the sealed records and hints).
            wallet_store_t* st = (wallet_store_t*)mw_secure_alloc(sizeof(wallet_store_t));
            if (st && mw_wallet_store_load(st) == MW_OK)
                for (uint32_t k = 0; k < st->count; k++)
                    (void)mw_wallet_set_manual_balance(st->wallets[k].id, false, 0);
            mw_secure_free(st, sizeof(wallet_store_t));
            e = mw_ki_cache_balance_forget_all();
        }
    } else {
        e = mw_wallet_store_set_opts((uint8_t)(opts & ~MW_ACC_OPT_NO_BALANCE));
    }
    MW_LOGI("settings", "balance tracking %s -> %s", i ? "on" : "off", mw_err_str(e));
    if (e == MW_OK) mw_ui_message_timeout(T(STR_MAIN_SETTINGS), TX(XSTR_SETTINGS_SAVED), 1500);
    else            mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
}

// Burning eFuses from Settings: warnings, a typed number, the account
// password, then the burn.
typedef struct {
    mw_xstr_id_t title, done, already;
    const mw_xstr_id_t* warn;      // the first is shown again with the number
    int n_warn;
    bool (*locked)(void);
    mw_err_t (*burn)(void);
    const char* log;
} efuse_lock_t;

static void efuse_lock_run(const efuse_lock_t* L) {
    if (L->locked()) {
        mw_ui_message(TX(L->title), TX(L->already));
        return;
    }
    if (lockout_note()) return;
    for (int i = 0; i < L->n_warn; ++i)
        if (!mw_ui_confirm(TX(L->title), TX(L->warn[i]), T(STR_NEXT), T(STR_CANCEL))) return;
    if (!mw_ui_confirm_code(TX(L->title), TX(L->warn[0]))) return;
    char pw[MW_DEVICE_PW_MAX + 1];
    memset(pw, 0, sizeof(pw));
    if (ask_password(TX(XSTR_PW_ENTER), pw, sizeof(pw)) == MW_OK) {
        mw_ui_progress(TX(L->title), 0, TX(XSTR_PW_STAGE_CHECK));
        mw_flow_auth_progress_on(TX(L->title));
        mw_err_t e = mw_device_auth_check(pw);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e != MW_OK) {
            show_auth_error(e);
        } else {
            MW_LOGE("settings", "%s (eFuse)", L->log);
            e = L->burn();
            if (e == MW_OK) {
                mw_ui_message(T(STR_SUCCESS), TX(L->done));
            } else {
                char msg[96];
                snprintf(msg, sizeof(msg), TX(XSTR_JTAG_FAIL), mw_err_str(e));
                mw_ui_message(T(STR_ERR_GENERIC), msg);
            }
        }
    }
    mw_memzero(pw, sizeof(pw));
    mw_session_wipe_input();
}

// 2026-11: before the lock, warnings about what can never be fixed after it:
// a build without the second firmware slot, a firmware built for less flash
// than the board has, a partition table without the second slot.
// false: cancelled.
static bool lock_layout_ok(void) {
    mw_flash_info_t f;
    mw_flash_info(&f);
    const unsigned board_mb = (unsigned)(f.board_bytes >> 20);
    const mw_layout_t* self = mw_layout_self();
    char msg[400];
    if (!f.built_ab && self) {
        const mw_layout_t* ab = mw_layout_find(self->mb, true);
        snprintf(msg, sizeof(msg), TX(XSTR_JTAG_W_NOAB), self->name, ab ? ab->name : "16");
        if (!mw_ui_confirm(TX(XSTR_JTAG_LOCK), msg, T(STR_NEXT), T(STR_CANCEL))) return false;
    }
    if (f.smaller_build) {
        snprintf(msg, sizeof(msg), TX(XSTR_JTAG_W_SMALLFW), (unsigned)f.built_mb, board_mb,
                 board_mb);
        if (!mw_ui_confirm(TX(XSTR_JTAG_LOCK), msg, T(STR_NEXT), T(STR_CANCEL))) return false;
    }
    if (f.built_ab && !f.has_ota1)
        return mw_ui_confirm(TX(XSTR_JTAG_LOCK), TX(XSTR_JTAG_W_PT), T(STR_NEXT), T(STR_CANCEL));
    // 2026-11-28: after the lock the card is the only way to update.
    if (f.built_ab && mw_fw_sd_possible() == MW_FW_NO_KEY)
        return mw_ui_confirm(TX(XSTR_JTAG_LOCK), TX(XSTR_JTAG_W_NOKEY), T(STR_NEXT), T(STR_CANCEL));
    return true;
}

// 2026-11: Settings -> Firmware check: the image of every app slot against
// its checksum and hash, and the ELF SHA-256 to compare with elf_sha256.txt
// of the firmware folder.
// 2026-12-01 (rollback_once.md): both slots with their versions, which one
// runs and which one starts next; the other firmware can be started once in
// recovery mode, or - an image older than that feature - switched to for
// good after a warning. In recovery mode (`recovery`) it only shows.
static void slot_status(const mw_fw_slot_t* sl, char* out, size_t cap) {
    if (!sl->image_ok) {
        snprintf(out, cap, "%s", TX(sl->running ? XSTR_FW_BAD : XSTR_FW_EMPTY));
        return;
    }
    snprintf(out, cap, "%s, %s%s%s", sl->has_info ? sl->info.version : "?", TX(XSTR_FW_OK),
             sl->trial ? ", " : "", sl->trial ? TX(XSTR_FW_TRIAL) : "");
}

static void restart_now(void) {
    mw_ui_message_timeout(TX(XSTR_FW_CHECK), TX(XSTR_RCV_RESTARTING), 1200);
    mw_reboot();
}

void mw_settings_firmware_check(bool recovery) {
    mw_ui_progress(TX(XSTR_FW_CHECK), 0, TX(XSTR_FW_CHECKING));
    mw_fw_check_t c;
    const mw_err_t e = mw_fw_check(&c);
    static mw_fw_slots_t sl;
    const mw_err_t se = mw_fw_slots(&sl);
    mw_flash_info_t f;
    mw_flash_info(&f);
    mw_ui_progress_close();
    if (e != MW_OK || se != MW_OK) {
        mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e != MW_OK ? e : se));
        return;
    }
    char run[64], ost[64], other[400];
    slot_status(&sl.run, run, sizeof run);
    const mw_fw_go_t go = mw_fw_other_go(&sl);
    int n;
    if (!sl.other.present) {
        n = snprintf(other, sizeof(other), "%s", TX(XSTR_FW_NOSLOT));
    } else {
        slot_status(&sl.other, ost, sizeof ost);
        n = snprintf(other, sizeof(other), TX(XSTR_FW_OTHER), sl.other.label, ost);
        const char* next = sl.run.next_boot ? sl.run.label
                         : sl.other.next_boot ? sl.other.label : "?";
        n += snprintf(other + n, sizeof(other) - (size_t)n, "\n");
        n += snprintf(other + n, sizeof(other) - (size_t)n, TX(XSTR_FW_NEXT), next);
        int why = -1;
        switch (go) {
        case MW_FW_GO_NO_INFO: why = XSTR_FW_GO_NO_INFO; break;
        case MW_FW_GO_BOARD:   why = XSTR_FW_GO_BOARD;   break;
        case MW_FW_GO_LAYOUT:  why = XSTR_FW_GO_LAYOUT;  break;
        case MW_FW_GO_EPOCH:   why = XSTR_FW_GO_EPOCH;   break;
        case MW_FW_GO_TRIAL:   why = XSTR_FW_GO_TRIAL;   break;
        default: break;
        }
        if (why >= 0 && (size_t)n < sizeof(other))
            snprintf(other + n, sizeof(other) - (size_t)n, "\n%s", TX((mw_xstr_id_t)why));
    }
    if (mw_fw_recovery()) {
        n = (int)strlen(other);
        if ((size_t)n < sizeof(other))
            snprintf(other + n, sizeof(other) - (size_t)n, "\n%s", TX(XSTR_RCV_TITLE));
    }
    char body[720];
    snprintf(body, sizeof(body), TX(XSTR_FW_CHECK_BODY), c.running, run, other,
             (unsigned)(f.board_bytes >> 20), mw_layout_self() ? mw_layout_self()->name : "?",
             f.table ? f.table->name : "?", c.elf_sha, c.elf_sha + 16, c.elf_sha + 32,
             c.elf_sha + 48);
    if (recovery || (go != MW_FW_GO_ONCE && go != MW_FW_GO_FOREVER)) {
        mw_ui_message(TX(XSTR_FW_CHECK), body);
        return;
    }
    const mw_fw_info_t* me = mw_fw_self_info();
    char btn[48];
    snprintf(btn, sizeof(btn), TX(go == MW_FW_GO_ONCE ? XSTR_FW_ONCE_BTN : XSTR_FW_FOREVER_BTN),
             sl.other.info.version);
    if (!mw_ui_confirm(TX(XSTR_FW_CHECK), body, btn, TX(XSTR_CLOSE))) return;

    MW_PSRAM_STATIC(char, q, [900]);
    if (go == MW_FW_GO_ONCE) {
        int k = snprintf(q, sizeof(q), TX(XSTR_FW_ONCE_Q), sl.other.info.version, sl.other.label,
                         me->version);
        if (MW_FW_INFO_FMT(&sl.other.info) < MW_DATA_FORMAT && k > 0 && (size_t)k < sizeof(q))
            snprintf(q + k, sizeof(q) - (size_t)k, "%s", TX(XSTR_FW_FMT_OLDER));
        if (!mw_ui_confirm(TX(XSTR_FW_CHECK), q, TX(XSTR_FW_ONCE_GO), T(STR_CANCEL))) return;
        MW_LOGE("settings", "start once: %s in %s (recovery mode)", sl.other.info.version,
                sl.other.label);
        const mw_err_t ee = mw_fw_start_other(true);
        if (ee == MW_OK) restart_now();
        mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(ee));
        return;
    }
    // Owner, 2026-12-01: an image older than the feature may be switched to
    // for good, after the warning; from the menu only, never with BOOT.
    snprintf(q, sizeof(q), TX(XSTR_FW_FOREVER_Q), sl.other.info.version, sl.other.label,
             me->version);
    if (!mw_ui_confirm(TX(XSTR_FW_CHECK), q, T(STR_NEXT), T(STR_CANCEL))) return;
    if (!mw_ui_confirm_code(TX(XSTR_FW_CHECK), TX(XSTR_FW_FOREVER_CODE))) return;
    MW_LOGE("settings", "switch for good: %s -> %s in %s", me->version, sl.other.info.version,
            sl.other.label);
    const mw_err_t ee = mw_fw_start_other(false);
    if (ee == MW_OK) restart_now();
    mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(ee));
}

// 2026-11: the table on the flash (a known layout, typically 0.3.x = "8")
// -> this build's own, on the device (flash_layout.h).
// The warning depends on whether firmware updates are locked: unlocked, an
// interrupted write is repaired with flash full by cable; locked, never.
static void pt_update(void) {
    const bool locked = mw_secure_flashing_locked();
    if (lockout_note()) return;
    {
        mw_flash_info_t f;
        mw_flash_info(&f);
        char w1[320];
        snprintf(w1, sizeof(w1), TX(XSTR_PT_W1), f.table ? f.table->name : "?",
                 mw_layout_self() ? mw_layout_self()->name : "?");
        if (!mw_ui_confirm(TX(XSTR_PT_UPDATE), w1, T(STR_NEXT), T(STR_CANCEL))) return;
    }
    if (!mw_ui_confirm(TX(XSTR_PT_UPDATE), TX(locked ? XSTR_PT_W_LOCKED : XSTR_PT_W_UNLOCKED),
                       T(STR_NEXT), T(STR_CANCEL)))
        return;
    if (locked && !MW_PT_UPDATE_ON_LOCKED) {
        mw_ui_message(TX(XSTR_PT_UPDATE), TX(XSTR_PT_LOCKED_OFF));
        return;
    }
    const int batt = mw_battery_percent();
    if (batt >= 0 && batt < 50 && !mw_usb_connected()) {
        char msg[160];
        snprintf(msg, sizeof(msg), TX(XSTR_PT_LOW_BATT), batt);
        mw_ui_message(TX(XSTR_PT_UPDATE), msg);
        return;
    }
    if (!mw_ui_confirm(TX(XSTR_PT_UPDATE), TX(XSTR_PT_W_POWER), T(STR_NEXT), T(STR_CANCEL)))
        return;
    if (!mw_ui_confirm_code(TX(XSTR_PT_UPDATE),
                            TX(locked ? XSTR_PT_W_LOCKED : XSTR_PT_W_UNLOCKED)))
        return;
    char pw[MW_DEVICE_PW_MAX + 1];
    memset(pw, 0, sizeof(pw));
    mw_err_t e = ask_password(TX(XSTR_PW_ENTER), pw, sizeof(pw));
    if (e == MW_OK) {
        mw_ui_progress(TX(XSTR_PT_UPDATE), 0, TX(XSTR_PW_STAGE_CHECK));
        mw_flow_auth_progress_on(TX(XSTR_PT_UPDATE));
        e = mw_device_auth_check(pw);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e != MW_OK) show_auth_error(e);
    }
    mw_memzero(pw, sizeof(pw));
    mw_session_wipe_input();
    if (e != MW_OK) return;

    mw_ui_progress(TX(XSTR_PT_UPDATE), 0, TX(XSTR_PT_WRITING));
    MW_LOGE("settings", "partition table update (%s)", locked ? "locked device" : "unlocked");
    e = mw_pt_update();
    mw_ui_progress_close();
    switch (e) {
    case MW_OK:
        mw_ui_message(T(STR_SUCCESS), TX(XSTR_PT_DONE));
        mw_reboot();
        break;
    case MW_ERR_IO:       mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PT_TEST_FAIL)); break;
    case MW_ERR_CHECKSUM: mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PT_RESTORED)); break;
    case MW_ERR_FORMAT:   mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PT_BROKEN)); break;
    default:              mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e)); break;
    }
}

// ---------------------------------------------------------------------------
// 2026-11-28: Settings -> Update firmware from SD (fw_update.h,
// docs/sd_update.md). The file is checked in full before the flash is
// touched; the user sees version, board, key and the file's SHA-256 and
// types the password; then the other slot is written, read back, checked
// again and made the boot slot. The new firmware stays only after the first
// correct password (mw_fw_boot_confirm in flows.cpp).
// 2026-11-29 (owner): ONE firmware slot - at the user's own risk: the danger
// said at the start and confirmed, at least 50 % battery or USB, a last
// confirmation after the password; the file into PSRAM and checked there,
// then written over the running firmware (no trial start, no way back).
// ---------------------------------------------------------------------------
static int s_fw_pct = -1;
static void fw_prog(int pct) {
    if (pct == s_fw_pct) return;              // the page only when it moves
    s_fw_pct = pct;
    mw_ui_progress(TX(XSTR_FWU_TITLE), pct * 10, NULL);
}

static void fw_noop_job(void* arg) { (void)arg; }

static const char* layout_name(uint8_t mb, bool ab) {
    const mw_layout_t* l = mw_layout_find(mb, ab);
    return l ? l->name : "?";
}

// The verdict as a sentence (MW_FW_SAME is asked about by the caller).
static void fw_refusal(const mw_fw_result_t* r) {
    const mw_fw_info_t* me = mw_fw_self_info();
    char msg[400];   // WHY_USERS in Russian is about 300 bytes
    switch (r->why) {
    case MW_FW_NOT_IMAGE:   snprintf(msg, sizeof msg, "%s", TX(XSTR_FWU_WHY_NOT_IMAGE)); break;
    case MW_FW_TOO_BIG:     snprintf(msg, sizeof msg, "%s", TX(XSTR_FWU_WHY_TOO_BIG)); break;
    case MW_FW_NO_SIG:      snprintf(msg, sizeof msg, "%s", TX(XSTR_FWU_WHY_NO_SIG)); break;
    case MW_FW_BAD_SIG:     snprintf(msg, sizeof msg, "%s", TX(XSTR_FWU_WHY_BAD_SIG)); break;
    case MW_FW_UNKNOWN_KEY: snprintf(msg, sizeof msg, "%s", TX(XSTR_FWU_WHY_UNKNOWN_KEY)); break;
    case MW_FW_NO_INFO:     snprintf(msg, sizeof msg, "%s", TX(XSTR_FWU_WHY_NO_INFO)); break;
    case MW_FW_NO_KEY:      snprintf(msg, sizeof msg, "%s", TX(XSTR_FWU_NO_KEY)); break;
    case MW_FW_OTHER_BOARD:
        snprintf(msg, sizeof msg, TX(XSTR_FWU_WHY_BOARD), r->info.board, me->board);
        break;
    case MW_FW_OTHER_LAYOUT:
        snprintf(msg, sizeof msg, TX(XSTR_FWU_WHY_LAYOUT),
                 layout_name(r->info.flash_mb, r->info.ab != 0),
                 layout_name(me->flash_mb, me->ab != 0));
        break;
    case MW_FW_OLDER:
        snprintf(msg, sizeof msg, TX(XSTR_FWU_WHY_OLDER), r->info.version, me->version);
        break;
    case MW_FW_EPOCH:
        snprintf(msg, sizeof msg, TX(XSTR_FWU_WHY_EPOCH), (unsigned)r->info.epoch,
                 (unsigned)me->epoch);
        break;
    case MW_FW_OTHER_USERS:       // not returned since 2026-11-29
        snprintf(msg, sizeof msg, TX(XSTR_FWU_WHY_USERS), (unsigned)r->info.users,
                 (unsigned)me->users);
        break;
    default:                snprintf(msg, sizeof msg, "%s", mw_err_str(MW_ERR_FORMAT)); break;
    }
    mw_ui_message(TX(XSTR_FWU_TITLE), msg);
}

void mw_settings_fw_sd_update(void) {
    if (lockout_note()) return;
    const mw_fw_info_t* me = mw_fw_self_info();
    const bool inplace = mw_fw_inplace();
    switch (mw_fw_sd_possible()) {
    case MW_FW_OTHER_LAYOUT:
        mw_ui_message(TX(XSTR_FWU_TITLE), TX(XSTR_FWU_FAIL_IO));
        return;
    case MW_FW_NO_KEY:
        mw_ui_message(TX(XSTR_FWU_TITLE), TX(XSTR_FWU_NO_KEY));
        return;
    default:
        break;
    }
    if (inplace) {
        char msg[640];   // the Russian text alone is about 480 bytes
        snprintf(msg, sizeof msg, TX(XSTR_FWU_NO_SLOT), layout_name(me->flash_mb, me->ab != 0),
                 layout_name(me->flash_mb, true));
        if (!mw_ui_confirm(TX(XSTR_FWU_TITLE), msg, TX(XSTR_FWU_INPLACE_GO), T(STR_CANCEL)))
            return;
    }
    // 0.3.27 (owner): a copy of the whole device first is recommended.
    if (mw_ui_confirm(TX(XSTR_FWU_TITLE), TX(XSTR_BK_BEFORE_FWU), TX(XSTR_BK_MAKE),
                      TX(XSTR_BK_SKIP))) {
        if (!mw_settings_backup_create()) return;
    }
    if (mw_sd_ensure() != MW_OK) {
        mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
        mw_sd_release();
        return;
    }
    MW_PSRAM_STATIC(mw_fw_file_t, files, [MW_FW_LIST_MAX]);
    const int n = mw_fw_list(files, MW_FW_LIST_MAX);
    if (n <= 0) {
        mw_sd_release();
        mw_ui_message(TX(XSTR_FWU_TITLE), TX(XSTR_FWU_NO_FILES));
        return;
    }
    const char* items[MW_FW_LIST_MAX];
    for (int i = 0; i < n; i++) items[i] = files[i].name;
    const int pick = mw_ui_choose(TX(XSTR_FWU_TITLE), items, n, 0);
    if (pick < 0) { mw_sd_release(); return; }
    const char* path = files[pick].path;

    // 1. The whole file, nothing written.
    static mw_fw_result_t r;
    bool reinstall = false;
    s_fw_pct = -1;
    fw_prog(0);
    mw_err_t e = mw_fw_sd_check(path, false, fw_prog, &r);
    mw_ui_progress_close();
    if (e == MW_OK && r.why == MW_FW_SAME) {
        char msg[160];
        snprintf(msg, sizeof msg, TX(XSTR_FWU_WHY_SAME), r.info.version);
        if (!mw_ui_confirm(TX(XSTR_FWU_TITLE), msg, TX(XSTR_FWU_REINSTALL), T(STR_CANCEL))) {
            mw_sd_release();
            return;
        }
        reinstall = true;
        r.why = MW_FW_OK;         // SAME is the last rule: all the others passed
    }
    if (e != MW_OK) {
        mw_sd_release();
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_FWU_FAIL_IO));
        return;
    }
    if (r.why != MW_FW_OK) {
        mw_sd_release();
        fw_refusal(&r);
        return;
    }

    // 2. What it is, to compare with the PC: versions, board, key, SHA-256.
    {
        char key[24], sha[100], g[80];
        mw_fw_hex_groups(r.key_digest, 4, key, sizeof key);
        mw_fw_hex_groups(r.file_sha, 32, g, sizeof g);
        // 16 groups -> 4 lines of 4
        size_t o = 0;
        for (size_t i = 0; g[i] && o + 2 < sizeof sha; i++) {
            const bool brk = g[i] == ' ' && (i + 1) % 20 == 0;
            sha[o++] = brk ? '\n' : g[i];
        }
        sha[o] = 0;
        char body[480];
        int bl = snprintf(body, sizeof body, TX(XSTR_FWU_CONFIRM), me->version, r.info.version,
                          r.info.board, key, sha);
        // 2026-11-29: fewer account slots, said before the install (the
        // firmware counts only: nothing about the accounts).
        if (bl > 0 && (size_t)bl < sizeof body && r.info.users && me->users &&
            r.info.users < me->users)
            snprintf(body + bl, sizeof body - (size_t)bl, TX(XSTR_FWU_FEWER_SLOTS),
                     (unsigned)me->users, (unsigned)r.info.users);
        if (!mw_ui_confirm(TX(XSTR_FWU_TITLE), body, TX(XSTR_FWU_INSTALL), T(STR_CANCEL))) {
            mw_sd_release();
            return;
        }
    }
    const int batt = mw_battery_percent();
    if (batt >= 0 && batt < (inplace ? 50 : 30) && !mw_usb_connected()) {
        char msg[160];
        snprintf(msg, sizeof(msg), TX(inplace ? XSTR_FWU_INPLACE_BATT : XSTR_PT_LOW_BATT), batt);
        mw_sd_release();
        mw_ui_message(TX(XSTR_FWU_TITLE), msg);
        return;
    }

    // 3. The password of the account.
    char pw[MW_DEVICE_PW_MAX + 1];
    memset(pw, 0, sizeof(pw));
    e = ask_password(TX(XSTR_PW_ENTER), pw, sizeof(pw));
    if (e == MW_OK) {
        mw_ui_progress(TX(XSTR_FWU_TITLE), 0, TX(XSTR_PW_STAGE_CHECK));
        mw_flow_auth_progress_on(TX(XSTR_FWU_TITLE));
        e = mw_device_auth_check(pw);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e != MW_OK) show_auth_error(e);
    }
    mw_memzero(pw, sizeof(pw));
    mw_session_wipe_input();
    if (e != MW_OK) { mw_sd_release(); return; }
    if (inplace && !mw_ui_confirm(TX(XSTR_FWU_TITLE), TX(XSTR_FWU_INPLACE_LAST),
                                  TX(XSTR_FWU_INPLACE_GO), T(STR_CANCEL))) {
        mw_sd_release();
        return;
    }

    // 4. Into the other slot (one slot: into PSRAM), read back, checked; then
    // the switch (one slot: the copy over the running firmware).
    mw_ui_message_timeout(TX(XSTR_FWU_TITLE), TX(inplace ? XSTR_FWU_INPLACE_READ : XSTR_FWU_WRITING),
                          2500);
    static mw_fw_result_t w;
    s_fw_pct = -1;
    fw_prog(0);
    e = mw_fw_sd_install(path, reinstall, r.file_sha, fw_prog, &w);
    mw_ui_progress_close();
    mw_sd_release();
    if (e == MW_OK && inplace) {
        // The last thing on the screen: from the first erase on nothing is
        // drawn any more (the display code is in the flash being written).
        mw_ui_progress(TX(XSTR_FWU_TITLE), 1000, TX(XSTR_FWU_INPLACE_WRITING));
        mw_ui_sync_call(fw_noop_job, NULL);
        mw_delay_ms(500);                                // drawn and sent to the panel
        e = mw_fw_activate(&w);                          // restarts by itself
        mw_ui_progress_close();
    } else if (e == MW_OK) {
        e = mw_fw_activate(&w);
    }
    if (e == MW_OK) {
        mw_ui_message(T(STR_SUCCESS), TX(XSTR_FWU_DONE));
        mw_reboot();
        return;
    }
    mw_ui_message(T(STR_ERR_GENERIC),
                  TX(e == MW_ERR_MEMORY && inplace ? XSTR_FWU_INPLACE_NOMEM
                     : e == MW_ERR_CHECKSUM ? XSTR_FWU_FAIL_CHECK : XSTR_FWU_FAIL_IO));
}


// ---------------------------------------------------------------------------
//  Device backup (0.3.27, tools/docs/device_backup.md): the whole flash raw
//  to the SD card, checked after a remount; list, check, restore (recovery
//  mode only), remove with overwriting.
// ---------------------------------------------------------------------------
static int s_bk_stage = -1, s_bk_pm = -1;
static void bk_prog(int stage, int pm) {
    pm = pm / 10 * 10;                            // the page only when it moves
    if (stage == s_bk_stage && pm == s_bk_pm) return;
    s_bk_stage = stage;
    s_bk_pm = pm;
    mw_xstr_id_t t = XSTR_BK_ST_READ;
    switch (stage) {
    case MW_BK_ST_VERIFY: t = XSTR_BK_ST_VERIFY; break;
    case MW_BK_ST_CHECK:  t = XSTR_BK_ST_CHECK;  break;
    case MW_BK_ST_SCAN:   t = XSTR_BK_ST_SCAN;   break;
    case MW_BK_ST_WRITE:  t = XSTR_BK_ST_WRITE;  break;
    case MW_BK_ST_WIPE:   t = XSTR_BK_ST_WIPE;   break;
    default: break;
    }
    mw_ui_progress(TX(XSTR_BK_TITLE), pm, TX(t));
}
static void bk_prog_start(void) {
    s_bk_stage = s_bk_pm = -1;
    bk_prog(MW_BK_ST_READ, 0);
}

static unsigned bk_mb(void) { return (unsigned)(mw_bk_flash_bytes() >> 20); }

// The account's password, checked and counted like any other check.
// 0.3.27: recovery mode while the password cannot be checked (owner's ask):
// restore without it. Re-checked at every use, so a record that reads as
// valid again always asks for the password.
static bool s_bk_nopw = false;
static bool bk_nopw_ok(void) {
    return s_bk_nopw && mw_fw_recovery() && mw_device_auth_state() != MW_AUTH_SET;
}

static bool bk_password(void) {
    if (s_bk_nopw) return bk_nopw_ok();
    if (lockout_note()) return false;
    char pw[MW_DEVICE_PW_MAX + 1];
    memset(pw, 0, sizeof(pw));
    mw_err_t e = ask_password(TX(XSTR_PW_ENTER), pw, sizeof(pw));
    if (e == MW_OK) {
        mw_ui_progress(TX(XSTR_BK_TITLE), 0, TX(XSTR_PW_STAGE_CHECK));
        mw_flow_auth_progress_on(TX(XSTR_BK_TITLE));
        e = mw_device_auth_check(pw);
        mw_flow_auth_progress_off();
        mw_ui_progress_close();
        if (e != MW_OK) show_auth_error(e);
    }
    mw_memzero(pw, sizeof(pw));
    mw_session_wipe_input();
    return e == MW_OK;
}

static void bk_why_text(mw_bk_why_t w, const mw_bk_meta_t* m, char* out, size_t cap) {
    switch (w) {
    case MW_BK_OK:           snprintf(out, cap, "%s", TX(XSTR_BK_WHY_OK)); break;
    case MW_BK_OTHER_DEVICE: snprintf(out, cap, "%s", TX(XSTR_BK_WHY_OTHER)); break;
    case MW_BK_NO_KEY:       snprintf(out, cap, "%s", TX(XSTR_BK_WHY_NO_KEY)); break;
    case MW_BK_DAMAGED:      snprintf(out, cap, "%s", TX(XSTR_BK_WHY_DAMAGED)); break;
    case MW_BK_FLASH_SIZE:   snprintf(out, cap, TX(XSTR_BK_WHY_SIZE), (unsigned)(m->flash_bytes >> 20),
                                      bk_mb()); break;
    case MW_BK_SECURITY:     snprintf(out, cap, "%s", TX(XSTR_BK_WHY_SECURITY)); break;
    case MW_BK_LAYOUT:       snprintf(out, cap, "%s", TX(XSTR_BK_WHY_LAYOUT)); break;
    case MW_BK_EPOCH:        snprintf(out, cap, "%s", TX(XSTR_BK_WHY_EPOCH)); break;
    case MW_BK_DATA_FMT:     snprintf(out, cap, TX(XSTR_BK_WHY_FMT), m->version,
                                      mw_fw_self_info()->version); break;
    case MW_BK_SAME:         snprintf(out, cap, "%s", TX(XSTR_BK_WHY_SAME)); break;
    case MW_BK_BOOT_BAD:     snprintf(out, cap, "%s", TX(XSTR_BK_WHY_BOOT_BAD)); break;
    default:                 snprintf(out, cap, "%s", TX(XSTR_BK_WHY_NOT)); break;
    }
}

// Makes a copy (asks first). true: a verified copy is on the card.
bool mw_settings_backup_create(void) {
    char q[900];
    snprintf(q, sizeof(q), TX(XSTR_BK_CREATE_Q), bk_mb());
    if (!mw_ui_confirm(TX(XSTR_BK_TITLE), q, TX(XSTR_BK_NEW), T(STR_CANCEL))) return false;
    if (!bk_password()) return false;
    if (mw_sd_ensure() != MW_OK) {
        mw_sd_release();
        mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
        return false;
    }
    static mw_bk_file_t f;
    mw_bk_made_t made;
    bk_prog_start();
    const mw_err_t e = mw_bk_dev_create(bk_prog, &f, &made);
    mw_ui_progress_close();
    mw_sd_release();
    char msg[600];
    switch (e) {
    case MW_OK:
        snprintf(msg, sizeof(msg), TX(XSTR_BK_DONE), f.name);
        mw_ui_message(T(STR_SUCCESS), msg);
        return true;
    case MW_ERR_RANGE:
        snprintf(msg, sizeof(msg), TX(XSTR_BK_NO_ROOM), bk_mb() + 1);
        break;
    case MW_ERR_TOO_MANY:
        snprintf(msg, sizeof(msg), "%s", TX(XSTR_BK_TOO_MANY));
        break;
    case MW_ERR_CHECKSUM:
        snprintf(msg, sizeof(msg), TX(XSTR_BK_VERIFY_FAIL), (unsigned)made.bad_addr);
        break;
    default:
        snprintf(msg, sizeof(msg), TX(XSTR_BK_FAIL_IO), mw_err_str(e));
        break;
    }
    mw_ui_message(T(STR_ERR_GENERIC), msg);
    return false;
}

static void bk_check(const mw_bk_file_t* f) {
    MW_PSRAM_STATIC_OBJ(mw_bk_meta_t, m);
    mw_bk_why_t why = MW_BK_NOT_BACKUP;
    bk_prog_start();
    const mw_err_t e = mw_bk_dev_check(f, bk_prog, &m, &why);
    mw_ui_progress_close();
    char msg[400];
    if (e != MW_OK) snprintf(msg, sizeof(msg), TX(XSTR_BK_FAIL_IO), mw_err_str(e));
    else bk_why_text(why, &m, msg, sizeof(msg));
    mw_ui_message(f->name, msg);
}

static void bk_wipe(const mw_bk_file_t* f) {
    char q[500];
    snprintf(q, sizeof(q), TX(XSTR_BK_WIPE_Q), f->name, MW_BK_WIPE_PASSES);
    if (!mw_ui_confirm(TX(XSTR_BK_TITLE), q, TX(XSTR_BK_WIPE), T(STR_CANCEL))) return;
    s_bk_stage = s_bk_pm = -1;
    bk_prog(MW_BK_ST_WIPE, 0);
    const mw_err_t e = mw_bk_dev_wipe(f, bk_prog);
    mw_ui_progress_close();
    char msg[300];
    if (e == MW_OK) {
        snprintf(msg, sizeof(msg), TX(XSTR_BK_WIPED), f->name);
        mw_ui_message(T(STR_SUCCESS), msg);
    } else {
        snprintf(msg, sizeof(msg), TX(XSTR_BK_FAIL_IO), mw_err_str(e));
        mw_ui_message(T(STR_ERR_GENERIC), msg);
    }
}

static const char* bk_part_name(const mw_bk_meta_t* m, int i) {
    return (i >= 0 && i < m->nparts) ? m->part[i].label : "?";
}

static const char* bk_slot_ver(const mw_bk_meta_t* m, uint32_t addr) {
    for (int i = 0; i < m->nslots && i < 2; i++)
        if (m->slot[i].addr == addr && m->slot[i].has_info) return m->slot[i].version;
    return "?";
}

static void bk_restore(const mw_bk_file_t* f) {
    if (!mw_fw_recovery()) {
        // Nothing else may use the flash while it is written: recovery mode.
        if (!mw_ui_confirm(TX(XSTR_BK_TITLE), TX(XSTR_BK_NEED_RCV), TX(XSTR_BK_RCV_GO),
                           T(STR_CANCEL)))
            return;
        mw_sd_release();
        const mw_err_t e = mw_fw_start_recovery_here();
        if (e != MW_OK) {
            char m2[160];
            snprintf(m2, sizeof(m2), TX(XSTR_BK_FAIL_IO), mw_err_str(e));
            mw_ui_message(T(STR_ERR_GENERIC), m2);
            return;
        }
        mw_ui_message_timeout(TX(XSTR_RCV_TITLE), TX(XSTR_RCV_RESTARTING), 1200);
        mw_reboot();
        return;
    }
    MW_PSRAM_STATIC_OBJ(mw_bk_meta_t, m);
    static mw_bk_plan_t plan;
    mw_bk_why_t why = MW_BK_NOT_BACKUP;
    char msg[1200];
    // 1. The copy: this device's, whole, undamaged.
    bk_prog_start();
    mw_err_t e = mw_bk_dev_check(f, bk_prog, &m, &why);
    // 2. This device now, and what would change.
    if (e == MW_OK && why == MW_BK_OK) e = mw_bk_dev_plan(&m, bk_prog, &plan);
    mw_ui_progress_close();
    if (e != MW_OK) {
        snprintf(msg, sizeof(msg), TX(XSTR_BK_FAIL_IO), mw_err_str(e));
        mw_ui_message(T(STR_ERR_GENERIC), msg);
        return;
    }
    if (why == MW_BK_OK) why = plan.why;
    if (why != MW_BK_OK) {
        bk_why_text(why, &m, msg, sizeof(msg));
        mw_ui_message(f->name, msg);
        return;
    }
    // 3. What happens, said in full.
    char parts[160];
    size_t o = 0;
    parts[0] = 0;
    for (int k = 0; k < plan.norder && o + 20 < sizeof(parts); k++)
        o += (size_t)snprintf(parts + o, sizeof(parts) - o, "%s%s", k ? ", " : "",
                              bk_part_name(&m, plan.order[k]));
    const char* starts = plan.boot_check ? bk_slot_ver(&m, m.boot_addr)
                                         : mw_fw_self_info()->version;
    int n = snprintf(msg, sizeof(msg), TX(XSTR_BK_PLAN), f->name, m.version, parts,
                     (unsigned)((plan.write_bytes + 1023) / 1024), starts);
    if (plan.run_kept && n > 0 && (size_t)n < sizeof(msg))
        n += snprintf(msg + n, sizeof(msg) - (size_t)n, TX(XSTR_BK_PLAN_RUN),
                      mw_fw_self_info()->version);
    if (plan.boot_differs && n > 0 && (size_t)n < sizeof(msg))
        n += snprintf(msg + n, sizeof(msg) - (size_t)n, "%s", TX(XSTR_BK_PLAN_BOOT));
    if (n > 0 && (size_t)n < sizeof(msg))
        snprintf(msg + n, sizeof(msg) - (size_t)n, TX(XSTR_BK_RESTORE_W), f->name);
    if (!mw_ui_confirm(TX(XSTR_BK_TITLE), msg, TX(XSTR_BK_RESTORE), T(STR_CANCEL))) return;
    const int batt = mw_battery_percent();
    if (batt >= 0 && batt < 50 && !mw_usb_connected()) {
        snprintf(msg, sizeof(msg), TX(XSTR_FWU_INPLACE_BATT), batt);
        mw_ui_message(TX(XSTR_BK_TITLE), msg);
        return;
    }
    if (!mw_ui_confirm_code(TX(XSTR_BK_TITLE), TX(XSTR_BK_RESTORE_CODE))) return;
    if (!bk_password()) return;
    if (mw_sd_ensure() != MW_OK) {         // the password page may have taken a while
        mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
        return;
    }
    // 4. Written partition by partition; restart afterwards.
    int failed = -1;
    s_bk_stage = s_bk_pm = -1;
    bk_prog(MW_BK_ST_WRITE, 0);
    e = mw_bk_dev_restore(f, &m, &plan, bk_prog, &failed);
    mw_ui_progress_close();
    mw_sd_release();
    if (e == MW_OK) {
        mw_ui_message(T(STR_SUCCESS), TX(XSTR_BK_RESTORED));
        mw_reboot();
        return;
    }
    if (e == MW_ERR_SIGNATURE) {
        snprintf(msg, sizeof(msg), "%s", TX(XSTR_BK_WHY_BOOT_BAD));
    } else {
        snprintf(msg, sizeof(msg), TX(XSTR_BK_RESTORE_FAIL), bk_part_name(&m, failed),
                 mw_err_str(e), f->name);
    }
    mw_ui_message(T(STR_ERR_GENERIC), msg);
}

static void bk_file_menu(const mw_bk_file_t* f) {
    int focus = 0;
    for (;;) {
        enum { B_CHECK, B_RESTORE, B_WIPE };
        const char* items[3];
        const char* icons[3];
        bool danger[3] = { false, false, true };
        int act[3], n = 0;
        if (f->ours) {
            items[n] = TX(XSTR_BK_CHECK);   icons[n] = LV_SYMBOL_OK;      danger[n] = false; act[n++] = B_CHECK;
            items[n] = TX(XSTR_BK_RESTORE); icons[n] = LV_SYMBOL_REFRESH; danger[n] = false; act[n++] = B_RESTORE;
        }
        if (!s_bk_nopw) {        // nothing is removed without the password
            items[n] = TX(XSTR_BK_WIPE); icons[n] = LV_SYMBOL_TRASH; danger[n] = true; act[n++] = B_WIPE;
        }
        if (n == 0) return;
        MW_PSRAM_STATIC(char, sub, [300]);
        if (f->ours) snprintf(sub, sizeof(sub), TX(XSTR_BK_FILE_SUB), f->version,
                              (unsigned)(f->size >> 20));
        else         snprintf(sub, sizeof(sub), "%s", TX(XSTR_BK_WHY_OTHER));
        mw_menu_t mm;
        memset(&mm, 0, sizeof(mm));
        mm.title = f->name;
        mm.subtitle = sub;
        mm.items = items;
        mm.icons = icons;
        mm.danger = danger;
        mm.count = n;
        mm.initial = focus < n ? focus : 0;
        mm.back = true;
        mm.with_status = true;
        const int r = mw_ui_menu_run(&mm);
        if (r < 0) return;
        focus = r;
        if (mw_sd_ensure() != MW_OK) {
            mw_sd_release();
            mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
            return;
        }
        switch (act[r]) {
        case B_CHECK:   bk_check(f);   break;
        case B_RESTORE: bk_restore(f); break;
        case B_WIPE:    bk_wipe(f); mw_sd_release(); return;
        }
        mw_sd_release();
    }
}

static void backup_menu(bool rescue) {
    int focus = 0;
    for (;;) {
        if (mw_sd_ensure() != MW_OK) {
            mw_sd_release();
            mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
            return;
        }
        MW_PSRAM_STATIC(mw_bk_file_t, files, [MW_BK_MAX]);
        const int nf = mw_bk_list(files, MW_BK_MAX);
        mw_sd_release();
        MW_PSRAM_STATIC(char, labels, [MW_BK_MAX][64]);
        const char* items[MW_BK_MAX + 2];
        const char* icons[MW_BK_MAX + 2];
        int file_of[MW_BK_MAX + 2];       // row -> copy, -1: not a copy
        int n = 0;
        int new_row = -1;
        if (!rescue) {
            new_row = n; file_of[n] = -1;
            items[n] = TX(XSTR_BK_NEW); icons[n++] = LV_SYMBOL_PLUS;
        }
        for (int i = 0; i < nf; i++) {
            if (rescue && !files[i].ours) continue;     // only this device's
            file_of[n] = i;
            if (files[i].ours)
                snprintf(labels[i], sizeof(labels[i]), "%s  %s", files[i].name, files[i].version);
            else
                snprintf(labels[i], sizeof(labels[i]), TX(XSTR_BK_FOREIGN), files[i].name);
            items[n] = labels[i];
            icons[n++] = files[i].ours ? LV_SYMBOL_SD_CARD : LV_SYMBOL_WARNING;
        }
        // The long explanation lives behind its own row (a scrollable
        // message): as a subtitle it ate the screen on 240x320 and left the
        // rows only a thin scrolling strip.
        const int info_row = n;
        file_of[n] = -1;
        items[n] = TX(rescue ? XSTR_RCV_NOPW_WHY : XSTR_BK_INFO); icons[n++] = LV_SYMBOL_LIST;
        MW_PSRAM_STATIC(char, sub, [200]);
        if (rescue) snprintf(sub, sizeof(sub), "%s", TX(XSTR_BK_RESCUE_SUB));
        else        snprintf(sub, sizeof(sub), TX(XSTR_BK_SUB), bk_mb());
        mw_menu_t mm;
        memset(&mm, 0, sizeof(mm));
        mm.title = TX(XSTR_BK_TITLE);
        mm.subtitle = sub;
        mm.items = items;
        mm.icons = icons;
        mm.count = n;
        mm.initial = focus < n ? focus : 0;
        mm.back = true;
        mm.with_status = true;
        const int r = mw_ui_menu_run(&mm);
        if (r < 0) return;
        focus = r;
        if (rescue && !bk_nopw_ok()) return;     // the record reads as valid now
        if (r == new_row) (void)mw_settings_backup_create();
        else if (r == info_row) {
            MW_PSRAM_STATIC(char, info, [720]);   // the Russian text is about 450 bytes
            if (rescue) snprintf(info, sizeof(info), "%s", TX(XSTR_RCV_NOPW_INFO));
            else        snprintf(info, sizeof(info), TX(XSTR_BK_INFO_TEXT), bk_mb());
            mw_ui_message(TX(XSTR_BK_TITLE), info);
        }
        else if (file_of[r] >= 0) bk_file_menu(&files[file_of[r]]);
    }
}

void mw_settings_backup(void) {
    s_bk_nopw = false;
    backup_menu(false);
}

void mw_settings_backup_rescue(void) {
    if (!mw_fw_recovery() || mw_device_auth_state() == MW_AUTH_SET) return;
    MW_LOGE("backup", "recovery without a checkable password: restore only");
    s_bk_nopw = true;
    backup_menu(true);
    s_bk_nopw = false;
}

// ---------------------------------------------------------------------------
//  The Chrome extension kept on the device (0.3.58, wallet/ext_pack.h).
//  Public files: no password is asked.
// ---------------------------------------------------------------------------
static int s_ext_stage = -1, s_ext_pm = -1;
static void ext_prog(int stage, int pm) {
    pm = pm / 20 * 20;                            // the page only when it moves
    if (stage == s_ext_stage && pm == s_ext_pm) return;
    s_ext_stage = stage;
    s_ext_pm = pm;
    mw_ui_activity_kick();                        // no autolock half-way
    mw_xstr_id_t t = XSTR_EXT_ST_CHECK;
    switch (stage) {
    case MW_EXT_ST_STORE:  t = XSTR_EXT_ST_STORE;  break;
    case MW_EXT_ST_CARD:   t = XSTR_EXT_ST_CARD;   break;
    case MW_EXT_ST_VERIFY: t = XSTR_EXT_ST_VERIFY; break;
    default: break;
    }
    mw_ui_progress(TX(XSTR_EXT_TITLE), pm, TX(t));
}

static bool ext_card(void) {
    if (mw_sd_ensure() == MW_OK) return true;
    mw_sd_release();
    mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
    return false;
}

static void ext_error(mw_err_t e, bool store) {
    MW_PSRAM_STATIC(char, msg, [600]);
    switch (e) {
    case MW_ERR_CHECKSUM: snprintf(msg, sizeof(msg), "%s", TX(XSTR_EXT_BAD)); break;
    case MW_ERR_RANGE:
        if (store) snprintf(msg, sizeof(msg), "%s", TX(XSTR_EXT_NO_ROOM));
        else snprintf(msg, sizeof(msg), TX(XSTR_EXT_SD_FULL),
                      (unsigned)(mw_ext_write_size() / 1000000u + 1));
        break;
    case MW_ERR_VERSION:
        snprintf(msg, sizeof(msg), TX(XSTR_EXT_STORED_RAW), MW_EXT_FILE_PFX, MW_EXT_VERSION,
                 MW_EXT_FILE_SFX);
        break;
    default: snprintf(msg, sizeof(msg), TX(XSTR_EXT_FAIL), mw_err_str(e)); break;
    }
    mw_ui_message(T(STR_ERR_GENERIC), msg);
}

// The archive on the (mounted) card; says what is wrong when there is none.
static bool ext_find(char* name, size_t cap) {
    const mw_err_t e = mw_ext_find(name, cap);
    if (e == MW_OK) return true;
    mw_sd_release();
    MW_PSRAM_STATIC(char, msg, [300]);
    if (e == MW_ERR_VERSION) snprintf(msg, sizeof(msg), TX(XSTR_EXT_OTHER_VER), MW_EXT_VERSION);
    else snprintf(msg, sizeof(msg), TX(XSTR_EXT_NOT_FOUND), MW_EXT_FILE_PFX, MW_EXT_VERSION,
                  MW_EXT_FILE_SFX);
    mw_ui_message(TX(XSTR_EXT_TITLE), msg);
    return false;
}

static void ext_load(void) {
    char name[MW_SD_ENTRY_NAME];
    if (!ext_card() || !ext_find(name, sizeof(name))) return;
    s_ext_stage = s_ext_pm = -1;
    const mw_err_t e = mw_ext_store(name, ext_prog);
    mw_ui_progress_close();
    mw_sd_release();
    if (e != MW_OK) { ext_error(e, true); return; }
    char msg[300];
    snprintf(msg, sizeof(msg), TX(XSTR_EXT_LOADED), MW_EXT_VERSION);
    mw_ui_message(T(STR_SUCCESS), msg);
}

void mw_settings_ext_staged(void) {
    if (!mw_ext_staged()) return;
    s_ext_stage = s_ext_pm = -1;
    const mw_err_t e = mw_ext_store_staged(ext_prog);
    mw_ui_progress_close();
    if (e != MW_OK) { ext_error(e, true); return; }
    char msg[300];
    snprintf(msg, sizeof(msg), TX(XSTR_EXT_LOADED), MW_EXT_VERSION);
    mw_ui_message(TX(XSTR_EXT_TITLE), msg);
}

static void ext_check(void) {
    char name[MW_SD_ENTRY_NAME];
    if (!ext_card() || !ext_find(name, sizeof(name))) return;
    s_ext_stage = s_ext_pm = -1;
    const mw_err_t e = mw_ext_check_card(name, ext_prog);
    mw_ui_progress_close();
    mw_sd_release();
    if (e != MW_OK) { ext_error(e, false); return; }
    char msg[200];
    snprintf(msg, sizeof(msg), TX(XSTR_EXT_CHECKED), MW_EXT_VERSION);
    mw_ui_message(T(STR_SUCCESS), msg);
}

static void ext_write(void) {
    MW_PSRAM_STATIC(char, msg, [600]);
    if (!ext_card()) return;
    snprintf(msg, sizeof(msg), TX(XSTR_EXT_WRITE_Q), MW_EXT_FILE_PFX, MW_EXT_VERSION, MW_EXT_FILE_SFX);
    if (!mw_ui_confirm(TX(XSTR_EXT_TITLE), msg, T(STR_NEXT), T(STR_CANCEL))) {
        mw_sd_release();
        return;
    }
    s_ext_stage = s_ext_pm = -1;
    const mw_err_t e = mw_ext_write_card(ext_prog);
    mw_ui_progress_close();
    mw_sd_release();
    if (e != MW_OK) { ext_error(e, false); return; }
    snprintf(msg, sizeof(msg), TX(XSTR_EXT_WRITTEN), MW_EXT_FILE_PFX, MW_EXT_VERSION, MW_EXT_FILE_SFX);
    mw_ui_message(T(STR_SUCCESS), msg);
}

void mw_settings_ext_write(void) {
    if (mw_ext_embedded() || (mw_ext_can_store() && mw_ext_state() == MW_EXT_STORED)) ext_write();
    else mw_settings_ext();
}

void mw_settings_ext(void) {
    enum { E_LOAD, E_WRITE, E_CHECK, E_REMOVE, E_INFO };
    int focus = 0;
    for (;;) {
        const bool fw = mw_ext_embedded();
        const bool keep = mw_ext_can_store() && !fw;
        // With the archive inside the firmware one kept before is only in the way.
        const mw_ext_state_t st = mw_ext_can_store() ? mw_ext_state() : MW_EXT_NONE;
        const char* items[5];
        const char* icons[5];
        int act[5];
        int n = 0;
        if (fw || st == MW_EXT_STORED) {
            items[n] = TX(XSTR_EXT_WRITE); icons[n] = LV_SYMBOL_SD_CARD; act[n++] = E_WRITE;
        } else if (keep) {
            items[n] = TX(XSTR_EXT_LOAD); icons[n] = LV_SYMBOL_DOWNLOAD; act[n++] = E_LOAD;
        }
        items[n] = TX(XSTR_EXT_CHECK); icons[n] = LV_SYMBOL_OK; act[n++] = E_CHECK;
        if (st != MW_EXT_NONE) {
            items[n] = TX(XSTR_EXT_REMOVE); icons[n] = LV_SYMBOL_TRASH; act[n++] = E_REMOVE;
        }
        items[n] = TX(XSTR_EXT_INFO); icons[n] = LV_SYMBOL_LIST; act[n++] = E_INFO;
        char sub[160];
        snprintf(sub, sizeof(sub), TX(fw ? XSTR_EXT_SUB_FW : !keep ? XSTR_EXT_SUB_CARD :
                                      st == MW_EXT_STORED ? XSTR_EXT_SUB_HAVE :
                                      st == MW_EXT_OLD ? XSTR_EXT_SUB_OLD : XSTR_EXT_SUB_NONE),
                 MW_EXT_VERSION);
        mw_menu_t mm;
        memset(&mm, 0, sizeof(mm));
        mm.title = TX(XSTR_EXT_TITLE);
        mm.subtitle = sub;
        mm.items = items;
        mm.icons = icons;
        mm.count = n;
        mm.initial = focus < n ? focus : 0;
        mm.back = true;
        mm.with_status = true;
        const int r = mw_ui_menu_run(&mm);
        if (r < 0) return;
        focus = r;
        switch (act[r]) {
        case E_LOAD:   ext_load();       break;
        case E_WRITE:  ext_write();     break;
        case E_CHECK:  ext_check();      break;
        case E_REMOVE:
            if (mw_ui_confirm(TX(XSTR_EXT_TITLE), TX(XSTR_EXT_REMOVE_Q), TX(XSTR_EXT_REMOVE),
                              T(STR_CANCEL))) {
                const mw_err_t e = mw_ext_remove();
                if (e != MW_OK) ext_error(e, true);
                else mw_ui_message(TX(XSTR_EXT_TITLE), TX(XSTR_EXT_REMOVED));
            }
            break;
        default: {
            MW_PSRAM_STATIC(char, info, [900]);
            snprintf(info, sizeof(info), TX(XSTR_EXT_INFO_TEXT), MW_EXT_VERSION);
            mw_ui_message(TX(XSTR_EXT_TITLE), info);
            break;
        }
        }
    }
}

// 0.3.29 (owner's ask): Format SD = erase the whole card, read it all back
// (blank?), then a new FAT; the progress page (with the logo) all the way.
static int s_fmt_stage = -1, s_fmt_pm = -1;
static uint32_t s_fmt_kick_ms = 0;
static bool fmt_prog(int stage, int pm) {
    // The format runs for minutes to hours: no autolock meanwhile (it cut a
    // read-back short and left the card without a file system, 0.3.29).
    const uint32_t now = mw_millis();
    if (now - s_fmt_kick_ms >= 5000) {
        s_fmt_kick_ms = now;
        mw_ui_activity_kick();
    }
    pm = pm / 5 * 5;                              // the page only when it moves
    if (stage != s_fmt_stage || pm != s_fmt_pm) {
        s_fmt_stage = stage;
        s_fmt_pm = pm;
        const mw_xstr_id_t t = stage == MW_SD_FMT_ERASE  ? XSTR_FMT_ST_ERASE
                             : stage == MW_SD_FMT_VERIFY ? XSTR_FMT_ST_VERIFY
                             : stage == MW_SD_FMT_RANDOM ? XSTR_FMT_ST_RANDOM
                                                         : XSTR_FMT_ST_MKFS;
        mw_ui_progress(T(STR_SETTINGS_FORMAT_SD), pm, TX(t));
    }
    return !mw_ui_progress_cancelled();           // Cancel: check and random fill skipped
}

// 0.3.32 (owner): after the format a debug page with the details of every
// step. It stays until the user closes it: the autolock is off meanwhile
// (and for the result message before it). ASCII only, monospace.
static const char* fmt_stage_name(int st) {
    return st == MW_SD_FMT_ERASE ? "ERASE" : st == MW_SD_FMT_VERIFY ? "VERIFY"
         : st == MW_SD_FMT_RANDOM ? "RANDOM" : st == MW_SD_FMT_MKFS ? "FAT" : "-";
}
static void fmt_put_time(char* out, size_t cap, uint32_t ms) {
    const uint32_t s = ms / 1000u;
    if (s >= 3600u)
        snprintf(out, cap, "%u:%02u:%02u", (unsigned)(s / 3600u), (unsigned)(s / 60u % 60u),
                 (unsigned)(s % 60u));
    else
        snprintf(out, cap, "%u.%01u s", (unsigned)s, (unsigned)(ms % 1000u / 100u));
}
// MB/s * 10 for `sectors` in `ms`.
static unsigned fmt_rate10(uint32_t sectors, uint32_t ms) {
    if (!ms) return 0;
    return (unsigned)((uint64_t)sectors * 512u * 10u / 1048576u * 1000u / ms);
}
static void sd_format_debug(mw_err_t e, const mw_sd_format_report_t* r, uint32_t ms_total) {
    MW_PSRAM_STATIC(char, body, [1600]);
    char t[24];
    size_t n = 0;
    body[0] = 0;
    auto put = [&](const char* fmt, ...) {
        if (n + 1 >= sizeof(body)) return;
        va_list ap;
        va_start(ap, fmt);
        const int k = vsnprintf(body + n, sizeof(body) - n, fmt, ap);
        va_end(ap);
        if (k > 0) n += (size_t)k < sizeof(body) - n ? (size_t)k : sizeof(body) - n - 1;
    };
    static const char* const bus[] = { "?", "SDMMC 4-bit", "SDMMC 1-bit", "SPI" };
    static const char* const card[] = { "?", "MMC", "SDSC", "SDHC/XC" };
    static const char* const fst[] = { "?", "FAT12", "FAT16", "FAT32", "exFAT" };
    put("fw %s\n", MW_FIRMWARE_VERSION);
    put("result: %s\n", mw_err_str(e));
    fmt_put_time(t, sizeof t, ms_total);
    put("total: %s\n", t);
    if (r->cancel_stage >= 0)
        put("cancel: %s %u.%u%%\n", fmt_stage_name(r->cancel_stage),
            (unsigned)(r->cancel_permille / 10), (unsigned)(r->cancel_permille % 10));
    else
        put("cancel: no\n");

    put("\n-- card --\n");
    put("type: %s\n", card[r->card_type < 4 ? r->card_type : 0]);
    if (r->card_name[0]) put("name: %.7s mfg 0x%02X\n", r->card_name, (unsigned)r->card_mfg);
    put("size: %u MB\n", (unsigned)(r->sectors >> 11));
    put("sectors: %u\n", (unsigned)r->sectors);
    put("bus: %s\n", bus[r->bus < 4 ? r->bus : 0]);
    put("clock: %u kHz\n", (unsigned)r->bus_khz);
    put("block: %u sect\n", (unsigned)r->buf_sectors);

    put("\n-- 1 ERASE --\n");
    put("status: %s\n", r->erased ? "OK" : mw_err_str((mw_err_t)r->erase_err));
    put("ranges: %u x 256 MB\n", (unsigned)r->erase_cmds);
    if (!r->erased && r->erase_cmds) put("fail at: sect %u\n", (unsigned)r->erase_fail_at);
    fmt_put_time(t, sizeof t, r->ms_erase);
    put("time: %s\n", t);

    put("\n-- 2 VERIFY (blank) --\n");
    if (!r->erased) {
        put("not run (no erase)\n");
    } else if (!r->checked && !r->read_errors) {
        put("not run (cancel)\n");
    } else {
        put("read: %u / %u sect\n", (unsigned)r->checked, (unsigned)r->sectors);
        put("all 0x00: %u\n", (unsigned)r->zero_sectors);
        put("all 0xFF: %u\n", (unsigned)r->ff_sectors);
        put("not blank: %u\n", (unsigned)r->nonblank);
        if (r->nonblank) put("first: sect %u\n", (unsigned)r->first_nonblank);
        put("read err: %u\n", (unsigned)r->read_errors);
        if (r->read_errors) put("first: sect %u\n", (unsigned)r->first_read_error);
        put("complete: %s\n", r->verified ? "yes" : "no");
        fmt_put_time(t, sizeof t, r->ms_verify);
        const unsigned v = fmt_rate10(r->checked, r->ms_verify);
        put("time: %s\n", t);
        put("speed: %u.%u MB/s\n", v / 10, v % 10);
    }

    put("\n-- 3 RANDOM --\n");
    if (!r->reseeds) {
        put("not run (cancel)\n");
    } else {
        put("written: %u / %u sect\n", (unsigned)r->random_written, (unsigned)r->sectors);
        put("write err: %u\n", (unsigned)r->write_errors);
        if (r->write_errors) put("first: sect %u\n", (unsigned)r->first_write_error);
        put("TRNG reseeds: %u\n", (unsigned)r->reseeds);
        put("reseed fails: %u\n", (unsigned)r->reseed_fails);
        put("complete: %s\n", r->random_full ? "yes" : "no");
        fmt_put_time(t, sizeof t, r->ms_random);
        const unsigned v = fmt_rate10(r->random_written, r->ms_random);
        put("time: %s\n", t);
        put("speed: %u.%u MB/s\n", v / 10, v % 10);
    }

    put("\n-- 4 FAT --\n");
    if (r->mkfs_fr < 0) put("f_mkfs: not run\n");
    else                put("f_mkfs: FR %d%s\n", (int)r->mkfs_fr, r->mkfs_fr == 0 ? " (OK)" : "");
    if (r->mount_err == -1) put("mount: not run\n");
    else                    put("mount: %s\n", mw_err_str((mw_err_t)r->mount_err));
    if (r->fs_type) {
        put("fs: %s\n", fst[r->fs_type < 5 ? r->fs_type : 0]);
        put("cluster: %u KB\n", (unsigned)(r->cluster_bytes / 1024u));
        put("free: %u MB\n", (unsigned)(r->free_bytes >> 20));
    }
    fmt_put_time(t, sizeof t, r->ms_mkfs);
    put("time: %s\n", t);
    mw_ui_text_view(TX(XSTR_FMT_DEBUG), body);
}

// mounted: the card is mounted already (mw_sd_init_formatting() for a card
// without a file system); otherwise a fresh mount first.
static void sd_format_run(bool mounted) {
    mw_sd_format_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.cancel_stage = -1;
    rep.mkfs_fr = -1;
    rep.mount_err = -1;
    const uint32_t t_start = mw_millis();
    s_fmt_stage = s_fmt_pm = -1;
    s_fmt_kick_ms = mw_millis();
    mw_ui_activity_kick();
    mw_ui_progress_cancellable(true);
    (void)fmt_prog(MW_SD_FMT_ERASE, 0);
    const mw_err_t e = (mounted || mw_sd_ensure() == MW_OK) ? mw_sd_format_ex(fmt_prog, &rep)
                                                            : MW_ERR_IO;
    mw_ui_progress_close();
    mw_ui_progress_cancellable(false);
    mw_sd_release();          // flush and unmount before the message
    const uint32_t t_total = mw_millis() - t_start;
    // 0.3.32: the result and the debug page stay until the user closes them.
    const bool armed = mw_ui_autolock_armed();
    if (armed) mw_ui_autolock_arm(false);
    MW_LOGI("settings", "SD format -> %s (erased %d, checked %u/%u, non-blank %u, read errors %u, "
            "random %u%s, write errors %u, reseed fails %u)",
            mw_err_str(e), (int)rep.erased, (unsigned)rep.checked, (unsigned)rep.sectors,
            (unsigned)rep.nonblank, (unsigned)rep.read_errors, (unsigned)rep.random_written,
            rep.random_full ? " full" : "", (unsigned)rep.write_errors, (unsigned)rep.reseed_fails);
    if (e != MW_OK) {
        mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
        sd_format_debug(e, &rep, t_total);
        if (armed) { mw_ui_activity_kick(); mw_ui_autolock_arm(true); }
        return;
    }
    char msg[500];
    int n;
    if (!rep.erased)
        n = snprintf(msg, sizeof(msg), "%s", TX(XSTR_FMT_NOERASE));
    else if (rep.nonblank)
        n = snprintf(msg, sizeof(msg), TX(XSTR_FMT_DIRTY), (unsigned)rep.nonblank,
                     (unsigned)rep.first_nonblank);
    else if (rep.read_errors)
        n = snprintf(msg, sizeof(msg), "%s", TX(XSTR_FMT_DONE));
    else if (!rep.verified)                       // cancelled
        n = snprintf(msg, sizeof(msg), TX(XSTR_FMT_SKIPPED), (unsigned)(rep.checked >> 11),
                     (unsigned)(rep.sectors >> 11), (unsigned)rep.nonblank);
    else
        n = snprintf(msg, sizeof(msg), TX(XSTR_FMT_OK), (unsigned)(rep.checked >> 11));
    if (rep.read_errors && n > 0 && (size_t)n < sizeof(msg))
        n += snprintf(msg + n, sizeof(msg) - (size_t)n, TX(XSTR_FMT_RDERR), (unsigned)rep.read_errors);
    // Step 3: the whole card written with random data.
    if (n > 0 && (size_t)n < sizeof(msg)) {
        if (rep.random_full)
            n += snprintf(msg + n, sizeof(msg) - (size_t)n, TX(XSTR_FMT_RND_FULL),
                          (unsigned)(rep.sectors >> 11));
        else
            n += snprintf(msg + n, sizeof(msg) - (size_t)n, TX(XSTR_FMT_RND_PART),
                          (unsigned)(rep.random_written >> 11), (unsigned)(rep.sectors >> 11));
    }
    if (rep.write_errors && n > 0 && (size_t)n < sizeof(msg))
        snprintf(msg + n, sizeof(msg) - (size_t)n, TX(XSTR_FMT_WRERR), (unsigned)rep.write_errors);
    const bool good = rep.erased && rep.verified && !rep.nonblank && rep.random_full && !rep.write_errors;
    mw_ui_message(good ? T(STR_SUCCESS) : T(STR_SETTINGS_FORMAT_SD), msg);
    sd_format_debug(e, &rep, t_total);
    if (armed) { mw_ui_activity_kick(); mw_ui_autolock_arm(true); }
}

// Burning the eFuses that lock JTAG and the download modes (v0.3).
static void lock_flashing(void) {
    if (!mw_secure_flashing_locked() && !lock_layout_ok()) return;
    static const mw_xstr_id_t warn[] = { XSTR_JTAG_W1, XSTR_JTAG_W2, XSTR_JTAG_W3 };
    static const efuse_lock_t L = { XSTR_JTAG_LOCK, XSTR_JTAG_DONE, XSTR_JTAG_LOCKED,
                                    warn, 3, mw_secure_flashing_locked,
                                    mw_secure_lock_flashing,
                                    "locking JTAG and the download modes" };
    efuse_lock_run(&L);
}

// 0.3.6: flashing only with the BOOT button held (JTAG off, no download
// mode from software).
static void lock_boot_only(void) {
    static const mw_xstr_id_t warn[] = { XSTR_BOOTONLY_W1, XSTR_BOOTONLY_W2, XSTR_JTAG_W3 };
    static const efuse_lock_t L = { XSTR_BOOTONLY, XSTR_BOOTONLY_DONE, XSTR_BOOTONLY_ALREADY,
                                    warn, 3, mw_secure_boot_only_locked,
                                    mw_secure_lock_boot_only,
                                    "flashing only with BOOT: JTAG and forced download off" };
    efuse_lock_run(&L);
}

// ---------------------------------------------------------------------------
void mw_screen_settings_run(void) {
    s_set.s = *mw_ui_settings();
    s_group = -1;
    s_group_focus = 0;
    mw_ui_focus_remember(MW_FOCUS_SETTINGS, 0);

    for (;;) {
        if (mw_wallet_store_account_name(s_account, sizeof(s_account)) != MW_OK)
            s_account[0] = 0;
        s_balance_on = !(mw_wallet_store_opts() & MW_ACC_OPT_NO_BALANCE);
        s_flash_locked = mw_secure_flashing_locked();
        s_boot_only = s_flash_locked || mw_secure_boot_only_locked();
        s_pt_update = mw_pt_update_available();
        s_efc_state = mw_efc_state(&s_efc_why);
        s_efc_left  = mw_efc_left();
        const int32_t action = mw_ui_modal_call(settings_build, &s_set);
        bool dirty = false;

        // 0.3.21 groups: open one, or step back from one to the list.
        if (action >= SET_GROUP_BASE && action < SET_GROUP_BASE + SETG_COUNT) {
            s_group = s_group_focus = (int)(action - SET_GROUP_BASE);
            mw_ui_focus_remember(MW_FOCUS_SETTINGS, 0);
            continue;
        }
        if (action == SET_BACK && s_group >= 0) {
            s_group = -1;
            mw_ui_focus_remember(MW_FOCUS_SETTINGS, s_group_focus);
            continue;
        }

        switch (action) {

        case SET_KB: {
            const char* items[] = { TX(XSTR_KB_FULL), TX(XSTR_KB_SCROLL) };
            const int i = mw_ui_choose(T(STR_SETTINGS_KEYBOARD), items, 2,
                                       (int)s_set.s.keyboard);
            if (i >= 0) { s_set.s.keyboard = (keyboard_type_t)i; dirty = true; }
            break;
        }

        case SET_LAYOUT: {
            const char* items[] = { TX(XSTR_KB_QWERTY), TX(XSTR_KB_ABC) };
            const int i = mw_ui_choose(TX(XSTR_KB_LAYOUT), items, 2,
                                       (int)s_set.s.kb_layout);
            if (i >= 0) { s_set.s.kb_layout = (kb_layout_t)i; dirty = true; }
            break;
        }

        case SET_BRIGHT:
            if (brightness_dialog(&s_set.s.brightness)) dirty = true;
            break;

        case SET_ROTATE: {
            char        labels[4][16];
            const char* items[4];
            for (int i = 0; i < 4; i++) {
                snprintf(labels[i], sizeof(labels[i]), TX(XSTR_ROT_DEG), 90 * i);
                items[i] = labels[i];
            }
            const uint8_t cur = (uint8_t)(s_set.s.rotation & 3);
            const int i = mw_ui_choose(TX(XSTR_ROTATION), items, 4, (int)cur);
            if (i >= 0 && (uint8_t)i != cur && rotation_try(cur, (uint8_t)i)) {
                s_set.s.rotation = (uint8_t)i;
                dirty = true;
            }
            break;
        }

        case SET_AUDIO_VOL: {
            // 10 % steps; the exchange starts quiet anyway (§8.4), this is
            // only the ceiling: L_max = -5.9 + 20 lg(p / 100) dBFS RMS.
            char        labels[10][24];
            const char* items[10];
            const unsigned cur = mw_audio_vol_pct(s_set.s.audio_vol);
            int sel = 6;
            for (int k = 0; k < 10; k++) {
                const unsigned p = 10u * (unsigned)(k + 1);
                snprintf(labels[k], sizeof(labels[k]), "%u%% (%d dBFS)%s", p,
                         (int)lrintf(cpa1_max_level_dbfs(p)),
                         p == MW_AUDIO_MAX_VOL_PCT ? " *" : "");
                items[k] = labels[k];
                if (p == cur) sel = k;
            }
            const int i = mw_ui_choose(TX(XSTR_AU_MAX_VOL), items, 10, sel);
            if (i >= 0 && 10u * (unsigned)(i + 1) != cur) {
                s_set.s.audio_vol = (uint8_t)(10 * (i + 1));
                MW_LOGI("settings", "sound exchange max volume %u%%", (unsigned)s_set.s.audio_vol);
                dirty = true;
            }
            break;
        }

        case SET_BLE_PWR: {
            const char* items[3] = { TX(XSTR_BLE_PWR_LOW), TX(XSTR_BLE_PWR_NORMAL), TX(XSTR_BLE_PWR_HIGH) };
            static const uint8_t vals[3] = { MW_BLE_PWR_LOW, MW_BLE_PWR_NORMAL, MW_BLE_PWR_HIGH };
            const unsigned cur = mw_ble_power_of(s_set.s.ble_opts);
            const int sel = cur == MW_BLE_PWR_LOW ? 0 : cur == MW_BLE_PWR_HIGH ? 2 : 1;
            const int i = mw_ui_choose(TX(XSTR_BLE_PWR), items, 3, sel);
            if (i >= 0 && i != sel) {
                s_set.s.ble_opts = (uint8_t)((s_set.s.ble_opts & ~3u) | vals[i]);
                MW_LOGI("settings", "bluetooth power %u", (unsigned)vals[i]);
                dirty = true;
            }
            break;
        }

        case SET_PAIRS:
            pairs_page();
            break;

        case SET_BLE_NAME: {
            const char* items[2] = { TX(XSTR_BLE_NAME_ID), TX(XSTR_BLE_NAME_NOID) };
            const int sel = mw_ble_no_id(s_set.s.ble_opts) ? 1 : 0;
            const int i = mw_ui_choose(TX(XSTR_BLE_NAME), items, 2, sel);
            if (i >= 0 && i != sel) {
                s_set.s.ble_opts = (uint8_t)(i ? (s_set.s.ble_opts | MW_BLE_OPT_NO_ID)
                                               : (s_set.s.ble_opts & ~MW_BLE_OPT_NO_ID));
                MW_LOGI("settings", "bluetooth name %s", i ? "without ID" : "with ID");
                dirty = true;
            }
            break;
        }

        case SET_LOGO: {
            // The built-in ones (shown before a login, and after one when
            // there is no own logo), then the own logo's menu.
            const char* items[MW_LOGO_PICKS + 1];
            int         picks[MW_LOGO_PICKS + 1];
            int         n = 0, sel = 0;
            const int   cur = (s_set.s.logo != MW_LOGO_PICK_DEFAULT &&
                               mw_ui_logo_available(s_set.s.logo)) ? (int)s_set.s.logo
                                                                   : mw_ui_logo_pick();
            for (int k = 0; k < MW_LOGO_PICKS; k++) {
                if (!mw_ui_logo_available(s_logo_picks[k])) continue;
                if (s_logo_picks[k] == cur) sel = n;
                picks[n]   = s_logo_picks[k];
                items[n++] = logo_name(s_logo_picks[k]);
            }
            if (MW_LOGO_HAS_CUSTOM) {
                picks[n]   = -1;
                items[n++] = TX(XSTR_LOGO_OWN_ITEM);
            }
            const int i = mw_ui_choose(TX(XSTR_LOGO), items, n, sel);
            if (i >= 0 && picks[i] < 0) {
                mw_ui_logo_custom_menu();
            } else if (i >= 0 && picks[i] != cur) {
                s_set.s.logo = (uint8_t)picks[i];
                dirty = true;
            }
            break;
        }

        case SET_AUTOLOCK: {
            static const uint16_t mins[] = { 0, 1, 2, 5, 10, 30 };
            char        labels[6][16];
            const char* items[6];
            for (int i = 0; i < 6; i++) {
                if (mins[i] == 0) snprintf(labels[i], sizeof(labels[i]), "%s",
                                           TX(XSTR_NO));
                else snprintf(labels[i], sizeof(labels[i]), TX(XSTR_MINUTES),
                              (int)mins[i]);
                items[i] = labels[i];
            }
            int cur = 3;
            for (int i = 0; i < 6; i++) if (mins[i] == s_set.s.autolock_min) cur = i;
            const int i = mw_ui_choose(T(STR_SETTINGS_AUTOLOCK), items, 6, cur);
            if (i >= 0) { s_set.s.autolock_min = mins[i]; dirty = true; }
            break;
        }

        case SET_CALIB: {
            mw_ui_message(T(STR_SETTINGS_CALIBRATE), TX(XSTR_CALIB_PROMPT));
            int32_t coeffs[6];
            // The LVGL lock keeps the UI task from polling the panel and
            // flushing over the targets; it is released before any message.
            mw_ui_lock();
            const mw_err_t e = mw_touch_calibrate(coeffs);
#if LVGL_VERSION_MAJOR >= 9
            lv_obj_invalidate(lv_screen_active());
#else
            lv_obj_invalidate(lv_scr_act());
#endif
            mw_ui_unlock();
            if (e == MW_OK) {
                // mw_touch_calibrate() stored coefficients, flag and geometry
                // tag; take the whole record so the save below keeps the tag.
                mw_settings_t st;
                if (mw_settings_load(&st) == MW_OK) {
                    memcpy(s_set.s.touch_calib, st.touch_calib,
                           sizeof(s_set.s.touch_calib));
                    s_set.s.touch_calibrated = st.touch_calibrated;
                    memcpy(s_set.s.touch_cal_tag, st.touch_cal_tag,
                           sizeof(s_set.s.touch_cal_tag));
                } else {
                    memcpy(s_set.s.touch_calib, coeffs, sizeof(coeffs));
                    s_set.s.touch_calibrated = true;
                }
                dirty = true;
                mw_ui_message_timeout(T(STR_SETTINGS_CALIBRATE),
                                      TX(XSTR_CALIB_DONE), 2000);
            } else {
                MW_LOGE("settings", "touch calibration failed: %s", mw_err_str(e));
                mw_ui_message(T(STR_ERR_GENERIC),
                              e == MW_ERR_RANGE ? TX(XSTR_CALIB_FAILED) : mw_err_str(e));
            }
            break;
        }

        case SET_TOUCH_TEST:
            touch_test_run();
            break;

        case SET_FORMAT:
            // Fresh mount: the card may have been swapped since boot.
            if (mw_sd_ensure() == MW_OK) {
                if (mw_ui_confirm_code(T(STR_SETTINGS_FORMAT_SD), TX(XSTR_FORMAT_SD_Q)))
                    sd_format_run(false);
            } else if (mw_sd_present_raw() &&
                       mw_ui_confirm_code(T(STR_SETTINGS_FORMAT_SD), TX(XSTR_FORMAT_NOFS_Q))) {
                // 0.3.29: a card that does not mount (no or a broken file
                // system): the mount itself creates a FAT, then as usual.
                mw_ui_progress(T(STR_SETTINGS_FORMAT_SD), 0, TX(XSTR_FMT_ST_MKFS));
                const mw_err_t me = mw_sd_init_formatting();
                mw_ui_progress_close();
                if (me == MW_OK) sd_format_run(true);
                else mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_FORMAT_NOFS_FAIL));
            } else if (!mw_sd_present_raw()) {
                mw_ui_message(T(STR_ERR_GENERIC), T(STR_NO_SD));
            }
            mw_sd_release();
            break;

        case SET_LANG: {
#if MW_UI_HAS_CYRILLIC_FONT
            const char* items[] = { TX(XSTR_LANG_RU), TX(XSTR_LANG_EN) };
            const int i = mw_ui_choose(TX(XSTR_SETTINGS_LANG), items, 2,
                                       (int)mw_i18n_get());
            if (i >= 0) mw_i18n_set((mw_lang_t)i);
#else
            const char* items[] = { TX(XSTR_LANG_EN) };
            if (mw_ui_choose(TX(XSTR_SETTINGS_LANG), items, 1, 0) >= 0) {
                mw_i18n_set(MW_LANG_EN);
            }
#endif
            break;
        }

        case SET_NET: {
            const char* items[] = { TX(XSTR_NET_MAIN), TX(XSTR_NET_TEST),
                                    TX(XSTR_NET_STAGE) };
            const int i = mw_ui_choose(TX(XSTR_SETTINGS_NETWORK), items, 3,
                                       (int)s_set.s.network);
            if (i >= 0) { s_set.s.network = (mw_network_t)i; dirty = true; }
            break;
        }

        case SET_DEBUG: {
            const char* items[] = { TX(XSTR_OFF), TX(XSTR_ON) };
            const int i = mw_ui_choose(TX(XSTR_DEBUG_LOG), items, 2,
                                       s_set.s.debug_log ? 1 : 0);
            if (i >= 0) {
                s_set.s.debug_log = (i == 1);
                mw_log_set_debug(s_set.s.debug_log);
                MW_LOGI("settings", "debug log %s", s_set.s.debug_log ? "on" : "off");
                dirty = true;
            }
            break;
        }

        case SET_GAME: {
            const char* items[] = { TX(XSTR_OFF), TX(XSTR_ON) };
            const int i = mw_ui_choose(TX(XSTR_SET_GAME), items, 2, s_set.s.game ? 1 : 0);
            if (i == 1 && !s_set.s.game) {
                // Turned on only after the user has seen how to get past it.
                if (mw_ui_confirm(TX(XSTR_SET_GAME), TX(XSTR_GAME_HOWTO),
                                  TX(XSTR_GAME_TURN_ON), T(STR_CANCEL))) {
                    s_set.s.game = true;
                    dirty = true;
                }
            } else if (i == 0 && s_set.s.game) {
                s_set.s.game = false;
                dirty = true;
            }
            if (dirty) MW_LOGI("settings", "minesweeper at start %s", s_set.s.game ? "on" : "off");
            break;
        }

        case SET_PASSWORD:
            change_password();
            break;

        case SET_WIPE_PW:                                // 0.3.22
            wipe_password();
            break;

        case SET_WIPE_LIMIT: {                           // 0.3.22
            static const int n[] = { 3, 5, 10, 20, 30, 50, 100, 200 };
            static const char* const items[] = { "3", "5", "10", "20", "30", "50", "100", "200" };
            const int cur = mw_device_auth_wipe_limit();
            int at = 5;
            for (int k = 0; k < 8; k++) if (n[k] == cur) at = k;
            char q[256];
            snprintf(q, sizeof(q), TX(XSTR_WIPE_LIMIT_Q), cur);
            mw_ui_message(TX(XSTR_WIPE_LIMIT), q);
            const int i = mw_ui_choose(TX(XSTR_WIPE_LIMIT), items, 8, at);
            if (i < 0 || n[i] == cur) break;
            if (!mw_ui_confirm_code(TX(XSTR_WIPE_LIMIT), q)) break;
            const mw_err_t e = mw_device_auth_set_wipe_limit(n[i]);
            if (e == MW_OK) mw_ui_message_timeout(T(STR_MAIN_SETTINGS), TX(XSTR_SETTINGS_SAVED), 1500);
            else            mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
            break;
        }

        case SET_EFC:                                    // 0.3.28
            mw_settings_efuse_counter();
            break;

        case SET_USER_ADD:
            add_user();
            break;

        case SET_ACCOUNT:
            rename_account();
            break;

        case SET_BALANCE:
            toggle_balance();
            break;

        case SET_LOCK_FLASH:
            lock_flashing();
            break;

        case SET_BOOT_ONLY:
            lock_boot_only();
            break;

        case SET_USER_DELETE:
            if (delete_user()) {
                mw_ui_lock_request();    // back to the game; nobody is logged in
                return;
            }
            break;

        case SET_ABOUT: {
            char body[480];
            const mw_hal_caps_t* c = mw_hal_caps();
            // Secure boot: the signing key digest, to compare with
            // secure_boot_key_digest.txt before an update (flash.sh/.bat of
            // a build-secure folder print it too).
            char dg[65], sb[48] = "";
            if (mw_secure_boot_digest(dg))
                snprintf(sb, sizeof(sb), "\nSB key %.8s...%.8s", dg, dg + 56);
            // 2026-11: the real flash size (flash.bat asks for it on a
            // secured board) and the layout this firmware is built for.
            mw_flash_info_t fi;
            mw_flash_info(&fi);
            // The account slots of this firmware (flash.sh/.bat ask for
            // them on a secured board; not how many accounts there are).
            char fl[80];
            snprintf(fl, sizeof(fl), TX(XSTR_FLASH_LINE), (unsigned)(fi.board_bytes >> 20),
                     mw_layout_self() ? mw_layout_self()->name : "?",
                     fi.table ? fi.table->name : "?", (unsigned)MW_USERS_SLOTS);
            // 0.3.45 (owner): the memory protection (PMS) state, read back
            // from the chip (mem_guard.cpp), under the secure boot line.
            mw_xstr_id_t pid = XSTR_PMS_ABSENT;
            switch (mw_mem_guard_pms()) {
            case MW_PMS_ON_LOCKED:   pid = XSTR_PMS_LOCKED;   break;
            case MW_PMS_ON_UNLOCKED: pid = XSTR_PMS_UNLOCKED; break;
            case MW_PMS_OFF:         pid = XSTR_PMS_OFF;      break;
            case MW_PMS_ERROR:       pid = XSTR_PMS_ERR;      break;
            case MW_PMS_ABSENT:      break;
            }
            char pms[112];
            snprintf(pms, sizeof(pms), TX(XSTR_PMS_LINE), TX(pid));
            if (pid == XSTR_PMS_UNLOCKED || pid == XSTR_PMS_ERR) {
                // 0.3.46: the raw lock bits, to tell why.
                char det[64];
                mw_mem_guard_pms_detail(det, sizeof(det));
                const size_t n = strlen(pms);
                snprintf(pms + n, sizeof(pms) - n, "\n%s", det);
            }
            snprintf(body, sizeof(body),
                     "%s %s\ncommit %s\n%s\n%ux%u%s\n%s%s%s\n%s",
                     TX(XSTR_APP_NAME), MW_FIRMWARE_VERSION, MW_BUILD_COMMIT,
                     c->board_name ? c->board_name : "",
                     (unsigned)c->width, (unsigned)c->height,
                     c->monochrome ? " mono" : "", fl, sb, pms,
                     (mw_secure_key_status() == MW_OK) ? ""
                                                       : TX(XSTR_EFUSE_MISSING));
            mw_ui_message(TX(XSTR_SETTINGS_ABOUT), body);
            break;
        }

        case SET_SPACE:
            mw_flow_free_space();
            break;

        case SET_FW_CHECK:
            mw_settings_firmware_check(false);
            break;

        case SET_PT_UPDATE:
            pt_update();
            break;

        case SET_FW_SD:
            mw_settings_fw_sd_update();
            break;

        case SET_BACKUP:
            mw_settings_backup();
            break;

        case SET_EXT:
            mw_settings_ext();
            break;

        case SET_EFUSE:
            if (mw_secure_key_status() == MW_OK) {
                char list[200], body[260];
                mw_efuse_blocks_text(list, sizeof(list));
                snprintf(body, sizeof(body), "%s\n\n%s", list, TX(XSTR_EFUSE_BLOCKS_HINT));
                mw_ui_message(TX(XSTR_EFUSE_BLOCKS), body);
            } else {
                mw_screen_efuse_provision_run();
            }
            break;

        case SET_RESET:
            if (mw_ui_confirm_code(T(STR_SETTINGS_RESET), T(STR_RESET_CONFIRM))) {
                MW_LOGE("settings", "factory reset requested by the user");
                mw_shell_wipe_device();  // never returns
            }
            break;

        case SET_BACK:
        default:
            return;
        }

        if (dirty) {
            if (mw_ui_settings_store(&s_set.s) == MW_OK) {
                mw_ui_message_timeout(T(STR_MAIN_SETTINGS),
                                      TX(XSTR_SETTINGS_SAVED), 1500);
            } else {
                mw_ui_message(T(STR_ERR_GENERIC), T(STR_ERR_GENERIC));
            }
        }
    }
}
