// ---------------------------------------------------------------------------
//  The device shell (task 3). Everything in this file runs on the CRYPTO task,
//  pinned to core 1 (TZ 4.1): it owns the seeds, the passphrases and the
//  derived keys and never touches an LVGL object. It reaches the UI only
//  through the blocking helpers of screen_common.h / ui.h.
//
//  The crypto task simply runs mw_shell_run():
//
//      ┌────────────┐ triple tap on  ┌──────────┐ ok  ┌───────────────┐
//      │ Minesweeper│ the exploded ─►│ password │ ──► │ main menu     │
//      └────────────┘ mine           └──────────┘     │  Wallets      │
//            ▲            cancel / lock / autolock    │  Settings     │
//            └────────────────────────────────────────┤  Lock         │
//                                                     └──────┬────────┘
//  The Minesweeper box exists only with Settings -> "Minesweeper at start"
//  on; off (the default) the loop goes straight to the password screen.
//
//                  wallet list ─► passphrase (if the wallet has one)
//                              ─► wallet menu: address / view key (text,
//                                 QR), rename, delete, close; files and
//                                 requests from the PC are handled here.
//
//  While a wallet menu is open the USB link accepts outputs and unsigned
//  transaction files (and address / view-only requests); the link wakes the
//  menu and the file is processed with an on-device confirmation.
//
//  Security rules (task 3 "Ключевые моменты"):
//    * the private view key leaves the device only after a typed-number
//      confirmation on the device;
//    * the private spend key, the seed and the passphrase never leave it;
//    * key image generation and every transaction are confirmed on screen;
//    * the change address is re-derived from the wallet's own keys
//      (wallet_ops.c / tx.c) - a substituted change address is refused.
//
//  Buffer policy: files and signing state are far too large for a task
//  stack; they come from PSRAM, are wiped with mw_memzero() and freed on
//  every exit path. 0.3.44: what lands there is ciphertext or data the PC
//  sent or gets anyway (the unsigned set, the transaction being built
//  without its secret key r and masks). Secrets - the SLIP-39 shares, the
//  pairing table, the envelope key of a signing - come from
//  mw_secure_alloc() (internal RAM, hal/secure_mem.h); keys and seeds stay
//  on the stack or in internal statics.
// ---------------------------------------------------------------------------
#include "../hal/psram_static.h"
#include "../hal/secure_mem.h"
#include "screen_common.h"
#include "keyboard.h"

#include "../config/app_config.h"
#include "../crypto/chacha.h"
#include "../crypto/ed25519.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"
#include "../monero/seed_strength.h"
#include "../crypto/hash.h"
#include "../hal/hal.h"
#include "../hal/log.h"
#include "../monero/address.h"
#include "../monero/file_formats.h"
#include "../monero/key_image.h"
#include "../monero/mnemonic.h"
#include "../monero/heights.h"
#include "../monero/foreign_seed.h"
#include "../monero/slip39.h"
#include "../monero/sign.h"
#include "../monero/tx.h"
#include "../transfer/transfer.h"
#include "../transfer/link.h"
#include "../transfer/ur.h"
#include "../transfer/sd_files.h"
#include "../hal/display_drivers.h"
#include "../hal/audio.h"
#include "../hal/ble.h"
#include "../wallet/device_auth.h"
#include "../wallet/efuse_counter.h"
#include "../wallet/device_id.h"
#include "../wallet/ext_pack.h"
#include "../wallet/file_store.h"
#include "../wallet/flash_layout.h"
#include "../wallet/fw_update.h"
#include "../wallet/ki_cache.h"
#include "../wallet/secure_storage.h"
#include "../wallet/session.h"
#include "../wallet/wallet_ops.h"
#include "../wallet/wallet_store.h"
#include "../wallet/pairs.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__has_include)
#  if __has_include(<esp_heap_caps.h>)
#    define MW_FLOWS_ESP_HEAP 1
#  endif
#endif
#ifndef MW_FLOWS_ESP_HEAP
#  define MW_FLOWS_ESP_HEAP 0
#endif
#if MW_FLOWS_ESP_HEAP
#  include <esp_heap_caps.h>
#endif

#define MW_FLOW_WORD_CAP   24
// A received file plus room for the sealed answer around it.
#define MW_FLOW_FILE_CAP   (MW_TRANSFER_BASE_FILE + 512u)
#define MW_FLOW_FILE_MOST  (MW_TRANSFER_MAX_FILE + 512u)

// ---------------------------------------------------------------------------
// Large allocations
// ---------------------------------------------------------------------------
static void* big_alloc(size_t n) {
#if MW_FLOWS_ESP_HEAP
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (p) return p;
#endif
    return malloc(n);
}

static void big_free(void* p, size_t n) {
    if (!p) return;
    mw_memzero(p, n);
    free(p);
}

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------
static void ui_err(mw_err_t e) {
    mw_ui_progress_close();
    MW_LOGE("flow", "operation failed: %s", mw_err_str(e));
    mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
}

// A refusal with an explanation: shown on the device and sent to the PC log
// in full (task 3 step 4: "подробная ошибка + отладочные сообщения").
static void show_refusal(const char* headline, const mw_ops_error_t* er) {
    mw_ui_progress_close();
    MW_LOGE("file", "%s: %s", headline, er->text[0] ? er->text : mw_err_str(er->err));
    char body[256];
    snprintf(body, sizeof(body), "%s\n\n%s", headline,
             er->text[0] ? er->text : mw_err_str(er->err));
    mw_ui_message(TX(XSTR_FILE_ERROR), body);
}

static void hex32(const uint8_t* in, char out[65]) {
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i]     = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 0x0F];
    }
    out[64] = '\0';
}

static mw_network_t active_network(void);   // the open wallet's (below)

// `label` names the field on the typed line ("Password: ...", 0.3.45).
static mw_err_t ask_text(const char* title, const char* label, char* out, size_t cap) {
    mw_kb_ctx_t kc;
    memset(&kc, 0, sizeof(kc));
    kc.mode       = MW_KB_MODE_FREE_TEXT;
    kc.type       = mw_ui_settings()->keyboard;
    kc.title      = title;
    kc.label      = label;
    kc.allow_back = false;
    return mw_kb_run(&kc, out, cap);
}

// 0.3.45: numbers on the digit pad instead of the letter keyboard. `format`
// (e.g. "YYYY-MM") is shown in place of what is not typed yet and its
// separators are put in by the pad; NULL = a plain number. Empty + OK
// returns MW_OK with "" like the keyboard did.
static mw_err_t ask_number(const char* title, const char* hint, const char* format,
                           char* out, size_t cap) {
    mw_pad_opts_t po;
    memset(&po, 0, sizeof(po));
    po.title  = title;
    po.hint   = hint;
    po.format = format;
    return mw_screen_pad_run(&po, out, cap, NULL);
}

static bool lock_requested(void) { return mw_ui_lock_requested(); }

// Optional passphrase hint (v9.2): out = "" for none. false on cancel.
static bool ask_pp_hint(char* out, size_t cap) {
    mw_ui_message(TX(XSTR_PP_HINT), TX(XSTR_PP_HINT_WARN));
    for (;;) {
        memset(out, 0, cap);
        if (ask_text(TX(XSTR_PP_HINT_ASK), TX(XSTR_FLD_HINT), out, cap) != MW_OK) { out[0] = 0; return false; }
        if (strlen(out) < MW_PP_HINT_LEN) return true;
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PP_HINT_RULES));
    }
}

static mw_network_t active_network(void);

// Asks for a year and month ("2026-10" or "2026 10"). Returns the unix time
// of the first day of that month, 0 when nothing was typed.
static uint64_t ask_month(const char* title, const char* hint) {
    char in[16];
    for (;;) {
        memset(in, 0, sizeof(in));
        if (ask_number(title, hint, TX(XSTR_DATE_YM_FMT), in, sizeof(in)) != MW_OK || !in[0]) return 0;
        unsigned y = 0, m = 0;
        if (sscanf(in, "%u%*[-./ ]%u", &y, &m) == 2 && (y > 2014 || (y == 2014 && m >= 4)) &&
            y <= 2100 && m >= 1 && m <= 12) {
            // days_from_civil (H. Hinnant), month start.
            const int yy = (int)y - (m <= 2 ? 1 : 0);
            const int era = yy / 400;
            const unsigned yoe = (unsigned)(yy - era * 400);
            const unsigned mp = (m + 9) % 12;
            const unsigned doy = (153 * mp + 2) / 5;
            const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            const long days = (long)era * 146097 + (long)doe - 719468;
            return (uint64_t)days * 86400ull;
        }
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_BIRTH_DATE_BAD));
    }
}

// ---- 0.3.74: the creation block ------------------------------------------
// The device has no clock and no network. What it knows for sure is the
// newest block of the firmware's own table; a later one was told by a wallet
// program or the user, and may be wrong. 0 = nobody told a later one.
static uint32_t told_tip(void) {
    const uint32_t top = mw_height_top(), told = mw_wallet_store_last_height();
    return told > top && told - top <= MW_HEIGHT_AHEAD ? told : 0;
}

// Remembers a block told. The last word counts, also when it is lower: a
// wrong one goes with the next sync. A directory write only for a week of
// blocks or more.
static void note_tip(uint32_t height) {
    const uint32_t top = mw_height_top(), told = told_tip(), was = told ? told : top;
    if (height <= top || height - top > MW_HEIGHT_AHEAD) return;
    if ((height > was ? height - was : was - height) < 7u * 720u) return;
    if (mw_wallet_store_set_last_height(height) == MW_OK)
        MW_LOGI("wallet", "newest block told: %u", (unsigned)height);
}

// A block by number, checked by the user against its date. false = back.
static bool ask_block(mw_network_t net, uint32_t* out) {
    char txt[16];
    for (;;) {
        memset(txt, 0, sizeof(txt));
        if (ask_number(T(STR_RESTORE_HEIGHT), TX(XSTR_RESTORE_HEIGHT_HINT), NULL, txt, sizeof(txt)) != MW_OK || !txt[0])
            return false;
        const unsigned long long v = strtoull(txt, NULL, 10);
        if (v == 0) { *out = 0; return true; }
        if (v > (unsigned long long)mw_height_top() + MW_HEIGHT_AHEAD) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_BIRTH_BLOCK_BAD));
            continue;
        }
        char when[8], msg[256];
        mw_height_month((uint32_t)v, net, when);
        snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_CHECK), (unsigned)v, when,
                 (unsigned)mw_height_export((uint32_t)v, NULL));
        if (!mw_ui_confirm(TX(XSTR_BIRTH_ITEM), msg, TX(XSTR_YES), TX(XSTR_NO))) continue;
        *out = (uint32_t)v;
        return true;
    }
}

// The creation block of a wallet made on this device now. Nothing can have
// been paid to it before the newest block of the firmware's table. 0.3.81: a
// later block that was only told (a PC, a lying node) is offered with its
// date, never taken by itself: a wallet born in the future shows no payments
// after a restore.
static bool s_birth_typed;      // the last ask_birth_*(): the user typed a block or date
static uint32_t ask_birth_new(void) {
    s_birth_typed = false;
    const mw_network_t net = active_network();
    const bool known = net == MW_NET_MAINNET;       // the tables are its
    const uint32_t tip = known ? mw_height_top() : 0, told = known ? told_tip() : 0;
    char first[64], later[64], when[8];
    if (known) {
        char msg[640], when2[8];
        mw_height_month(tip, net, when);
        if (told) {
            mw_height_month(told, net, when2);
            snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_NEW_TOLD), (unsigned)tip, when, (unsigned)told, when2);
            snprintf(later, sizeof(later), TX(XSTR_BIRTH_FROM_KNOWN), (unsigned)told, when2);
        } else {
            snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_NEW_INFO), (unsigned)tip, when);
        }
        mw_ui_message(TX(XSTR_BIRTH_ITEM), msg);
        snprintf(first, sizeof(first), TX(XSTR_BIRTH_FROM_KNOWN), (unsigned)tip, when);
    } else {
        snprintf(first, sizeof(first), "%s", TX(XSTR_BIRTH_DUNNO));
    }
    const char* items[4];
    int cnt = 0;
    items[cnt++] = first;
    if (told) items[cnt++] = later;
    items[cnt++] = TX(XSTR_BIRTH_BY_DATE);
    items[cnt++] = TX(XSTR_BIRTH_BY_BLOCK);
    for (;;) {
        int c = mw_ui_choose(TX(XSTR_BIRTH_NEW_Q), items, cnt, 0);
        if (c <= 0) return tip;
        if (told && c == 1) return told;
        if (told) c--;                              // 1 = date, 2 = block
        uint32_t h = 0;
        if (c == 1) {
            const uint64_t t = ask_month(TX(XSTR_BIRTH_MONTH), TX(XSTR_DATE_YM_HINT));
            if (!t) continue;
            h = mw_height_at(t, net);
            if (known && h > mw_height_top() + MW_HEIGHT_AHEAD) {
                mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_BIRTH_DATE_BAD));
                continue;
            }
        } else if (!ask_block(net, &h)) {
            continue;
        }
        if (known) note_tip(h);
        s_birth_typed = h > tip;
        return h > tip ? h : tip;
    }
}

// The creation block of a wallet that may have a past. 0 = not known.
static uint32_t ask_birth_old(void) {
    s_birth_typed = false;
    const mw_network_t net = active_network();
    mw_ui_message(TX(XSTR_BIRTH_ITEM), TX(XSTR_BIRTH_ASK_INFO));
    const char* items[] = { TX(XSTR_BIRTH_BY_DATE), TX(XSTR_BIRTH_BY_BLOCK), TX(XSTR_BIRTH_DUNNO) };
    for (;;) {
        const int c = mw_ui_choose(TX(XSTR_BIRTH_NEW_Q), items, 3, 0);
        uint32_t h = 0;
        if (c == 0) {
            const uint64_t t = ask_month(TX(XSTR_BIRTH_DATE), TX(XSTR_BIRTH_DATE_HINT));
            if (!t) continue;
            h = mw_height_at(t, net);
            if (h > mw_height_top() + MW_HEIGHT_AHEAD) {
                mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_BIRTH_DATE_BAD));
                continue;
            }
        } else if (c == 1) {
            if (!ask_block(net, &h)) continue;
        }
        s_birth_typed = h != 0;
        if (h == 0) mw_ui_message(TX(XSTR_BIRTH_ITEM), TX(XSTR_BIRTH_UNKNOWN_OK));
        return h;
    }
}

// ===========================================================================
//  TZ 5.2 passphrase at wallet creation - the double-entry screen
// ===========================================================================
mw_err_t mw_flow_passphrase(char* out, size_t out_cap) {
    return mw_screen_passphrase_run(out, out_cap);
}

// ===========================================================================
//  Seed helpers
// ===========================================================================
static const mw_wordlist_t* wl_for(mw_seed_type_t t) {
    return mw_wordlist(t == MW_SEED_POLYSEED ? MW_WL_POLYSEED_EN : MW_WL_MONERO_EN);
}

static mw_kb_mode_t kb_mode_for(mw_seed_type_t t) {
    return (t == MW_SEED_POLYSEED) ? MW_KB_MODE_SEED_POLYSEED : MW_KB_MODE_SEED_LEGACY;
}

static bool address_string(const mw_account_keys_t* keys, char* str, size_t cap) {
    mw_address_t addr;
    if (mw_address_from_keys(keys, active_network(), &addr) != MW_OK) return false;
    return mw_address_encode(&addr, str, cap) == MW_OK;
}

// 0.3.74 (owner): the code and the text of one string behind one menu item. A
// tiny screen has no room for both and asks which.
static void show_code_text(const char* title, const char* text) {
    if (mw_metrics()->tier == MW_TIER_TINY) {
        const char* items[] = { "QR", TX(XSTR_SHOW_TEXT) };
        const int c = mw_ui_choose(title, items, 2, 0);
        if (c == 0) mw_screen_qr_static_run(title, text);
        if (c == 1) mw_ui_text_view(title, text);
        return;
    }
    while (mw_screen_qr_text_run(title, text) && !lock_requested()) mw_ui_text_view(title, text);
}

static void show_address(const mw_account_keys_t* keys) {
    char str[MW_ADDRESS_STR_MAX];
    if (address_string(keys, str, sizeof(str))) show_code_text(TX(XSTR_ADDRESS), str);
}

// The private view key: explicit request, warning first, own screen.
static void show_view_key(const mw_account_keys_t* keys) {
    if (keys->view_only && mw_sc_is_zero(&keys->sec.view)) return;
    if (!mw_ui_confirm(TX(XSTR_VIEWKEY_TITLE), TX(XSTR_VIEWKEY_WARN),
                       TX(XSTR_YES), TX(XSTR_NO))) {
        return;
    }
    char hex[65];
    hex32(keys->sec.view.b, hex);
    MW_LOGI("wallet", "private view key shown on the screen");
    show_code_text(TX(XSTR_VIEWKEY_TITLE), hex);
    mw_memzero(hex, sizeof(hex));
}

// 0.3.74: address, view key and creation block in one code: Feather's
// "restore from keys" page and the ColdPunk web wallet read it.
static void show_pc_qr(const mw_account_keys_t* keys, const char* name, uint32_t height) {
    if (mw_sc_is_zero(&keys->sec.view)) return;
    if (!mw_ui_confirm(TX(XSTR_WL_PC_QR), TX(XSTR_VIEWKEY_WARN), TX(XSTR_YES), TX(XSTR_NO))) return;
    static char json[480];                // off the flow stack; wiped below
    size_t len = 0;
    const mw_err_t e = mw_ops_viewonly_qr(keys, active_network(), name, height, json, sizeof(json), &len);
    if (e == MW_OK) mw_screen_qr_static_run(TX(XSTR_WL_PC_QR), json);
    else            mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
    mw_memzero(json, sizeof(json));
}

// ===========================================================================
//  Device password (task2 item 1; task 3 item 2: required on first start)
// ===========================================================================
static void auth_report(mw_err_t e) {
    char msg[160];
    if (e == MW_ERR_DECRYPT) {
        snprintf(msg, sizeof(msg), TX(XSTR_PW_WRONG), (int)mw_device_auth_failed_attempts());
        if (mw_device_auth_child_pin_due() ||
            mw_device_auth_attempts_left() <= MW_PW_WARN_LEFT) {
            size_t n = strlen(msg);
            snprintf(msg + n, sizeof(msg) - n, "\n");
            n = strlen(msg);
            snprintf(msg + n, sizeof(msg) - n, TX(XSTR_PW_LEFT), mw_device_auth_attempts_left());
        }
        mw_ui_message(T(STR_ERR_GENERIC), msg);
    } else if (e == MW_ERR_ABORTED) {
        const uint32_t ms = mw_device_auth_lockout_ms();
        mw_ui_lockout_text(ms, msg, sizeof(msg));
        mw_ui_message_timeout(T(STR_ERR_GENERIC), msg, ms ? ms : 1000u);
    } else if (e == MW_ERR_RANGE) {               // 0.3.28: eFuse step, no power
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_EFC_POWER));
    } else if (e == MW_ERR_IO && mw_efc_state(NULL) == MW_EFC_ACTIVE) {
        snprintf(msg, sizeof(msg), TX(XSTR_EFC_IO), mw_err_str(e));
        mw_ui_message(T(STR_ERR_GENERIC), msg);
    } else {
        ui_err(e);
    }
}

// 0.3.28: the next attempt burns an eFuse step (efuse_counter.h): say so
// and ask the on-screen code, so that a child pressing keys cannot use the
// steps up. Without enough power nothing is tried. false: back out.
// 0.3.37: outside a series a wrong password burns right after the check, so
// the power has to be there for any attempt then, not only for a burn first.
static bool efc_gate(void) {
    if (mw_efc_attempt_needs_power() && !mw_efc_power_ok()) {
        mw_ui_message(TX(XSTR_PW_TITLE), TX(XSTR_EFC_POWER));
        return false;
    }
    if (!mw_efc_next_burns(mw_device_auth_failed_attempts())) return true;
    char body[400];
    snprintf(body, sizeof(body), TX(XSTR_EFC_NEXT), mw_efc_left());
    return mw_ui_confirm_code(TX(XSTR_PW_TITLE), body);
}

// NVS mark of a wipe in progress: a power cut before the NVS erase (which
// removes the mark) repeats the wipe at the next start.
#define WIPE_MARK "fswipe"
extern "C" mw_err_t mw_store_blob_write(const char* key, const void* data, size_t len);
extern "C" int      mw_store_blob_exists(const char* key);

extern "C" void mw_shell_wipe_device(void) {
    MW_LOGE("auth", "erasing the device");
    mw_ui_progress(TX(XSTR_WIPING), 0, NULL);
    const uint8_t one = 1;
    (void)mw_store_blob_write(WIPE_MARK, &one, 1);
    mw_secure_user_key_clear();
    (void)mw_fstore_wipe_all();
    mw_ui_progress(TX(XSTR_WIPING), 900, NULL);
    mw_factory_reset();                       // NVS (password record last); restarts
}

// 0.3.22: the wipe password, and the wipe after the last allowed wrong
// password (also one a power cut interrupted). Owner's rule: nobody looking
// should understand what happened. The screen keeps showing the password
// check, then a storage error and a restart; the next start (RTC memory
// survives a software restart, not a power cut) shows a long run of storage
// errors before the device comes up empty, like a broken flash.
#define QWIPE_MARK  "fswipeq"           // NVS: a masked wipe was cut short
#define FAULT_MAGIC 0x5AFE0E22u
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
#include "esp_attr.h"
#include "esp_log.h"
static RTC_NOINIT_ATTR uint32_t s_fault_note;
#else
static uint32_t s_fault_note;
#endif

static uint32_t rnd32(void) {
    uint32_t v = 0;
    mw_random_bytes(&v, sizeof v);
    return v;
}

static void quiet_fs_progress(int permille) {
    mw_ui_progress(TX(XSTR_PW_TITLE), 600 + permille * 3 / 10, TX(XSTR_PW_STAGE_CHECK));
}

extern "C" void mw_shell_wipe_device_quiet(void) {
    // 0.3.36 (audit 2026-12-11, C1): the log is silenced first, until the
    // restart: no line of ours (wipe, NVS erase, FACTORY RESET) and none of
    // ESP-IDF's reaches UART0 or the USB host.
    mw_log_set_quiet(true);
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
    esp_log_level_set("*", ESP_LOG_NONE);
#endif
    mw_device_auth_set_progress(NULL, NULL);
    mw_fstore_set_progress(quiet_fs_progress);
    mw_ui_progress(TX(XSTR_PW_TITLE), 600, TX(XSTR_PW_STAGE_CHECK));
    const uint8_t one = 1;
    (void)mw_store_blob_write(QWIPE_MARK, &one, 1);
    mw_secure_user_key_clear();
    (void)mw_fstore_wipe_all();
    mw_ui_progress_close();
    char msg[160];
    snprintf(msg, sizeof(msg), TX(XSTR_FAULT_RESTART), (unsigned)(0x100u + (rnd32() & 0xFFu)));
    mw_ui_message_timeout(TX(XSTR_FAULT_TITLE), msg, 4000);
    s_fault_note = FAULT_MAGIC;
    mw_factory_reset();                       // NVS (password record last); restarts
}

// The start after a masked wipe: ~45 s of made-up storage errors, then a
// final error; after that the device starts as a new one.
static void fault_show(void) {
    static const mw_xstr_id_t lines[] = { XSTR_FAULT_L1, XSTR_FAULT_L2, XSTR_FAULT_L3,
                                          XSTR_FAULT_L4, XSTR_FAULT_L5 };
    char line[96];
    int pm = 0;
    for (int i = 0; i < 30; i++) {
        const uint32_t r = rnd32();
        snprintf(line, sizeof(line), TX(lines[r % 5]),
                 (unsigned)(0x410000u + ((r >> 8) & 0x3FFu) * 0x1000u), (int)((r >> 20) & 0x3F) + 1);
        pm += (int)((r >> 4) % 90);
        if ((r & 7) == 0) pm /= 3;            // starts over now and then
        if (pm > 980) pm = 980 - (int)((r >> 12) % 400);
        mw_ui_progress(TX(XSTR_FAULT_TITLE), pm, line);
        mw_delay_ms(1200 + (r >> 16) % 900);
    }
    mw_ui_progress_close();
    char msg[160];
    snprintf(msg, sizeof(msg), TX(XSTR_FAULT_FINAL), (unsigned)(0x8000u + (rnd32() & 0x0FFFu)));
    mw_ui_message(TX(XSTR_FAULT_TITLE), msg);
}

// The reset phrase typed into the password field (MW_RESET_PHRASE).
static void reset_phrase_typed(void) {
    MW_LOGE("auth", "reset phrase typed");
    if (mw_ui_confirm_code(T(STR_SETTINGS_RESET), TX(XSTR_RESET_PHRASE_Q)))
        mw_shell_wipe_device();               // never returns
}

// From MW_PW_CHILD_AT wrong passwords on: a random number to type before the
// password (a child pressing keys does not burn the last attempts). A wrong
// or cancelled number is not an attempt.
static bool child_pin_gate(void) {
    if (!mw_device_auth_child_pin_due()) return true;
    char body[160];
    snprintf(body, sizeof(body), "%s\n", TX(XSTR_CHILD_PIN));
    const size_t n = strlen(body);
    snprintf(body + n, sizeof(body) - n, TX(XSTR_PW_LEFT), mw_device_auth_attempts_left());
    return mw_ui_confirm_code(TX(XSTR_PW_TITLE), body);
}

// 0.3.21: the device ID, shown on the password screen before any login, and
// the authenticity challenge behind it (device_id.h): any phrase in, an
// answer only this chip can give out. Nothing of any account is involved.
static void device_id_page(const char* id) {
    char body[400];
    char phrase[MW_DEVICE_CHAL_MAX_IN + 1];
    char ans[MW_DEVICE_CHAL_STR];
    for (;;) {
        snprintf(body, sizeof(body), TX(XSTR_DEVID_BODY), id);
        if (!mw_ui_confirm(TX(XSTR_DEVID_TITLE), body, TX(XSTR_DEVID_CHECK), T(STR_BACK)))
            break;
        memset(phrase, 0, sizeof(phrase));
        if (ask_text(TX(XSTR_DEVID_PHRASE), TX(XSTR_FLD_PHRASE), phrase, sizeof(phrase)) != MW_OK) continue;
        const mw_err_t e = mw_device_challenge(phrase, NULL, ans);
        mw_memzero(phrase, sizeof(phrase));
        if (e != MW_OK) { ui_err(e); break; }
        snprintf(body, sizeof(body), TX(XSTR_DEVID_ANSWER), id, ans);
        mw_ui_text_view(TX(XSTR_DEVID_TITLE), body);
        mw_memzero(ans, sizeof(ans));
    }
    mw_memzero(body, sizeof(body));
}

// The password field of the login: one header key "ID XXXX-XXXX" (0.3.24,
// in the caption's place) that opens device_id_page(); the text typed so far
// comes back afterwards. Without the eFuse key (bring-up) there is no ID
// and the field is the plain one.
static mw_err_t ask_login_password(char* out, size_t cap) {
    char id[MW_DEVICE_ID_STR];
    if (mw_device_id(id) != MW_OK) return ask_text(TX(XSTR_PW_ENTER), TX(XSTR_FLD_PASSWORD), out, cap);
    // 0.3.24 (owner): the ID itself is the key, in the caption's place.
    char title[32];
    snprintf(title, sizeof(title), "ID %s", id);
    char keep[MW_DEVICE_PW_MAX + 1];
    keep[0] = 0;
    mw_err_t r;
    for (;;) {
        bool alt = false;
        mw_kb_ctx_t kc;
        memset(&kc, 0, sizeof(kc));
        kc.mode      = MW_KB_MODE_FREE_TEXT;
        kc.type      = mw_ui_settings()->keyboard;
        kc.title     = TX(XSTR_PW_ENTER);
        kc.label     = TX(XSTR_FLD_PASSWORD);
        kc.initial   = keep[0] ? keep : NULL;
        kc.alt_label = title;
        kc.alt_wide  = true;
        kc.alt_hit   = &alt;
        r = mw_kb_run(&kc, out, cap);
        mw_memzero(keep, sizeof(keep));
        if (r != MW_OK || !alt) break;
        snprintf(keep, sizeof(keep), "%s", out);
        mw_memzero(out, cap);
        device_id_page(id);
    }
    mw_memzero(keep, sizeof(keep));
    return r;
}

// 0.3.21: few attempts left before the wipe (MW_PW_WARN_LEFT): say so and
// ask before every password. From MW_PW_CHILD_AT on the random-number gate
// (child_pin_gate) asks instead, with the same count. false: back out.
static bool attempts_warn_gate(void) {
    const int left = mw_device_auth_attempts_left();
    if (left > MW_PW_WARN_LEFT || left <= 0 || mw_device_auth_child_pin_due()) return true;
    char body[200];
    snprintf(body, sizeof(body), TX(XSTR_PW_WARN_LEFT), left);
    return mw_ui_confirm(TX(XSTR_PW_TITLE), body, TX(XSTR_PW_WARN_GO), T(STR_BACK));
}

// Live progress of the password check / upgrade / re-key (several seconds on
// the device). Runs on the crypto task; mw_ui_progress() posts to the UI
// task. Redrawn at most once per percent.
static void auth_progress_cb(int stage, int permille, void* ctx) {
    static int s_last_stage = -1, s_last_pct = -1;
    const int pct = permille / 10;
    if (stage == s_last_stage && pct == s_last_pct) return;
    s_last_stage = stage;
    s_last_pct   = pct;
    const char* what;
    switch (stage) {
    case MW_AUTH_STAGE_UPGRADE: what = TX(XSTR_PW_STAGE_UPGRADE); break;
    case MW_AUTH_STAGE_NEW:     what = TX(XSTR_PW_STAGE_NEW);     break;
    case MW_AUTH_STAGE_REKEY:   what = TX(XSTR_PW_STAGE_REKEY);   break;
    case MW_AUTH_STAGE_OPEN:    what = TX(XSTR_PW_STAGE_OPEN);    break;
    case MW_AUTH_STAGE_CHECK:
    default:                    what = TX(XSTR_PW_STAGE_CHECK);   break;
    }
    mw_ui_progress((const char*)ctx, permille, what);
}

void mw_flow_auth_progress_on(const char* title) {
    mw_device_auth_set_progress(auth_progress_cb, (void*)title);
}

void mw_flow_auth_progress_off(void) {
    mw_device_auth_set_progress(NULL, NULL);
}

// 0.3.66: the login screens may switch the board off after
// MW_LOGIN_POWER_OFF_MIN without input (ColdPunk.ino). Not when a power cut
// would cost the owner something:
//   - firmware on trial or recovery mode: the next start is the other one;
//   - so many wrong passwords that there is a delay: it starts over;
//   - the eFuse counter with wrong passwords open: its series ends with the
//     power, and the next attempt, even a correct one, burns a bit.
// Called on the crypto task, before every screen that waits.
static void login_wait_mark(void) {
    const uint8_t fails = mw_device_auth_failed_attempts();
    bool keep = mw_fw_recovery() || mw_device_pw_delay_for(fails, false) > 0;
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
    keep = keep || mw_fw_on_trial();
#endif
    if (!keep && mw_efc_state(NULL) == MW_EFC_ACTIVE)
        keep = fails > 0 || mw_efc_series_fails() > 0;
    mw_ui_login_wait(!keep);
}

// Returns true once the user key is installed; false when the user backed
// out (the shell returns to the game).
static bool device_auth(void) {
    char pw[MW_DEVICE_PW_MAX + 1];
    char again[MW_DEVICE_PW_MAX + 1];
    bool ok = false;
    memset(pw, 0, sizeof(pw));
    memset(again, 0, sizeof(again));

    if (mw_device_auth_state() == MW_AUTH_CORRUPT) {
        // The record is damaged or lost while wallets exist: a new password
        // would derive a different key and orphan them. The only way out is
        // a factory reset (and the seeds on paper), offered right here
        // because Settings are behind the password.
        MW_LOGE("auth", "password record damaged: offering a factory reset");
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_CORRUPT));
        // 0.3.27: a copy of this device on the SD card can bring it back,
        // in recovery mode and without the password (rescue_menu()).
        if (mw_hal_caps()->has_sd && !mw_fw_recovery() &&
            mw_ui_confirm(TX(XSTR_BK_TITLE), TX(XSTR_PW_CORRUPT_BK), TX(XSTR_BK_RCV_GO),
                          T(STR_CANCEL))) {
            const mw_err_t re = mw_fw_start_recovery_here();
            if (re == MW_OK) {
                mw_ui_message_timeout(TX(XSTR_RCV_TITLE), TX(XSTR_RCV_RESTARTING), 1200);
                mw_reboot();
            }
            ui_err(re);
            return false;
        }
        if (mw_ui_confirm_code(T(STR_SETTINGS_RESET), T(STR_RESET_CONFIRM))) {
            MW_LOGE("auth", "factory reset after a damaged password record");
            mw_shell_wipe_device();             // never returns
        }
        return false;
    }

    if (!mw_device_auth_is_set()) {
        // First start: a password has to be created before anything else.
        MW_LOGI("auth", "no device password yet: asking the user to set one");
        login_wait_mark();
        mw_ui_message(TX(XSTR_PW_TITLE), TX(XSTR_PW_SET_HINT));
        for (;;) {
            if (ask_text(TX(XSTR_PW_ENTER), TX(XSTR_FLD_PASSWORD), pw, sizeof(pw)) != MW_OK) break;
            if (strlen(pw) < MW_DEVICE_PW_MIN_NEW || strlen(pw) > MW_DEVICE_PW_MAX) {
                mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_RULES));
                continue;
            }
            if (mw_device_pw_weak(pw) &&
                !mw_ui_confirm(TX(XSTR_PW_TITLE), TX(XSTR_PW_WEAK), TX(XSTR_YES), TX(XSTR_NO))) {
                continue;
            }
            if (ask_text(TX(XSTR_PW_REPEAT), TX(XSTR_FLD_PASSWORD), again, sizeof(again)) != MW_OK) break;
            if (strcmp(pw, again) != 0) {
                mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_MISMATCH));
                continue;
            }
            mw_ui_progress(TX(XSTR_PW_TITLE), 0, TX(XSTR_PW_STAGE_NEW));
            mw_flow_auth_progress_on(TX(XSTR_PW_TITLE));
            const mw_err_t e = mw_device_auth_set(pw);
            mw_flow_auth_progress_off();
            mw_ui_progress_close();
            if (e == MW_OK) { ok = true; break; }
            ui_err(e);
        }
    } else {
        MW_LOGI("auth", "waiting for the device password");
        for (;;) {
            login_wait_mark();                      // 0.3.66: the counts may have changed
            // A running delay is shown (until it ends or a tap); the field
            // still opens afterwards, for the reset phrase - a password
            // typed meanwhile is not checked and not counted.
            if (mw_device_auth_lockout_ms()) {
                auth_report(MW_ERR_ABORTED);
                if (mw_ui_lock_requested()) break;
            }
            if (!child_pin_gate()) break;           // back to the game
            if (!attempts_warn_gate()) break;       // 0.3.21
            if (!efc_gate()) break;                 // 0.3.28
            // Cancel or the input timeout: back to the game. A factory reset
            // from here is only the reset phrase (MW_RESET_PHRASE) - the way
            // out when no password opens anything any more.
            if (ask_login_password(pw, sizeof(pw)) != MW_OK) break;
            if (mw_device_pw_is_reset_phrase(pw)) {
                mw_memzero(pw, sizeof(pw));
                reset_phrase_typed();
                continue;
            }
            if (mw_device_auth_lockout_ms()) {
                mw_memzero(pw, sizeof(pw));
                continue;
            }
            const uint8_t fails_before = mw_device_auth_failed_attempts();
            mw_ui_progress(TX(XSTR_PW_TITLE), 0, TX(XSTR_PW_STAGE_CHECK));
            mw_flow_auth_progress_on(TX(XSTR_PW_TITLE));
            const mw_err_t e = mw_device_auth_verify(pw);
            mw_flow_auth_progress_off();
            mw_ui_progress_close();
            mw_memzero(pw, sizeof(pw));
            if (e == MW_OK) {
                ok = true;
                mw_ui_login_wait(false);
                if (mw_device_auth_save_pending())
                    MW_LOGE("auth", "failed-attempt counter not cleared in storage, will retry");
                mw_ui_logo_greet();       // 0.3.21: the device's own logo, if any
                if (fails_before > 0) {
                    char note[80];
                    snprintf(note, sizeof(note), TX(XSTR_PW_FAILED_SINCE), (int)fails_before);
                    mw_ui_message(TX(XSTR_PW_TITLE), note);
                }
                break;
            }
            if (e == MW_ERR_INVALID_ARG) {            // empty input: not an attempt
                mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PW_EMPTY));
                continue;
            }
            login_wait_mark();
            if (e == MW_ERR_DECRYPT)
                MW_LOGE("auth", "wrong device password (%u failed attempts)",
                        (unsigned)mw_device_auth_failed_attempts());
            auth_report(e);
        }
    }

    mw_ui_login_wait(false);
    mw_memzero(pw, sizeof(pw));
    mw_memzero(again, sizeof(again));
    mw_session_wipe_input();
    MW_LOGI("auth", ok ? "device unlocked" : "password entry left");
    // 0.3.28: few eFuse steps left, or anti-rollback seen: the counter is
    // turned off before anything else (no way around it).
    if (ok) mw_settings_efc_force_off();
    return ok;
}

// ===========================================================================
//  eFuse-backed sealing (TZ 8.1)
// ===========================================================================
static bool ensure_secure_key(void) {
    if (mw_secure_key_status() == MW_OK) return true;
    if (!mw_ui_confirm(TX(XSTR_EFUSE_PROVISION), TX(XSTR_EFUSE_NEEDED),
                       TX(XSTR_YES), TX(XSTR_NO))) {
        return false;
    }
    return mw_screen_efuse_provision_run();
}

// Progress of the CryptoNight slow hash (wallet passphrase, file encryption
// key): a few seconds on the S3, so the bar moves instead of sitting at 0.
typedef struct { const char* title; int last; } slow_progress_t;

static void slow_progress_cb(int permille, void* u) {
    slow_progress_t* p = (slow_progress_t*)u;
    if (p->last >= 0 && permille >= p->last && permille - p->last < 20 &&
        permille < 1000) return;
    p->last = permille;
    mw_ui_progress(p->title, permille, NULL);
    // 0.3.35: a running operation is not "no input": no autolock meanwhile.
    mw_ui_activity_kick();
}

// Opens the progress page and routes the slow hash into it until
// slow_progress_end().
static void slow_progress_begin(slow_progress_t* p, const char* title) {
    p->title = title;
    p->last  = -1;
    mw_ui_progress(title, 0, NULL);
    mw_cn_slow_hash_set_progress(slow_progress_cb, p);
}
static void slow_progress_end(void) {
    mw_cn_slow_hash_set_progress(NULL, NULL);
    mw_wallet_pp_set_progress(NULL, NULL);
    mw_ui_progress_close();
}
// The same page for the passphrase record's derivation (0.3.5, ~1 s or
// more: MW_PP_KDF_ROUNDS) - and for the CryptoNight of an older record.
static void slow_progress_begin_pp(slow_progress_t* p, const char* title) {
    slow_progress_begin(p, title);
    mw_wallet_pp_set_progress(slow_progress_cb, p);
}

// Stores a seed wallet, recording its passphrase variant (task 3 item 5):
// with a passphrase the record opens two wallets - "" gives the plain one.
// 0.3.5: the passphrase wallet is reached only through "Open passphrase" in
// the wallet's menu, which every wallet has.
static mw_err_t store_seed_wallet(const char* name, mw_seed_type_t type,
                                  const uint8_t* material, size_t material_len,
                                  uint32_t restore_height, const char* pass,
                                  uint32_t* id, mw_account_keys_t* shown) {
    mw_account_keys_t pp;
    mw_err_t e;
    memset(&pp, 0, sizeof(pp));
    const bool with_pp = pass && pass[0];
    slow_progress_t sp;
    slow_progress_begin_pp(&sp, TX(XSTR_WALLET_UNLOCK));
    e = mw_seed_to_keys(type, material, material_len, with_pp ? pass : "", &pp);
    if (e == MW_OK) {
        e = mw_wallet_create_pp(name, type, material, material_len, restore_height,
                                with_pp ? pass : "", with_pp ? &pp : NULL, id);
    }
    slow_progress_end();
    // 0.3.74: a block of the device or of the phrase, not of the user.
    if (e == MW_OK && !s_birth_typed) (void)mw_wallet_set_restore_height(*id, restore_height, false);
    if (e == MW_OK && shown) *shown = pp;
    mw_memzero(&pp, sizeof(pp));
    return e;
}

// ===========================================================================
//  Imported seed plausibility (seed_strength.h)
// ===========================================================================
// Shows what looks wrong with an imported secret and asks whether to go on.
// true: nothing found, or the user chose to continue.
static bool seed_weak_confirm(uint32_t weak) {
    if (weak == 0) return true;
    MW_LOGE("wallet", "imported secret looks non-random (flags %02x)", (unsigned)weak);
    char msg[400];
    size_t used = 0;
    const auto add = [&](const char* line) {
        const int w = snprintf(msg + used, sizeof(msg) - used, "%s\n", line);
        if (w > 0) used += ((size_t)w < sizeof(msg) - used) ? (size_t)w : sizeof(msg) - used - 1;
    };
    add(TX(XSTR_SEED_WEAK_HEAD));
    if (weak & MW_SEEDW_WORDS) add(TX(XSTR_SEED_WEAK_WORDS));
    if (weak & MW_SEEDW_BITS)  add(TX(XSTR_SEED_WEAK_BITS));
    if (weak & MW_SEEDW_SMALL) add(TX(XSTR_SEED_WEAK_SMALL));
    add(TX(XSTR_SEED_WEAK_TAIL));
    return mw_ui_confirm(TX(XSTR_SEED_WEAK_TITLE), msg, T(STR_NEXT), T(STR_CANCEL));
}

// ===========================================================================
//  Create wallet (TZ 4.2, 6.5)
// ===========================================================================
static mw_err_t flow_create_wallet(void) {
    char           name[WALLET_NAME_LEN];
    char           pass[MW_PASSPHRASE_MAX];
    uint8_t        entropy[32];
    uint8_t        material[MW_POLYSEED_BLOB_MAX];
    size_t         material_len = 0;
    uint16_t       indices[MW_MAX_SEED_WORDS];
    const char*    words[MW_MAX_SEED_WORDS];
    mw_polyseed_t  ps;
    mw_account_keys_t keys;
    uint32_t       restore_height = 0;
    uint32_t       id = 0;
    mw_err_t       e;

    memset(name, 0, sizeof(name));
    memset(pass, 0, sizeof(pass));
    memset(entropy, 0, sizeof(entropy));
    memset(material, 0, sizeof(material));
    memset(&ps, 0, sizeof(ps));
    memset(&keys, 0, sizeof(keys));

    // RNG degraded mode (owner's decision, 2026-11): no new seed from a
    // generator that failed its self-test - not even with dice, which are
    // mixed with that generator. Importing and signing stay available.
    if (!mw_random_healthy()) {
        MW_LOGE("wallet", "create refused: RNG fault");
        mw_ui_message(TX(XSTR_RNG_FAULT_TITLE), TX(XSTR_RNG_FAULT_CREATE));
        return MW_ERR_ABORTED;
    }

    if (!ensure_secure_key()) return MW_ERR_ABORTED;

    if (ask_text(TX(XSTR_WALLET_NAME), TX(XSTR_FLD_NAME), name, sizeof(name)) != MW_OK) return MW_ERR_ABORTED;
    if (name[0] == '\0') snprintf(name, sizeof(name), "%s", TX(XSTR_CREATE_TITLE));

    const char* fmt_items[] = { T(STR_SEED_LEGACY25), T(STR_SEED_POLYSEED16) };
    const int   fmt = mw_ui_choose(T(STR_SEED_TYPE), fmt_items, 2, 0);
    if (fmt < 0) return MW_ERR_ABORTED;
    const mw_seed_type_t type = (fmt == 1) ? MW_SEED_POLYSEED : MW_SEED_MONERO_LEGACY;
    const int n_words = (type == MW_SEED_POLYSEED) ? MW_POLYSEED_WORDS : MW_LEGACY_SEED_WORDS;
    const mw_wordlist_t* wl = wl_for(type);

    const char* ent_items[] = { T(STR_ENTROPY_TRNG), T(STR_ENTROPY_DICE) };
    const int   src = mw_ui_choose(TX(XSTR_ENTROPY_SOURCE), ent_items, 2, 0);
    if (src < 0) return MW_ERR_ABORTED;

    if (src == 0) {
        // Health tests on a fresh raw sample, then 64 fresh TRNG bytes mixed
        // into the DRBG: the seed does not rest on the boot seeding alone.
        if (mw_random_reseed() != MW_RNG_OK) {
            mw_ui_message(TX(XSTR_RNG_FAULT_TITLE), TX(XSTR_RNG_FAULT_CREATE));
            return MW_ERR_IO;
        }
        mw_random_bytes(entropy, sizeof(entropy));
    } else {
        uint8_t rolls[MW_DICE_MAX_ROLLS];
        int     rolled = 0;
        memset(rolls, 0, sizeof(rolls));
        if (!mw_screen_dice_run(rolls, (int)sizeof(rolls), &rolled)) {
            mw_memzero(rolls, sizeof(rolls));
            return MW_ERR_ABORTED;
        }
        const mw_err_t de = mw_dice_to_entropy(rolls, (size_t)rolled, entropy);
        mw_memzero(rolls, sizeof(rolls));
        if (de != MW_OK) { ui_err(de); e = de; goto fail; }

        // The rolls are combined with the hardware TRNG, not used alone:
        //     entropy = HMAC-SHA512(key = TRNG(32), dice_entropy)[0..32)
        // The seed is at least as strong as the better of the two sources -
        // biased dice cannot weaken it and a broken TRNG is covered by the
        // dice. (Consequence: the seed cannot be recomputed from the rolls.)
        if (mw_random_reseed() != MW_RNG_OK) {
            mw_ui_message(TX(XSTR_RNG_FAULT_TITLE), TX(XSTR_RNG_FAULT_CREATE));
            e = MW_ERR_IO;
            goto fail;
        }
        {
            uint8_t trng[32], mixed[64];
            mw_random_bytes(trng, sizeof(trng));
            mw_hmac_sha512(trng, sizeof(trng), entropy, sizeof(entropy), mixed);
            memcpy(entropy, mixed, sizeof(entropy));
            mw_memzero(trng, sizeof(trng));
            mw_memzero(mixed, sizeof(mixed));
        }
        MW_LOGP("dice rolls mixed with the hardware TRNG");
        mw_ui_message(TX(XSTR_ENTROPY_SOURCE), TX(XSTR_DICE_MIXED));
    }

    if (type == MW_SEED_MONERO_LEGACY) {
        // Canonical phrase (audit round 2, item 3): Monero encodes the spend
        // key already reduced mod l. Raw 256-bit entropy exceeds l in ~15 of
        // 16 cases, and Feather / monero-cli would then show a different
        // phrase for the same address after a restore.
        mw_scalar_t sk;
        memcpy(sk.b, entropy, 32);
        mw_sc_reduce32(&sk);
        memcpy(material, sk.b, 32);
        mw_memzero(&sk, sizeof(sk));
        material_len = 32;
        restore_height = ask_birth_new();
        e = mw_legacy_seed_encode(material, wl, indices);
    } else {
        restore_height = ask_birth_new();
        const uint64_t born = restore_height ? mw_height_time(restore_height, active_network()) : 0;
        e = mw_polyseed_create(entropy, sizeof(entropy), born, 0, &ps);
        if (e == MW_OK) e = mw_polyseed_encode(&ps, wl, indices);
        if (e == MW_OK) e = mw_polyseed_pack(&ps, material, sizeof(material), &material_len);
    }
    mw_memzero(entropy, sizeof(entropy));
    if (e != MW_OK) { ui_err(e); goto fail; }

    for (int i = 0; i < n_words; i++) words[i] = mw_wordlist_word(wl, indices[i]);

    if (!mw_screen_seed_display_run(words, n_words)) { e = MW_ERR_ABORTED; goto fail; }
    mw_ui_message(T(STR_VERIFY_SEED), TX(XSTR_SEED_WRITTEN_Q));
    if (!mw_screen_seed_verify_run(words, n_words, kb_mode_for(type))) {
        e = MW_ERR_ABORTED;
        goto fail;
    }

    // TZ 5.2: the passphrase, after the seed was verified.
    e = mw_flow_passphrase(pass, sizeof(pass));
    if (e != MW_OK) goto fail;
    {
        char hint[MW_PP_HINT_LEN + 8];
        hint[0] = 0;
        if (pass[0]) (void)ask_pp_hint(hint, sizeof(hint));
        e = store_seed_wallet(name, type, material, material_len, restore_height, pass,
                              &id, &keys);
        if (e == MW_OK && hint[0]) (void)mw_wallet_set_pp_hint(id, hint);
        mw_memzero(hint, sizeof(hint));
    }
    if (e != MW_OK) { ui_err(e); goto fail; }
    mw_wallet_set_active(id);
    MW_LOGI("wallet", "wallet created (%s)",
            type == MW_SEED_POLYSEED ? "polyseed" : "legacy 25 words");

    // The address of the wallet the user will use, to compare with Feather.
    show_address(&keys);
    mw_ui_message(T(STR_SUCCESS), TX(XSTR_WALLET_CREATED));
    e = MW_OK;

fail:
    mw_memzero(&keys, sizeof(keys));
    mw_memzero(&ps, sizeof(ps));
    mw_memzero(material, sizeof(material));
    mw_memzero(entropy, sizeof(entropy));
    mw_memzero(indices, sizeof(indices));
    mw_memzero(pass, sizeof(pass));
    mw_memzero(name, sizeof(name));
    mw_session_wipe_input();
    return e;
}

// ===========================================================================
//  Raw key import (TZ 4.2) - no seed, therefore no passphrase variant
// ===========================================================================
static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex32(const char* in, uint8_t out[32]) {
    if (!in || strlen(in) != 64) return false;
    for (int i = 0; i < 32; i++) {
        const int hi = hex_digit(in[2 * i]);
        const int lo = hex_digit(in[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

enum { HEX_OK = 1, HEX_EMPTY = 0, HEX_CANCEL = -1, HEX_BAD = -2 };

static int ask_hex32(const char* title, uint8_t out[32]) {
    char hex[80];
    memset(hex, 0, sizeof(hex));
    if (ask_text(title, TX(XSTR_FLD_KEY_HEX), hex, sizeof(hex)) != MW_OK) {
        mw_memzero(hex, sizeof(hex));
        return HEX_CANCEL;
    }
    if (hex[0] == '\0') { mw_memzero(hex, sizeof(hex)); return HEX_EMPTY; }
    const bool ok = parse_hex32(hex, out);
    mw_memzero(hex, sizeof(hex));
    return ok ? HEX_OK : HEX_BAD;
}

static mw_err_t hex_result(int r, bool required, bool* filled) {
    *filled = (r == HEX_OK);
    if (r == HEX_OK)     return MW_OK;
    if (r == HEX_CANCEL) return MW_ERR_ABORTED;
    if (r == HEX_EMPTY && !required) return MW_OK;
    mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_KEY_HEX_BAD));
    return MW_ERR_INVALID_ARG;
}

static mw_err_t flow_import_keys(void) {
    char        name[WALLET_NAME_LEN];
    mw_seckey_t spend, view;
    mw_pubkey_t spend_pub;
    mw_account_keys_t keys;
    bool        have_spend = false, have_view = false;
    uint32_t    restore_height = 0;
    uint32_t    id = 0;
    mw_err_t    e  = MW_OK;
    int         r;

    memset(name, 0, sizeof(name));
    memset(&spend, 0, sizeof(spend));
    memset(&view, 0, sizeof(view));
    memset(&spend_pub, 0, sizeof(spend_pub));
    memset(&keys, 0, sizeof(keys));

    if (!ensure_secure_key()) return MW_ERR_ABORTED;
    if (ask_text(TX(XSTR_WALLET_NAME), TX(XSTR_FLD_NAME), name, sizeof(name)) != MW_OK) return MW_ERR_ABORTED;
    if (name[0] == '\0') snprintf(name, sizeof(name), "%s", TX(XSTR_IMPORT_TITLE));

    r = ask_hex32(TX(XSTR_KEY_SPEND_SEC), spend.b);
    e = hex_result(r, false, &have_spend);
    if (e != MW_OK) goto fail;
    if (have_spend && (!mw_sc_check(&spend) || mw_sc_is_zero(&spend))) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_KEY_HEX_BAD));
        e = MW_ERR_INVALID_ARG;
        goto fail;
    }
    if (have_spend &&
        !seed_weak_confirm(mw_seed_check_secret(spend.b, 32, 256, 1))) {
        e = MW_ERR_ABORTED;
        goto fail;
    }

    r = ask_hex32(TX(XSTR_KEY_VIEW_SEC), view.b);
    e = hex_result(r, !have_spend, &have_view);
    if (e != MW_OK) goto fail;
    if (have_view && (!mw_sc_check(&view) || mw_sc_is_zero(&view))) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_KEY_HEX_BAD));
        e = MW_ERR_INVALID_ARG;
        goto fail;
    }

    if (!have_spend) {
        bool have_pub = false;
        r = ask_hex32(TX(XSTR_KEY_SPEND_PUB), spend_pub.b);
        e = hex_result(r, true, &have_pub);
        if (e != MW_OK) goto fail;
        if (!mw_point_check_public(&spend_pub)) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_KEY_HEX_BAD));
            e = MW_ERR_SUBGROUP;
            goto fail;
        }
        mw_ui_message(TX(XSTR_IMPORT_KEYS), TX(XSTR_KEY_VIEW_ONLY));
    }

    restore_height = ask_birth_old();

    e = mw_wallet_create_from_keys(name, have_spend ? &spend : NULL,
                                   have_view ? &view : NULL,
                                   have_spend ? NULL : &spend_pub, restore_height, &id);
    if (e != MW_OK) { ui_err(e); goto fail; }
    mw_wallet_set_active(id);
    MW_LOGI("wallet", "wallet imported from keys (%s)", have_spend ? "full" : "view-only");

    if (mw_wallet_load_keys(id, "", &keys) == MW_OK) show_address(&keys);
    mw_ui_message(T(STR_SUCCESS), TX(XSTR_WALLET_CREATED));
    e = MW_OK;

fail:
    mw_memzero(&keys, sizeof(keys));
    mw_memzero(&spend, sizeof(spend));
    mw_memzero(&view, sizeof(view));
    mw_memzero(&spend_pub, sizeof(spend_pub));
    mw_memzero(name, sizeof(name));
    mw_session_wipe_input();
    return e;
}

static int checksum_suspect(mw_seed_type_t type) {
    return (type == MW_SEED_POLYSEED) ? 0 : (MW_LEGACY_SEED_WORDS - 1);
}

// Typing a phrase word by word: words start..n-1 into indices (the word
// `suspect` highlighted); Back goes one word back, Restart from the first.
static mw_err_t ask_seed_words(mw_seed_type_t type, const char* title, uint16_t* indices,
                               int start, int suspect) {
    char word[MW_FLOW_WORD_CAP];
    const int n_words = (type == MW_SEED_POLYSEED) ? MW_POLYSEED_WORDS : MW_LEGACY_SEED_WORDS;
    const mw_wordlist_t* wl = wl_for(type);
    mw_err_t e = MW_OK;
    memset(word, 0, sizeof(word));
    for (int i = start; i < n_words; ) {
        mw_kb_ctx_t kc;
        memset(&kc, 0, sizeof(kc));
        kc.mode       = kb_mode_for(type);
        kc.type       = mw_ui_settings()->keyboard;
        kc.title      = title;
        kc.word_index = i + 1;
        kc.word_total = n_words;
        kc.allow_back = (i > 0);
        kc.highlight  = (i == suspect);

        const mw_err_t r = mw_kb_run(&kc, word, sizeof(word));
        if (r == MW_KB_BACK)    { if (i > 0) i--; continue; }
        if (r == MW_KB_RESTART) {
            i = 0; suspect = -1;
            memset(indices, 0, sizeof(uint16_t) * MW_MAX_SEED_WORDS);
            continue;
        }
        if (r != MW_OK)         { e = MW_ERR_ABORTED; break; }

        const int idx = mw_wordlist_find(wl, word);
        if (idx < 0) {
            char msg[64];
            snprintf(msg, sizeof(msg), TX(XSTR_SEED_WORD_BAD), i + 1);
            mw_ui_message(T(STR_ERR_GENERIC), msg);
            continue;
        }
        indices[i] = (uint16_t)idx;
        i++;
    }
    mw_memzero(word, sizeof(word));
    return e;
}

// ===========================================================================
//  0.3.33: seeds from other wallets (foreign_seed.h, slip39.h)
//    BIP-39 12-24 words: Trezor (SLIP-10 ed25519), Cake / Unstoppable
//    (BIP-32 secp256k1) or Ledger (BIP-32 secp256k1 + keccak); Trezor SLIP-39 Shamir: one 20/33-word share or
//    several. The result is stored as a legacy 25-word Monero seed (the same
//    keys the other wallet uses), so nothing else in the firmware changes.
// ===========================================================================

// Types words start..end-1 of an n-word phrase (shown as "i of total"),
// constrained to `wl` / `mode`. Back steps one word back (not below
// `start`); a very long Back restarts from word 1 when start is 0.
static mw_err_t ask_words_ex(mw_kb_mode_t mode, const mw_wordlist_t* wl,
                             const char* title, uint16_t* indices, int start,
                             int end, int total, int suspect) {
    char word[MW_FLOW_WORD_CAP];
    mw_err_t e = MW_OK;
    memset(word, 0, sizeof(word));
    for (int i = start; i < end; ) {
        mw_kb_ctx_t kc;
        memset(&kc, 0, sizeof(kc));
        kc.mode       = mode;
        kc.type       = mw_ui_settings()->keyboard;
        kc.title      = title;
        kc.word_index = i + 1;
        kc.word_total = total;
        kc.allow_back = (i > start);
        kc.highlight  = (i == suspect);

        const mw_err_t r = mw_kb_run(&kc, word, sizeof(word));
        if (r == MW_KB_BACK)    { if (i > start) i--; continue; }
        if (r == MW_KB_RESTART) {
            if (start == 0) {
                i = 0; suspect = -1;
                memset(indices, 0, sizeof(uint16_t) * (size_t)total);
            }
            continue;
        }
        if (r != MW_OK)         { e = MW_ERR_ABORTED; break; }

        const int idx = mw_wordlist_find(wl, word);
        if (idx < 0) {
            char msg[64];
            snprintf(msg, sizeof(msg), TX(XSTR_SEED_WORD_BAD), i + 1);
            mw_ui_message(T(STR_ERR_GENERIC), msg);
            continue;
        }
        indices[i] = (uint16_t)idx;
        i++;
    }
    mw_memzero(word, sizeof(word));
    return e;
}

// After a failed checksum: the user picks the word to retype (the list shows
// what was typed), or retypes everything. MW_OK: fixed one word or retyped
// all, check again.
static mw_err_t fix_phrase(mw_kb_mode_t mode, const mw_wordlist_t* wl,
                           const char* title, uint16_t* indices, int n) {
    char  lines[MW_SLIP39_MAX_WORDS + 1][16];
    const char* items[MW_SLIP39_MAX_WORDS + 1];
    if (n > MW_SLIP39_MAX_WORDS) n = MW_SLIP39_MAX_WORDS;
    for (int i = 0; i < n; i++) {
        const char* w = mw_wordlist_word(wl, indices[i]);
        snprintf(lines[i], sizeof(lines[i]), "%d. %s", i + 1, w ? w : "?");
        items[i] = lines[i];
    }
    snprintf(lines[n], sizeof(lines[n]), "%s", "");
    items[n] = TX(XSTR_IMP_RETYPE);
    const int pick = mw_ui_choose(TX(XSTR_IMP_FIX_Q), items, n + 1, 0);
    mw_memzero(lines, sizeof(lines));
    if (pick < 0) return MW_ERR_ABORTED;
    if (pick == n) {
        memset(indices, 0, sizeof(uint16_t) * (size_t)n);
        return ask_words_ex(mode, wl, title, indices, 0, n, n, -1);
    }
    return ask_words_ex(mode, wl, title, indices, pick, pick + 1, n, pick);
}

// The other wallet's passphrase (Trezor hidden wallet / BIP-39 25th word).
// It goes into the BIP-39 / SLIP-39 derivation, never into this device's
// passphrase record. out = "" for none.
static mw_err_t ask_foreign_passphrase(char* out, size_t cap) {
    mw_ui_message(TX(XSTR_IMP_PP_TITLE), TX(XSTR_IMP_PP_INFO));
    const char* items[] = { TX(XSTR_IMP_PP_NONE), TX(XSTR_IMP_PP_ENTER) };
    for (;;) {
        memset(out, 0, cap);
        const int c = mw_ui_choose(TX(XSTR_IMP_PP_TITLE), items, 2, 0);
        if (c < 0) return MW_ERR_ABORTED;
        if (c == 0) return MW_OK;
        if (ask_text(TX(XSTR_IMP_PP_TITLE), T(STR_PASSPHRASE), out, cap) != MW_OK) continue;
        if (out[0]) return MW_OK;
    }
}

// PBKDF2 progress for the BIP-39 / SLIP-39 key stretching.
typedef struct { slow_progress_t sp; uint32_t total; uint32_t done; } kdf_progress_t;
static void kdf_progress_cb(uint32_t iterations_done, void* u) {
    kdf_progress_t* p = (kdf_progress_t*)u;
    p->done += iterations_done;
    const uint32_t pm = p->total ? (p->done >= p->total ? 1000u
                                    : (uint32_t)((uint64_t)p->done * 1000u / p->total)) : 0u;
    slow_progress_cb((int)pm, &p->sp);
}
static void kdf_progress_begin(kdf_progress_t* p, uint32_t total) {
    memset(p, 0, sizeof(*p));
    p->sp.title = TX(XSTR_IMP_DERIVE);
    p->sp.last  = -1;
    p->total    = total;
    mw_ui_progress(p->sp.title, 0, NULL);
    mw_pbkdf2_set_progress(kdf_progress_cb, p);
}
static void kdf_progress_end(void) {
    mw_pbkdf2_set_progress(NULL, NULL);
    mw_ui_progress_close();
}

// Shows the address and asks. 0 = matches/save, 1 = try the other scheme
// (BIP-39 only), -1 = cancel.
static int foreign_address_check(const uint8_t legacy[32], bool offer_other) {
    mw_account_keys_t keys;
    memset(&keys, 0, sizeof(keys));
    if (mw_seed_to_keys(MW_SEED_MONERO_LEGACY, legacy, 32, "", &keys) != MW_OK) return -1;
    show_address(&keys);
    mw_memzero(&keys, sizeof(keys));
    const char* items[] = { TX(XSTR_IMP_ADDR_OK), T(STR_CANCEL), TX(XSTR_IMP_ADDR_OTHER) };
    const int c = mw_ui_choose(TX(XSTR_IMP_ADDR_Q), items, offer_other ? 3 : 2, 0);
    if (c == 0) return 0;
    if (c == 2) return 1;
    return -1;
}

// Restore height, then the usual storing as a legacy wallet.
static mw_err_t store_foreign_wallet(const char* name, const uint8_t legacy[32],
                                     const char* how) {
    uint32_t restore_height = 0;
    uint32_t id = 0;
    mw_account_keys_t keys;
    memset(&keys, 0, sizeof(keys));
    restore_height = ask_birth_old();
    mw_err_t e = store_seed_wallet(name, MW_SEED_MONERO_LEGACY, legacy, 32,
                                   restore_height, "", &id, &keys);
    if (e != MW_OK) { ui_err(e); goto out; }
    mw_wallet_set_active(id);
    MW_LOGI("wallet", "wallet imported (%s)", how);
    if (mw_ui_confirm(T(STR_SUCCESS), TX(XSTR_IMP_SAVED), TX(XSTR_IMP_SHOW25),
                      TX(XSTR_IMP_SKIP))) {
        const mw_wordlist_t* lwl = mw_wordlist(MW_WL_MONERO_EN);
        uint16_t    widx[MW_LEGACY_SEED_WORDS];
        const char* words[MW_LEGACY_SEED_WORDS];
        memset(words, 0, sizeof(words));
        if (mw_legacy_seed_encode(legacy, lwl, widx) == MW_OK) {
            for (int i = 0; i < MW_LEGACY_SEED_WORDS; i++) words[i] = mw_wordlist_word(lwl, widx[i]);
            (void)mw_screen_seed_display_run(words, MW_LEGACY_SEED_WORDS);
        }
        mw_memzero(widx, sizeof(widx));
        mw_memzero((void*)words, sizeof(words));
    }
out:
    mw_memzero(&keys, sizeof(keys));
    return e;
}

static mw_err_t flow_import_bip39(void) {
    char     name[WALLET_NAME_LEN];
    char     pass[MW_PASSPHRASE_MAX];
    uint16_t idx[MW_BIP39_WORDS_MAX];
    uint8_t  seed[64];
    uint8_t  legacy[32];
    int      scheme;
    int      n;
    mw_err_t e = MW_OK;
    const mw_wordlist_t* wl = mw_wordlist(MW_WL_BIP39_EN);

    memset(name, 0, sizeof(name));
    memset(pass, 0, sizeof(pass));
    memset(idx, 0, sizeof(idx));
    memset(seed, 0, sizeof(seed));
    memset(legacy, 0, sizeof(legacy));

    if (!ensure_secure_key()) return MW_ERR_ABORTED;
    // Index = mw_foreign_scheme_t (Trezor 0, Cake/Unstoppable 1, Ledger 2).
    const char* src[] = { TX(XSTR_IMP_SRC_TREZOR), TX(XSTR_IMP_SRC_CAKE),
                          TX(XSTR_IMP_SRC_LEDGER) };
    scheme = mw_ui_choose(TX(XSTR_IMP_SRC), src, 3, 0);
    if (scheme < 0) return MW_ERR_ABORTED;
    {
        const char* cnt[] = { "12", "18", "24", "15", "21" };
        static const int vals[] = { 12, 18, 24, 15, 21 };
        const int c = mw_ui_choose(TX(XSTR_IMP_WORDS), cnt, 5, 0);
        if (c < 0) return MW_ERR_ABORTED;
        n = vals[c];
    }
    if (ask_text(TX(XSTR_WALLET_NAME), TX(XSTR_FLD_NAME), name, sizeof(name)) != MW_OK) return MW_ERR_ABORTED;
    if (name[0] == '\0') snprintf(name, sizeof(name), "%s", TX(XSTR_IMPORT_TITLE));

    e = ask_words_ex(MW_KB_MODE_SEED_POLYSEED, wl, TX(XSTR_IMPORT_TITLE), idx, 0, n, n, -1);
    while (e == MW_OK && (e = mw_bip39_check(idx, n)) == MW_ERR_CHECKSUM) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_IMP_BIP39_BAD));
        e = fix_phrase(MW_KB_MODE_SEED_POLYSEED, wl, TX(XSTR_IMPORT_TITLE), idx, n);
    }
    if (e != MW_OK) { if (e != MW_ERR_ABORTED) ui_err(e); goto fail; }
    if (!seed_weak_confirm(mw_seed_check_words(idx, n, 2048u))) { e = MW_ERR_ABORTED; goto fail; }

    e = ask_foreign_passphrase(pass, sizeof(pass));
    if (e != MW_OK) goto fail;

    {
        kdf_progress_t kp;
        kdf_progress_begin(&kp, 2048u);
        e = mw_bip39_seed(idx, n, pass, seed);
        kdf_progress_end();
    }
    mw_memzero(pass, sizeof(pass));
    if (e != MW_OK) { ui_err(e); goto fail; }

    for (;;) {
        e = mw_foreign_to_legacy((mw_foreign_scheme_t)scheme, seed, sizeof(seed), 0, legacy);
        if (e != MW_OK) { ui_err(e); goto fail; }
        const int r = foreign_address_check(legacy, true);
        if (r == 0) break;
        if (r < 0) { e = MW_ERR_ABORTED; goto fail; }
        // Address did not match: pick another wallet (same phrase and passphrase).
        const int other = mw_ui_choose(TX(XSTR_IMP_SRC), src, 3, (scheme + 1) % 3);
        if (other < 0) { e = MW_ERR_ABORTED; goto fail; }
        scheme = other;
    }
    mw_memzero(seed, sizeof(seed));
    e = store_foreign_wallet(name, legacy,
                             scheme == 0 ? "BIP-39, Trezor"
                             : scheme == 2 ? "BIP-39, Ledger" : "BIP-39, Cake/Unstoppable");

fail:
    mw_memzero(name, sizeof(name));
    mw_memzero(pass, sizeof(pass));
    mw_memzero(idx, sizeof(idx));
    mw_memzero(seed, sizeof(seed));
    mw_memzero(legacy, sizeof(legacy));
    mw_session_wipe_input();
    return e;
}

// "Groups needed / collected" summary after each accepted share.
static void slip39_status_text(const mw_slip39_status_t* st, char* out, size_t cap) {
    size_t used = 0;
    int w = snprintf(out, cap, TX(XSTR_SLIP_STATUS_HEAD),
                     st->group_threshold, st->group_count, st->groups_done);
    used = (w > 0 && (size_t)w < cap) ? (size_t)w : cap - 1;
    for (int g = 0; g < MW_SLIP39_MAX_GROUPS && used + 1 < cap; g++) {
        if (!st->need[g]) continue;
        w = snprintf(out + used, cap - used, "\n");
        if (w > 0) used += (size_t)w;
        if (used + 1 >= cap) break;
        w = snprintf(out + used, cap - used, TX(XSTR_SLIP_STATUS_GROUP),
                     g + 1, st->have[g] > st->need[g] ? st->need[g] : st->have[g], st->need[g]);
        if (w > 0) used += ((size_t)w < cap - used) ? (size_t)w : cap - used - 1;
    }
}

static mw_err_t flow_import_slip39(void) {
    char     name[WALLET_NAME_LEN];
    char     pass[MW_PASSPHRASE_MAX];
    char     title[40];
    uint16_t idx[MW_SLIP39_MAX_WORDS];
    uint8_t  ms[MW_SLIP39_MAX_SECRET];
    uint8_t  legacy[32];
    size_t   ms_len = 0;
    int      n = MW_SLIP39_WORDS_128;
    mw_err_t e = MW_OK;
    const mw_wordlist_t* wl = mw_wordlist(MW_WL_SLIP39_EN);
    // 0.3.44: the shares are seed material: internal RAM only (secure_mem.h).
    mw_slip39_set_t* set = (mw_slip39_set_t*)mw_secure_alloc(sizeof(mw_slip39_set_t));
    if (set == NULL || wl == NULL) {
        mw_secure_free(set, sizeof(mw_slip39_set_t));
        ui_err(MW_ERR_MEMORY);
        return MW_ERR_MEMORY;
    }

    memset(name, 0, sizeof(name));
    memset(pass, 0, sizeof(pass));
    memset(idx, 0, sizeof(idx));
    memset(ms, 0, sizeof(ms));
    memset(legacy, 0, sizeof(legacy));
    mw_slip39_set_init(set);

    if (!ensure_secure_key()) { e = MW_ERR_ABORTED; goto fail; }
    mw_ui_message(TX(XSTR_IMP_SLIP39), TX(XSTR_SLIP_INFO));
    {
        const char* cnt[] = { "20", "33" };
        const int c = mw_ui_choose(TX(XSTR_IMP_WORDS), cnt, 2, 0);
        if (c < 0) { e = MW_ERR_ABORTED; goto fail; }
        n = c == 0 ? MW_SLIP39_WORDS_128 : MW_SLIP39_WORDS_256;
    }
    if (ask_text(TX(XSTR_WALLET_NAME), TX(XSTR_FLD_NAME), name, sizeof(name)) != MW_OK) { e = MW_ERR_ABORTED; goto fail; }
    if (name[0] == '\0') snprintf(name, sizeof(name), "%s", TX(XSTR_IMPORT_TITLE));

    for (int part = 1; ; ) {
        mw_slip39_share_t sh;
        snprintf(title, sizeof(title), TX(XSTR_SLIP_SHARE), part);
        memset(idx, 0, sizeof(idx));
        e = ask_words_ex(MW_KB_MODE_SEED_SLIP39, wl, title, idx, 0, n, n, -1);
        while (e == MW_OK) {
            e = mw_slip39_decode(idx, n, &sh);
            if (e == MW_OK) break;
            if (e != MW_ERR_CHECKSUM) {
                mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_FORMAT));
                e = MW_ERR_FORMAT;
                break;
            }
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_SHARE_BAD));
            e = fix_phrase(MW_KB_MODE_SEED_SLIP39, wl, title, idx, n);
        }
        if (e == MW_ERR_ABORTED) goto fail;
        if (e == MW_OK) {
            const mw_slip39_add_t r = mw_slip39_set_add(set, &sh);
            mw_memzero(&sh, sizeof(sh));
            switch (r) {
            case MW_SLIP39_ADDED:        part++; break;
            case MW_SLIP39_DUPLICATE:    mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_DUP)); break;
            case MW_SLIP39_OTHER_BACKUP: mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_OTHER)); break;
            case MW_SLIP39_MISMATCH:     mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_MISMATCH)); break;
            case MW_SLIP39_GROUP_FULL:   mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_GROUP_FULL)); break;
            case MW_SLIP39_ENOUGH:       break;
            case MW_SLIP39_FULL:
            default:                     mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_FULL));
                                         e = MW_ERR_TOO_MANY; goto fail;
            }
        }
        e = MW_OK;
        mw_slip39_status_t st;
        if (mw_slip39_status(set, &st)) break;
        if (set->count == 0) continue;               // first share was refused
        char msg[400];
        slip39_status_text(&st, msg, sizeof(msg));
        if (!mw_ui_confirm(TX(XSTR_IMP_SLIP39), msg, TX(XSTR_SLIP_NEXT), T(STR_CANCEL))) {
            e = MW_ERR_ABORTED;
            goto fail;
        }
    }
    mw_memzero(idx, sizeof(idx));

    e = ask_foreign_passphrase(pass, sizeof(pass));
    if (e != MW_OK) goto fail;
    {
        kdf_progress_t kp;
        kdf_progress_begin(&kp, 10000u << set->share[0].iter_exp);
        e = mw_slip39_combine(set, pass, ms, &ms_len);
        kdf_progress_end();
    }
    mw_memzero(pass, sizeof(pass));
    mw_slip39_set_wipe(set);
    if (e == MW_ERR_CHECKSUM) { mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_SLIP_DIGEST)); goto fail; }
    if (e != MW_OK) { ui_err(e); goto fail; }

    e = mw_foreign_to_legacy(MW_FOREIGN_TREZOR, ms, ms_len, 0, legacy);
    mw_memzero(ms, sizeof(ms));
    if (e != MW_OK) { ui_err(e); goto fail; }
    if (foreign_address_check(legacy, false) != 0) { e = MW_ERR_ABORTED; goto fail; }
    e = store_foreign_wallet(name, legacy, "SLIP-39, Trezor");

fail:
    mw_slip39_set_wipe(set);
    mw_secure_free(set, sizeof(mw_slip39_set_t));
    mw_memzero(name, sizeof(name));
    mw_memzero(pass, sizeof(pass));
    mw_memzero(idx, sizeof(idx));
    mw_memzero(ms, sizeof(ms));
    mw_memzero(legacy, sizeof(legacy));
    mw_session_wipe_input();
    return e;
}

// ===========================================================================
//  Import wallet (TZ 4.2, 5.7, 5.8)
// ===========================================================================
static mw_err_t flow_import_wallet(void) {
    char     name[WALLET_NAME_LEN];
    char     pass[MW_PASSPHRASE_MAX];
    uint16_t indices[MW_MAX_SEED_WORDS];
    uint8_t  material[MW_POLYSEED_BLOB_MAX];
    size_t   material_len = 0;
    mw_polyseed_t ps;
    mw_account_keys_t keys;
    uint32_t restore_height = 0;
    uint32_t id = 0;
    mw_err_t e = MW_OK;
    mw_seed_type_t type = MW_SEED_MONERO_LEGACY;
    int      n_words = MW_LEGACY_SEED_WORDS;
    const mw_wordlist_t* wl = NULL;
    int      start   = 0;
    int      suspect = -1;

    memset(name, 0, sizeof(name));
    memset(pass, 0, sizeof(pass));
    memset(indices, 0, sizeof(indices));
    memset(material, 0, sizeof(material));
    memset(&ps, 0, sizeof(ps));
    memset(&keys, 0, sizeof(keys));

    {
        // 0.3.33: BIP-39 (Trezor / Cake / Unstoppable) and Trezor SLIP-39.
        const char* fmt_items[] = { T(STR_SEED_LEGACY25), T(STR_SEED_POLYSEED16),
                                    TX(XSTR_IMP_BIP39), TX(XSTR_IMP_SLIP39),
                                    TX(XSTR_IMPORT_KEYS) };
        const int   fmt = mw_ui_choose(T(STR_SEED_TYPE), fmt_items, 5, 0);
        if (fmt < 0) return MW_ERR_ABORTED;
        if (fmt == 2) return flow_import_bip39();
        if (fmt == 3) return flow_import_slip39();
        if (fmt == 4) return flow_import_keys();
        type = (fmt == 1) ? MW_SEED_POLYSEED : MW_SEED_MONERO_LEGACY;
    }
    n_words = (type == MW_SEED_POLYSEED) ? MW_POLYSEED_WORDS : MW_LEGACY_SEED_WORDS;
    wl = wl_for(type);

    if (!ensure_secure_key()) return MW_ERR_ABORTED;
    if (ask_text(TX(XSTR_WALLET_NAME), TX(XSTR_FLD_NAME), name, sizeof(name)) != MW_OK) return MW_ERR_ABORTED;
    if (name[0] == '\0') snprintf(name, sizeof(name), "%s", TX(XSTR_IMPORT_TITLE));

    for (;;) {
        if (ask_seed_words(type, TX(XSTR_IMPORT_TITLE), indices, start, suspect) != MW_OK) {
            e = MW_ERR_ABORTED;
            goto fail;
        }

        if (type == MW_SEED_MONERO_LEGACY) {
            e = mw_legacy_seed_decode(indices, wl, material);
            material_len = 32;
        } else {
            e = mw_polyseed_decode(indices, wl, &ps);
            if (e == MW_OK) {
                e = mw_polyseed_pack(&ps, material, sizeof(material), &material_len);
                if (e != MW_OK) { ui_err(e); goto fail; }
                restore_height = mw_polyseed_restore_height(&ps, active_network());
                s_birth_typed = false;
            }
        }
        if (e == MW_OK) {
            // Plausibility of the phrase (owner's request, 2026-11): warn,
            // never refuse - the wallet may be needed to move the funds out.
            uint32_t weak;
            if (type == MW_SEED_MONERO_LEGACY) {
                weak = mw_seed_check_words(indices, 24, 1626u) |
                       mw_seed_check_secret(material, 32, 256, 1);
            } else {
                weak = mw_seed_check_words(indices + 1, 15, 2048u) |
                       mw_seed_check_secret(ps.secret, MW_POLYSEED_SECRET_SIZE,
                                            MW_POLYSEED_SECRET_BITS, 0);
            }
            if (!seed_weak_confirm(weak)) { e = MW_ERR_ABORTED; goto fail; }
            break;
        }

        suspect = checksum_suspect(type);
        start   = suspect;
        {
            char msg[96];
            snprintf(msg, sizeof(msg), "%s\n", T(STR_CHECKSUM_FAIL));
            const size_t used = strlen(msg);
            snprintf(msg + used, sizeof(msg) - used, TX(XSTR_SEED_FIX_WORD), suspect + 1);
            if (!mw_ui_confirm(T(STR_ERR_GENERIC), msg, T(STR_NEXT), T(STR_CANCEL))) {
                goto fail;
            }
        }
    }

    // Cake Wallet / Cupcake phrases carry polyseed's "encrypted" flag: the
    // passphrase unmasks the phrase (no seed offset) and cannot be skipped.
    // Feather / ColdPunk phrases are plain; their passphrase is optional.
    {
        const bool cake = type == MW_SEED_POLYSEED && mw_polyseed_is_encrypted(&ps);
        if (cake) {
            MW_LOGI("wallet", "encrypted polyseed (Cake / Cupcake format)");
            mw_ui_message(T(STR_PASSPHRASE), TX(XSTR_SEED_CAKE));
        }
        for (;;) {
            e = mw_flow_passphrase(pass, sizeof(pass));
            if (e != MW_OK) goto fail;
            if (!cake || pass[0]) break;
            mw_ui_message(T(STR_PASSPHRASE), TX(XSTR_PP_REQUIRED));
        }
    }

    if (type == MW_SEED_MONERO_LEGACY) {
        restore_height = ask_birth_old();
    } else if (ps.birthday == 0) {
        // 0.3.74: the phrase carries no date ("skipped" at its creation, or
        // made in its first month): polyseed began in 2021-11 anyway.
        const uint32_t h = ask_birth_old();
        if (h > restore_height) restore_height = h;
    }

    {
        char hint[MW_PP_HINT_LEN + 8];
        hint[0] = 0;
        if (pass[0]) (void)ask_pp_hint(hint, sizeof(hint));
        e = store_seed_wallet(name, type, material, material_len, restore_height, pass,
                              &id, &keys);
        if (e == MW_OK && hint[0]) (void)mw_wallet_set_pp_hint(id, hint);
        mw_memzero(hint, sizeof(hint));
    }
    if (e != MW_OK) { ui_err(e); goto fail; }
    mw_wallet_set_active(id);
    MW_LOGI("wallet", "wallet imported (%s)",
            type == MW_SEED_POLYSEED ? "polyseed" : "legacy 25 words");

    show_address(&keys);
    mw_ui_message(T(STR_SUCCESS), TX(XSTR_WALLET_CREATED));
    e = MW_OK;

fail:
    mw_memzero(&keys, sizeof(keys));
    mw_memzero(&ps, sizeof(ps));
    mw_memzero(material, sizeof(material));
    mw_memzero(indices, sizeof(indices));
    mw_memzero(pass, sizeof(pass));
    mw_memzero(name, sizeof(name));
    mw_session_wipe_input();
    return e;
}

// ===========================================================================
//  The open wallet: state shared with the USB link's INFO
// ===========================================================================
static struct {
    bool     open;
    uint32_t id;
    uint8_t  variant;                     // 0 no passphrase, 1 with
    char     name[WALLET_NAME_LEN];
    uint32_t restore_height;
    uint8_t  shift_key[32];               // 0.3.75: mw_height_export()
} s_open;

// The open wallet's network (v0.3: kept per wallet); the device setting
// when no wallet is open (a wallet being created takes that one).
static mw_network_t active_network(void) {
    if (s_open.open) return (mw_network_t)mw_wallet_network(s_open.id);
    return mw_ui_settings()->network;
}

#define RCT_BLOCK 1220516u                  // RingCT began
// 0.3.74: the block of the wallet's first known payment, never later than the
// real one; 0 when the device cannot tell.
static uint32_t first_payment(uint32_t* upper, bool* whole) {
    uint64_t gidx = 0;
    bool old = false;
    if (upper) *upper = 0;
    if (whole) *whole = false;
    if (active_network() != MW_NET_MAINNET || !mw_ki_cache_first_output(&gidx, &old, whole)) return 0;
    if (old) {                              // from before RCT_BLOCK
        if (upper) *upper = 1600000u;
        return 1;
    }
    return mw_height_of_output(gidx, upper);
}

// The creation block in force for the open wallet: what was learned from its
// payments, or what is in its record; never above a payment it has. 0 = not
// known.
static uint32_t birth_block(void) {
    const uint16_t k = mw_ki_cache_birth();
    uint32_t h = (k && k != MW_KI_BIRTH_KEEP) ? (uint32_t)(k & MW_KI_BIRTH_MASK) * MW_KI_BIRTH_UNIT
                                              : s_open.restore_height;
    bool whole = false;
    uint32_t upper = 0;
    const uint32_t first = first_payment(&upper, &whole);
    // 0.3.84: a learned block may be the exact one the PC said (learn_birth()
    // took it from between the table's two blocks): not cut to the table's.
    const bool exact = k && k != MW_KI_BIRTH_KEEP && !(k & MW_KI_BIRTH_TYPED);
    if (h && first && h > (exact ? upper : first)) h = first;
    // 0.3.74-0.3.81 took the change of a payment signed here for the first
    // payment and could keep the first RingCT block as learned. With all
    // outputs known the real one is in force at once, without a new sync.
    if (k == RCT_BLOCK / MW_KI_BIRTH_UNIT && whole && first > h)
        h = first / MW_KI_BIRTH_UNIT * MW_KI_BIRTH_UNIT;
    return h;
}

// 0.3.77 (owner): a block on the screen is never round either. Only for the
// eye: what is compared and kept is the block itself.
static uint32_t birth_shown(uint32_t h) { return mw_height_shown(h, s_open.shift_key); }

// ... and what a program on the PC gets for it.
static uint32_t birth_for_pc(void) { return mw_height_export(birth_block(), s_open.shift_key); }

extern "C" void mw_shell_info(char* name, size_t cap, uint8_t* variant, uint8_t* network) {
    if (name && cap) snprintf(name, cap, "%s", s_open.open ? s_open.name : "");
    if (variant) *variant = s_open.open ? s_open.variant : 0;
    if (network) *network = (uint8_t)active_network();
}

static void link_state(uint8_t state) {
    uint8_t mask = 0;
    if (state == MW_LINK_STATE_WALLET)
        mask = (uint8_t)((1u << MW_FILE_KIND_OUTPUTS) | (1u << MW_FILE_KIND_UNSIGNED_TX));
    mw_link_set_state(state, mask);
}

// The result is in the outbox (or on the card): the PC may fetch it and send
// the next file at once, without waiting for the success message to go.
static void result_ready(void) {
    mw_link_bump_seq();
    link_state(MW_LINK_STATE_WALLET);
}

// How long a success message stays up. It closes itself (or on a tap / key)
// so the device is back in the wallet screen without an extra OK.
#define MW_SUCCESS_MS 2500
#define MW_NOTE_MS    8000       // the success message with notes (0.3.6)

// Progress of the long operations: a repaint per few percent and on every new
// stage. Also leaves a crash crumb (op/stage enums only) and, in debug mode,
// the crypto-task stack headroom. Never log from inside the crypto code.
typedef struct {
    const char* title;
    int         last;
    uint8_t     op;
    char        stage[48];
} op_progress_t;

// 0.3.78: the board's version is in hal_esp32.cpp; builds with another HAL
// (the site's emulator) have no panic record.
extern "C" __attribute__((weak)) void mw_hal_last_crash_detail(char* out, size_t cap) {
    if (out && cap) out[0] = 0;
}

static uint8_t crumb_stage_for(const char* stage) {
    if (!stage) return MW_CRUMB_STAGE_NONE;
    if (strstr(stage, "CLSAG"))        return MW_CRUMB_STAGE_CLSAG;
    if (strstr(stage, "bulletproof"))  return MW_CRUMB_STAGE_BPP;
    if (strstr(stage, "sealing"))      return MW_CRUMB_STAGE_SEAL;
    return MW_CRUMB_STAGE_KEYS;
}

static void ops_progress(void* user, const char* stage, uint32_t done, uint32_t total) {
    op_progress_t* p = (op_progress_t*)user;
    const int permille = total ? (int)((uint64_t)done * 1000u / total) : 0;
    const bool new_stage = stage && strncmp(p->stage, stage, sizeof(p->stage)) != 0;
    if (!new_stage && p->last >= 0 && permille - p->last < 20 && permille < 1000) return;
    if (new_stage) {
        snprintf(p->stage, sizeof(p->stage), "%s", stage);
        mw_hal_crumb_set(p->op, crumb_stage_for(stage));
        if (mw_log_debug_enabled())
            MW_LOGD("stack", "crypto min free %u B at %s", (unsigned)mw_stack_free_min(), stage);
    }
    p->last = permille;
    mw_ui_progress(p->title, permille, stage);
    // 0.3.35: signing and key image sync count as activity, so the autolock
    // can no longer fire in the middle (it took the USB result away).
    mw_ui_activity_kick();
}

// ===========================================================================
//  Files from the PC (task 3, algorithm steps 2-10)
// ===========================================================================
// Where a result goes: the USB link outbox (files from the PC) or the SD card
// (wallet menu -> SD card files). An SD sink names the file it wrote.
typedef struct result_sink {
    mw_err_t (*put)(struct result_sink* s, int kind, const uint8_t* data, size_t len);
    void*       ctx;
    const char* saved_as;     // set by the SD sink after a successful write
    bool        qr;           // 0.3.6: the result was shown as an animated QR
} result_sink_t;

static mw_err_t link_sink_put(result_sink_t* s, int kind, const uint8_t* data, size_t len) {
    MW_UNUSED(s);
    return mw_link_outbox_put((mw_file_kind_id_t)kind, data, len);
}
static result_sink_t s_link_sink = { link_sink_put, NULL, NULL, false };

// The key image cache is full: the result is valid, but the device can no
// longer track some outputs (a later transaction spending them is refused).
// The account's key image container crossed another 64 KiB step (v0.3):
// its size now tells a memory dump that this slot is a real account. Shown
// once per step.
static void ki_growth_warning(void) {
    const size_t sz = mw_ki_store_size();
    const uint32_t steps = (uint32_t)(sz / MW_KI_STORE_STEP);
    const uint32_t warned = mw_wallet_store_ki_warned();
    if (steps < warned) { (void)mw_wallet_store_set_ki_warned(steps); return; }
    if (steps <= 1 || steps <= warned) return;
    MW_LOGI("kicache", "container grew to %u KiB: warning shown", (unsigned)(sz / 1024u));
    char msg[256];
    snprintf(msg, sizeof(msg), TX(XSTR_KI_GROWN), (unsigned)(sz / 1024u));
    mw_ui_message(T(STR_KI_SYNC), msg);
    (void)mw_wallet_store_set_ki_warned(steps);
}

// 2026-11: "nearly full", once per open wallet; at the open also "full"
// (the next sync will only be kept in RAM).
static bool s_ki_low_warned;
static void ki_low_warning(bool at_open) {
    mw_ki_room_t r;
    if (s_ki_low_warned || mw_ki_store_room(&r) != MW_OK) return;
    MW_LOGI("kicache", "storage: container %u KiB, may grow to %u KiB; ~%u more key images "
            "(flash %u, RAM %u)", (unsigned)(r.container / 1024u), (unsigned)(r.limit / 1024u),
            (unsigned)r.more, (unsigned)r.more_flash, (unsigned)r.more_ram);
    if (!r.low) return;
    s_ki_low_warned = true;
    if (at_open && r.more == 0) {
        mw_ui_message(TX(XSTR_KI_RAM_TITLE), TX(r.by_ram ? XSTR_KI_FULL_OPEN_RAM : XSTR_KI_FULL_OPEN));
        return;
    }
    char msg[400];
    snprintf(msg, sizeof(msg), TX(r.by_ram ? XSTR_KI_LOW_RAM : XSTR_KI_LOW), (unsigned)r.more);
    mw_ui_message(TX(XSTR_KI_LOW_TITLE), msg);
}

// 2026-11: why the key images are only in RAM, for the message.
static const char* ki_ram_why(void) {
    switch (mw_ki_cache_ram_reason()) {
    case MW_ERR_TOO_MANY: return TX(XSTR_KI_WHY_FULL);
    case MW_ERR_MEMORY:   return TX(XSTR_KI_WHY_RAM);
    default:              return TX(XSTR_KI_WHY_IO);
    }
}

// 0.3.39: technical detail under a "flash error" message, so a photo of the
// screen tells where it failed: ki_cache.c line, file_store line + errno,
// free internal RAM / largest block.
static void ki_fault_detail(char* msg, size_t cap) {
    int fl = 0, fe = 0;
    mw_fstore_last_error(&fl, &fe);
    unsigned fr = 0, lg = 0;
#if MW_FLOWS_ESP_HEAP
    fr = (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024u);
    lg = (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) / 1024u);
#endif
    const size_t n = strlen(msg);
    if (n + 8 < cap)
        snprintf(msg + n, cap - n, "\n\n[ki %d / fs %d e%d / RAM %u (%u) KB%s]",
                 mw_ki_cache_fault_line(), fl, fe, fr, lg, mw_ble_running() ? " / BT" : "");
}

// 2026-11, "always notify": every failed save of the key image cache (and an
// open that could not read it) is shown - the cache lives on in RAM only
// for this session (signing works, nothing new survives the close).
static void ki_ram_notice(void) {
    if (!mw_ki_cache_ram_notice_take() || lock_requested()) return;
    s_ki_low_warned = true;
    char msg[800];
    if (mw_ki_cache_load_failed())
        snprintf(msg, sizeof(msg), "%s", TX(XSTR_KI_RAM_OPEN));
    else
        snprintf(msg, sizeof(msg), TX(XSTR_KI_RAM_MODE), ki_ram_why());
    ki_fault_detail(msg, sizeof(msg));
    mw_ui_message(TX(XSTR_KI_RAM_TITLE), msg);
}

// 0.3.48: a save shows a moving bar (owner: "При сохранении keyimages на
// экране ничего не происходит, хотя должен бежать прогрессбар").
typedef struct { const char* title; int last; } ki_bar_t;

static void ki_bar_cb(uint32_t done, uint32_t total, void* u) {
    ki_bar_t* b = (ki_bar_t*)u;
    const int pm = total ? (int)((uint64_t)done * 1000u / total) : 0;
    if (b->last >= 0 && pm - b->last < 20 && pm < 1000) return;
    b->last = pm;
    mw_ui_progress(b->title, pm, TX(XSTR_SAVING));
    mw_ui_activity_kick();
}

// Saves the open cache with a progress bar (its own, unless one is open).
static mw_err_t ki_save_bar(const char* title) {
    if (!mw_ki_cache_dirty()) return mw_ki_cache_save();
    const bool own = !mw_ui_progress_is_open();
    ki_bar_t b = { title ? title : TX(XSTR_SAVING), -1 };
    ki_bar_cb(0, 1, &b);
    mw_ki_cache_set_progress(ki_bar_cb, &b);
    const mw_err_t e = mw_ki_cache_save();
    mw_ki_cache_set_progress(NULL, NULL);
    if (own) mw_ui_progress_close();
    return e;
}

// Saves the open cache; a failure is always shown.
static mw_err_t ki_save(void) {
    const mw_err_t e = ki_save_bar(NULL);
    ki_ram_notice();
    return e;
}

// Key images of a session that were lost at a lock (the message waits for
// the next wallet open).
static bool s_ki_lost_at_lock;

static void cache_full_warning(void) {
    ki_growth_warning();
    if (mw_ki_cache_ram_only()) {
        ki_ram_notice();
    } else if (mw_ops_cache_save_error() != MW_OK) {
        char m2[400];
        snprintf(m2, sizeof m2, "%s", TX(mw_ops_cache_save_error() == MW_ERR_TOO_MANY
                                             ? XSTR_KI_STORAGE_FULL : XSTR_KI_SAVE_FAIL));
        ki_fault_detail(m2, sizeof m2);
        mw_ui_message(T(STR_ERR_GENERIC), m2);
    } else {
        ki_low_warning(false);
    }
    const uint32_t lost = mw_ops_cache_overflow();
    if (!lost) return;
    char msg[200];
    snprintf(msg, sizeof(msg), TX(XSTR_KI_CACHE_FULL), (unsigned)mw_ki_cache_count(),
             (unsigned)lost);
    mw_ui_message(T(STR_ERR_GENERIC), msg);
}

static int classify_file(const uint8_t* data, size_t len, char* why, size_t cap);

// 0.3.74 (owner, 2026-12-30): an outputs export was just read. The creation
// block lies well before the first payment: one nobody typed moves up to that
// payment by itself, one typed by the user is asked about, once - "Keep" is
// remembered. Nothing happens while the first output of the online wallet is
// missing here. 0.3.84: when the program said (CHAIN) that its scan began
// later than the block in force, the user is always asked and told so (it was
// dropped without a word before).
#define BIRTH_WEEK 5000u                     // a smaller move is not worth it ...
#define BIRTH_STEP MW_KI_BIRTH_UNIT          // ... unless the PC knows the block exactly

// The block the program said (CHAIN), when it fits the outputs known here.
static uint32_t said_first(const mw_link_chain_t* said, bool have, uint32_t first, uint32_t upper) {
    return have && said->first > first && said->first <= upper ? said->first : 0;
}

// Why learn_birth() will not take the block of the program: 0 = it may.
static int birth_not_taken(const mw_link_chain_t* said, bool have) {
    uint32_t upper = 0;
    bool whole = false;
    if (!have || !said->first || active_network() != MW_NET_MAINNET) return 0;
    const uint32_t first = first_payment(&upper, &whole), cur = birth_block();
    if (!first || !whole) return cur + BIRTH_WEEK <= said->first ? XSTR_BIRTH_NOT_WHOLE : 0;
    const uint32_t x = said_first(said, have, first, upper);
    const uint16_t k = mw_ki_cache_birth();
    const bool refused = k == MW_KI_BIRTH_KEEP || ((k & MW_KI_BIRTH_TYPED) && (k & MW_KI_BIRTH_ASKED));
    return refused && x && x / MW_KI_BIRTH_UNIT * MW_KI_BIRTH_UNIT >= cur + BIRTH_STEP
               ? XSTR_BIRTH_NOT_TAKEN : 0;
}

static void learn_birth(const mw_link_chain_t* said, bool have) {
    uint32_t upper = 0;
    bool whole = false;
    uint32_t first = first_payment(&upper, &whole);
    const uint32_t cur = birth_block();
    const uint16_t learned = mw_ki_cache_birth();
    const bool scan_known = have && said->scan_from;
    const bool set_here = (learned & MW_KI_BIRTH_TYPED) != 0;      // 0.3.75, in the wallet menu
    if (!first || !whole || learned == MW_KI_BIRTH_KEEP) return;
    if (set_here && (learned & MW_KI_BIRTH_ASKED)) return;
    const bool late = scan_known && said->scan_from > (cur ? cur : 1u);
    const uint32_t x = said_first(said, have, first, upper);
    if (x) first = x;                              // the program knows it exactly
    first = first / MW_KI_BIRTH_UNIT * MW_KI_BIRTH_UNIT;
    if (first < cur + (x ? BIRTH_STEP : BIRTH_WEEK)) return;
    char when[8], msg[640], more[300];
    mw_height_month(first, active_network(), when);
    const wallet_entry_t* w = mw_wallet_get(s_open.id);
    const bool typed = set_here ? cur != 0 : !learned && cur && !(w && (w->bal_flags & MW_BIRTH_AUTO));
    if (typed || late) {
        char set[8];
        mw_height_month(cur, active_network(), set);
        if (late) snprintf(more, sizeof(more), TX(XSTR_BIRTH_ASK_LATE), (unsigned)said->scan_from);
        else      snprintf(more, sizeof(more), "%s", scan_known ? "" : TX(XSTR_BIRTH_ASK_SCAN));
        if (cur) snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_ASK_MOVE), (unsigned)birth_shown(cur), set,
                          (unsigned)birth_shown(first), when, more);
        else     snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_ASK_NONE), (unsigned)birth_shown(first), when, more);
        const bool yes = mw_ui_confirm(TX(XSTR_BIRTH_ITEM), msg, TX(XSTR_BIRTH_CHANGE), TX(XSTR_BIRTH_KEEP));
        if (lock_requested()) return;              // no answer: asked next time
        if (!yes) {
            // A learned block stays as it is; so does one set in the menu.
            mw_ki_cache_set_birth(learned ? (uint16_t)(learned | MW_KI_BIRTH_TYPED | MW_KI_BIRTH_ASKED)
                                          : MW_KI_BIRTH_KEEP);
            (void)ki_save();
            return;
        }
    }
    mw_ki_cache_set_birth((uint16_t)(first / MW_KI_BIRTH_UNIT));
    (void)ki_save();
    MW_LOGI("wallet", "creation block moved to the first payment: %u", (unsigned)first);
    snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_LEARNED), (unsigned)birth_shown(first), when);
    mw_ui_message_timeout(TX(XSTR_BIRTH_ITEM), msg, MW_NOTE_MS);
}

// 0.3.89: room for the file and for the answer. Up to 256 KB as ever; above
// it, and for a file with more outputs than a 256 KB answer holds, more.
static size_t file_cap(size_t len) { return len + 512u > MW_FLOW_FILE_CAP ? MW_FLOW_FILE_MOST : MW_FLOW_FILE_CAP; }
static size_t out_cap(size_t len) {
    return len > (size_t)MW_LINK_BASE_OUTPUTS * 72u ? MW_FLOW_FILE_MOST : MW_FLOW_FILE_CAP;
}
// The answer buffer. Short of memory: the usual one, which most files fit.
static uint8_t* out_alloc(size_t* cap) {
    uint8_t* p = (uint8_t*)big_alloc(*cap);
    if (p || *cap <= MW_FLOW_FILE_CAP) return p;
    *cap = MW_FLOW_FILE_CAP;
    return (uint8_t*)big_alloc(*cap);
}

static void handle_outputs(const mw_account_keys_t* keys, uint8_t* file, size_t len,
                           uint8_t* out, size_t ocap, result_sink_t* sink) {
    mw_link_chain_t chain;                         // said just before this file
    const bool have_chain = mw_link_chain_take(&chain) && sink == &s_link_sink;
    mw_ops_error_t er;
    mw_ki_export_info_t info;
    size_t plain_len = 0;
    memset(&er, 0, sizeof(er));

    MW_LOGI("file", "outputs export received (%u bytes): checking", (unsigned)len);
    slow_progress_t sp;
    slow_progress_begin(&sp, TX(XSTR_PROCESSING));
    mw_err_t e = mw_ops_outputs_inspect(keys, file, len, &plain_len, &info, &er);
    slow_progress_end();
    if (e != MW_OK) { show_refusal(TX(XSTR_KI_REFUSED), &er); return; }

    MW_LOGI("file", "outputs: %u records, offset %u, %u already known",
            (unsigned)info.count, (unsigned)info.offset, (unsigned)info.known);
    char body[192];
    snprintf(body, sizeof(body), TX(XSTR_KI_CONFIRM), (unsigned)info.count,
             (unsigned)info.known);
    // 0.3.5: the checkbox is always there: the cache may hold some of the
    // earlier transfers and not others; what it adds is reported afterwards.
    bool all_saved = false;
    if (!mw_ui_confirm_check(T(STR_KI_SYNC), body, TX(XSTR_YES), TX(XSTR_NO),
                             TX(XSTR_KI_ALL_SAVED), &all_saved)) {
        MW_LOGI("file", "key image export declined on the device");
        return;
    }

    // Above 256 KB only for the outputs of the file itself: what "all saved"
    // adds stays within what an older program on the PC reads.
    const size_t need = 1024u + (size_t)info.count * 96u;
    if (ocap > MW_FLOW_FILE_CAP && need < ocap)
        ocap = need > MW_FLOW_FILE_CAP ? need : MW_FLOW_FILE_CAP;
    op_progress_t p = { T(STR_KI_SYNC), -1, MW_CRUMB_OP_KEYIMAGES, "" };
    mw_ops_cb_t cb = { ops_progress, &p };
    size_t out_len = 0;
    mw_ui_progress(T(STR_KI_SYNC), 0, NULL);
    mw_ki_saved_info_t saved;
    e = mw_ops_outputs_to_keyimages_x(keys, file, plain_len, all_saved, out,
                                      ocap, &out_len, &saved, &cb, &er);
    mw_ui_progress_close();
    if (e != MW_OK) { show_refusal(TX(XSTR_KI_REFUSED), &er); return; }

    e = sink->put(sink, MW_FILE_KIND_KEYIMAGES, out, out_len);
    mw_memzero(out, out_len);
    if (e != MW_OK) { ui_err(e); return; }
    MW_LOGI("file", "key images ready: %u records + %u saved, %u bytes (cache: %u)",
            (unsigned)info.count, (unsigned)saved.saved, (unsigned)out_len,
            (unsigned)mw_ki_cache_count());
    // A typed-in balance holds until the next sync.
    if (s_open.open) (void)mw_wallet_set_manual_balance(s_open.id, false, 0);
    result_ready();
    // 0.3.6: ONE message that closes itself. The notes that used to follow
    // it in windows of their own (what "All saved key images" added, the
    // "export ALL outputs" hint after every partial export) wait for a tap
    // and kept the result screen up; they are part of it now, shown a
    // little longer.
    MW_PSRAM_STATIC(char, msg, [640]);
    size_t ml = 0;
    if (sink->saved_as) ml = (size_t)snprintf(msg, sizeof(msg), TX(XSTR_SD_SAVED), sink->saved_as);
    else                ml = (size_t)snprintf(msg, sizeof(msg),
                                              TX(sink->qr ? XSTR_QR_KI_DONE : XSTR_KI_DONE),
                                              (unsigned)(info.count + saved.saved));
    bool notes = false;
    auto add_note = [&](const char* fmt, ...) {
        if (ml + 2 >= sizeof(msg)) return;
        ml += (size_t)snprintf(msg + ml, sizeof(msg) - ml, "\n\n");
        if (ml >= sizeof(msg)) { ml = sizeof(msg) - 1; return; }
        va_list ap;
        va_start(ap, fmt);
        const int n = vsnprintf(msg + ml, sizeof(msg) - ml, fmt, ap);
        va_end(ap);
        if (n > 0) ml += (size_t)n;
        if (ml >= sizeof(msg)) ml = sizeof(msg) - 1;
        notes = true;
    };
    if (all_saved) {
        // What the cache added: from which transfer, or why nothing.
        if (info.offset == 0)
            add_note("%s", TX(XSTR_KI_SAVED_FULL));
        else if (saved.saved == 0)
            add_note(TX(XSTR_KI_SAVED_NONE), (unsigned)info.offset);
        else
            add_note(TX(XSTR_KI_SAVED_ADDED), (unsigned)saved.saved, (unsigned)saved.start,
                     (unsigned)(info.offset - 1), (unsigned)saved.start);
    }
    // 0.3.6: transactions signed here that this export settled / left open.
    if (saved.confirmed || saved.unsent)
        add_note(TX(XSTR_SYNC_SETTLED), (unsigned)saved.confirmed, (unsigned)saved.unsent);
    if (saved.pending)
        add_note(TX(XSTR_SYNC_PENDING), (unsigned)saved.pending);
    // 0.3.5: an incremental export (not from the first transfer) cannot tell
    // the amounts the device is still missing; a full one can.
    if (info.offset != 0 && !(mw_wallet_store_opts() & MW_ACC_OPT_NO_BALANCE)) {
        uint32_t unknown = 0;
        if (mw_ki_cache_balance(NULL, NULL, &unknown) == MW_OK && unknown)
            add_note("%s", TX(XSTR_TXL_HINT_FULL));
    }
    switch (birth_not_taken(&chain, have_chain)) {                 // 0.3.84
    case XSTR_BIRTH_NOT_TAKEN: add_note(TX(XSTR_BIRTH_NOT_TAKEN), (unsigned)birth_shown(chain.first)); break;
    case XSTR_BIRTH_NOT_WHOLE: add_note("%s", TX(XSTR_BIRTH_NOT_WHOLE)); break;
    default: break;
    }
    mw_ui_message_timeout(T(STR_SUCCESS), msg, notes ? MW_NOTE_MS : MW_SUCCESS_MS);
    mw_memzero(msg, sizeof(msg));
    cache_full_warning();
    if (have_chain && active_network() == MW_NET_MAINNET) note_tip(chain.tip);
    learn_birth(&chain, have_chain);
}

// The signed transactions go to the wallet's list (v0.3; nothing is kept
// with balance tracking off).
static void record_signed(const mw_tx_review_t* rv) {
    for (uint32_t i = 0; i < rv->n_txes; ++i) {
        const mw_tx_summary_t* sm = &rv->sum[i];
        mw_ki_tx_t t;
        memset(&t, 0, sizeof(t));
        t.fee = sm->fee;
        t.change = sm->change;
        t.n_recipients = sm->n_recipients;
        t.own_only = 1;
        for (uint8_t j = 0; j < sm->n_recipients && j < MW_MAX_DESTINATIONS; ++j) {
            if (sm->recipient_own[j]) continue;
            t.sent += sm->amounts[j];
            if (t.own_only) snprintf(t.addr, sizeof(t.addr), "%.*s", MW_KI_TX_ADDR,
                                     sm->recipients[j]);
            t.own_only = 0;
        }
        (void)mw_ki_cache_tx_add(&t);
    }
    (void)ki_save();
}

// 0.3.35: the last signed set put in the USB outbox. If the device locks
// before the PC GETs it, lock_device() would throw it away while the list
// says "sent": wallet_home() takes it back and marks it not sent.
static struct { bool armed; uint32_t first_seq, n; } s_usb_signed;

// The signed set never left the device: its inputs are not pending.
static void undo_signed(uint32_t first_seq, uint32_t n) {
    if (!first_seq) return;
    uint32_t k = 0;
    for (uint32_t i = 0; i < n; ++i) k += mw_ki_cache_sign_undo(first_seq + i);
    if (k) {
        MW_LOGI("file", "signed set not delivered: %u input(s) back in the balance", (unsigned)k);
        (void)ki_save();
    }
}

static void handle_unsigned(const mw_account_keys_t* keys, uint8_t* file, size_t len,
                            uint8_t* out, size_t ocap, result_sink_t* sink) {
    mw_ops_error_t er;
    mw_tx_review_t* rv = (mw_tx_review_t*)big_alloc(sizeof(mw_tx_review_t));
    mw_sign_session_t* s = (mw_sign_session_t*)big_alloc(sizeof(mw_sign_session_t));
    memset(&er, 0, sizeof(er));
    if (!rv || !s) {
        big_free(rv, sizeof(mw_tx_review_t));
        big_free(s, sizeof(mw_sign_session_t));
        ui_err(MW_ERR_MEMORY);
        return;
    }
    memset(s, 0, sizeof(*s));

    MW_LOGI("file", "unsigned transaction set received (%u bytes): checking", (unsigned)len);
    slow_progress_t sp;
    slow_progress_begin(&sp, TX(XSTR_PROCESSING));
    mw_err_t e = mw_ops_unsigned_inspect(keys, active_network(), file, len, s, true, rv, &er);
    slow_progress_end();
    if (e != MW_OK) {
        show_refusal(TX(XSTR_TX_REFUSED), &er);
        goto done;
    }
    MW_LOGI("file", "unsigned set: %u tx, %u inputs, fee %llu, %u key images requested",
            (unsigned)rv->n_txes, (unsigned)rv->n_inputs,
            (unsigned long long)rv->total_fee, (unsigned)rv->new_transfers);

    if (rv->spent_before > 0) {
        char warn[200];
        snprintf(warn, sizeof(warn), TX(XSTR_TX_SPENT_WARN), (unsigned)rv->spent_before);
        MW_LOGI("file", "%u inputs were already spent by a transaction signed earlier",
                (unsigned)rv->spent_before);
        if (!mw_ui_confirm(T(STR_TX_SIGN), warn, T(STR_NEXT), T(STR_CANCEL))) {
            MW_LOGI("file", "signing declined on the device");
            goto done;
        }
    }

    // Every transaction of the set is reviewed and confirmed on the device.
    for (uint32_t i = 0; i < rv->n_txes; ++i) {
        if (rv->n_txes > 1) {
            char t[48];
            snprintf(t, sizeof(t), TX(XSTR_TX_OF), (unsigned)(i + 1), (unsigned)rv->n_txes);
            mw_ui_message_timeout(T(STR_TX_SIGN), t, 1500);
        }
        MW_LOGI("file", "waiting for the user to review transaction %u", (unsigned)(i + 1));
        if (!mw_screen_tx_run(&rv->sum[i], 0)) {
            MW_LOGI("file", "signing declined on the device");
            goto done;
        }
        // Dropped change silently becomes fee: an unusual fee needs a second yes.
        if (rv->sum[i].high_fee) {
            char fee[32];
            char warn[256];
            mw_format_amount(rv->sum[i].fee, fee, sizeof(fee));
            snprintf(warn, sizeof(warn), TX(XSTR_TX_HIGH_FEE_BODY), fee);
            MW_LOGI("file", "tx %u: high fee %s XMR, second confirmation", (unsigned)(i + 1), fee);
            if (!mw_ui_confirm(TX(XSTR_TX_HIGH_FEE_TITLE), warn, T(STR_TX_SIGN), T(STR_CANCEL))) {
                MW_LOGI("file", "signing declined on the device (high fee)");
                goto done;
            }
        }
    }

    {
        op_progress_t p = { T(STR_SIGNING), -1, MW_CRUMB_OP_SIGN, "" };
        mw_ops_cb_t cb = { ops_progress, &p };
        size_t out_len = 0;
        mw_ui_progress_mem(true);            // 0.3.90: free RAM / PSRAM, top right
        mw_ui_progress(T(STR_SIGNING), 0, NULL);
        MW_LOGI("file", "signing");
        // 0.3.6: the inputs stay pending under the numbers the transactions
        // get in the list (record_signed below).
        const bool track = !(mw_wallet_store_opts() & MW_ACC_OPT_NO_BALANCE);
        s->first_seq = track ? mw_ki_cache_tx_next_seq() : 0u;
        const uint32_t first_seq = s->first_seq, n_txes = rv->n_txes;
        e = mw_ops_unsigned_sign(keys, s, out, ocap, &out_len, &cb, &er);
        mw_ui_progress_close();
        mw_ui_progress_mem(false);
        if (e != MW_OK) {
            undo_signed(first_seq, n_txes);
            show_refusal(TX(XSTR_TX_REFUSED), &er);
            goto done;
        }
        e = sink->put(sink, MW_FILE_KIND_SIGNED_TX, out, out_len);
        mw_memzero(out, out_len);
        if (e != MW_OK) {
            // Not sent anywhere (cancelled QR, unplugged cable, full card):
            // its inputs are not spent.
            undo_signed(first_seq, n_txes);
            ui_err(e);
            goto done;
        }
        MW_LOGI("file", "signed transaction set ready (%u bytes)", (unsigned)out_len);
        s_usb_signed.armed = (sink == &s_link_sink) && first_seq != 0;
        s_usb_signed.first_seq = first_seq;
        s_usb_signed.n = n_txes;
        if (!(mw_wallet_store_opts() & MW_ACC_OPT_NO_BALANCE)) {
            mw_ui_progress_mem(true);
            mw_ui_progress(T(STR_SIGNING), 1000, TX(XSTR_SAVING));
            record_signed(rv);
            mw_ui_progress_close();
            mw_ui_progress_mem(false);
        }
        result_ready();
        if (sink->saved_as) {
            char body[160];
            snprintf(body, sizeof(body), TX(XSTR_SD_SAVED), sink->saved_as);
            mw_ui_message_timeout(T(STR_SUCCESS), body, MW_SUCCESS_MS);
        } else {
            mw_ui_message_timeout(T(STR_SUCCESS), TX(sink->qr ? XSTR_QR_TX_DONE : XSTR_TX_DONE),
                                  MW_SUCCESS_MS);
        }
        cache_full_warning();
    }

done:
    mw_ops_sign_session_end(s);          // 0.3.44: the envelope key (internal RAM)
    big_free(rv, sizeof(mw_tx_review_t));
    big_free(s, sizeof(mw_sign_session_t));
}

static void handle_file(const mw_account_keys_t* keys, int kind) {
    size_t len = 0;
    const size_t in_len = mw_link_inbox_len((mw_file_kind_id_t)kind);
    const size_t fcap = file_cap(in_len);
    size_t ocap = out_cap(in_len);
    uint8_t* file = (uint8_t*)big_alloc(fcap);
    uint8_t* out  = out_alloc(&ocap);
    if (!file || !out) {
        big_free(file, fcap);
        big_free(out, ocap);
        mw_link_inbox_clear((mw_file_kind_id_t)kind);
        ui_err(MW_ERR_MEMORY);
        return;
    }
    link_state(MW_LINK_STATE_BUSY);
    mw_hal_crumb_set(kind == MW_FILE_KIND_UNSIGNED_TX ? MW_CRUMB_OP_SIGN : MW_CRUMB_OP_KEYIMAGES,
                     MW_CRUMB_STAGE_LOAD);
    mw_err_t e = mw_link_inbox_take((mw_file_kind_id_t)kind, file, fcap, &len);
    if (e != MW_OK) {
        mw_link_inbox_clear((mw_file_kind_id_t)kind);
        ui_err(e);
    } else if (kind == MW_FILE_KIND_OUTPUTS) {
        handle_outputs(keys, file, len, out, ocap, &s_link_sink);
    } else if (kind == MW_FILE_KIND_UNSIGNED_TX) {
        handle_unsigned(keys, file, len, out, ocap, &s_link_sink);
    }
    big_free(file, fcap);
    big_free(out, ocap);
    mw_hal_crumb_clear();
    mw_link_bump_seq();
    link_state(MW_LINK_STATE_WALLET);
    if (mw_log_debug_enabled())
        MW_LOGD("stack", "crypto min free %u B after file", (unsigned)mw_stack_free_min());
}

// Host requests: the address, or the view-only data (address + private view
// key) Feather needs to create a view-only wallet. Never the spend key.
static void handle_request(const mw_account_keys_t* keys, uint8_t req) {
    char json[640];
    size_t len = 0;
    const bool vk = (req == MW_LINK_REQ_VIEWONLY);
    const bool pk = (req == MW_LINK_REQ_PUBKEYS);   // 0.3.38: public keys only
    MW_LOGI("req", "the PC asks for %s",
            vk ? "the view-only wallet data" : pk ? "the public keys" : "the address");
    link_state(MW_LINK_STATE_BUSY);

    bool ok;
    if (vk) {
        if (keys->view_only && mw_sc_is_zero(&keys->sec.view)) ok = false;
        // A plain Yes / No on the device (the user asked for this instead of
        // the typed code): the screen spells out what leaves the device.
        else ok = mw_ui_confirm(TX(XSTR_VIEWKEY_TITLE), TX(XSTR_REQ_VK_Q),
                                TX(XSTR_YES), TX(XSTR_NO));
    } else if (pk) {
        ok = mw_ui_confirm(TX(XSTR_ADDRESS), TX(XSTR_REQ_PUB_Q), TX(XSTR_YES), TX(XSTR_NO));
    } else {
        ok = mw_ui_confirm(TX(XSTR_ADDRESS), TX(XSTR_REQ_ADDR_Q), TX(XSTR_YES), TX(XSTR_NO));
    }
    if (!ok) {
        MW_LOGI("req", "request declined on the device");
        mw_ui_message_timeout(TX(XSTR_ADDRESS), TX(XSTR_REQ_DENIED), 1500);
        link_state(MW_LINK_STATE_WALLET);
        return;
    }
    const unsigned what = vk ? MW_EXPORT_VIEW_KEY : pk ? MW_EXPORT_PUBKEYS : 0u;
    const mw_err_t e = mw_ops_wallet_export_ex(keys, active_network(), s_open.name,
                                               birth_for_pc(), what, json,
                                               sizeof(json), &len);
    if (e == MW_OK) {
        const mw_err_t pe = mw_link_outbox_put(MW_FILE_KIND_WALLET_EXPORT,
                                               (const uint8_t*)json, len);
        if (pe == MW_OK) {
            MW_LOGI("req", "%s sent to the PC",
                    vk ? "view-only wallet data" : pk ? "public keys" : "address");
            mw_ui_message_timeout(T(STR_SUCCESS), TX(XSTR_REQ_SENT), 2000);
        } else {
            ui_err(pe);
        }
    } else {
        ui_err(e);
    }
    mw_memzero(json, sizeof(json));
    link_state(MW_LINK_STATE_WALLET);
}

// ===========================================================================
//  Animated QR (0.3.6): Feather's offline signing without a cable
// ===========================================================================
// Feather (Tools -> Offline transaction signing, method "Animated QR codes")
// shows its outputs export as `xmr-output` and an unsigned transaction as
// `xmr-txunsigned`; the device answers with `xmr-keyimage` / `xmr-txsigned`.
// The payloads are the same wallet2 files as over USB and on the SD card
// (wrapped in a CBOR byte string by the UR layer), so after the scan the
// usual handlers run: the outputs confirmation, the transaction review.
static mw_err_t qr_sink_put(result_sink_t* s, int kind, const uint8_t* data, size_t len) {
    MW_UNUSED(s);
    const bool ki = (kind == MW_FILE_KIND_KEYIMAGES);
    MW_LOGI("qr", "showing the %s (%u bytes)", ki ? "key images" : "signed transaction",
            (unsigned)len);
    // Cancel = the PC did not take it: no "done" message, and a signed
    // transaction is not recorded as sent (handle_unsigned stops on an error).
    return mw_screen_qr_show_run(TX(ki ? XSTR_QR_KI_TITLE : XSTR_QR_SIGNED_TITLE),
                                 ki ? MW_UR_TYPE_XMR_KEYIMAGE : MW_UR_TYPE_XMR_TXSIGNED,
                                 data, len)
               ? MW_OK : MW_ERR_ABORTED;
}

static void qr_exchange(const mw_account_keys_t* keys) {
    const size_t ocap = MW_FLOW_FILE_CAP;      // codes carry up to 256 KB each way
    uint8_t* file = (uint8_t*)big_alloc(MW_FLOW_FILE_CAP);
    uint8_t* out  = (uint8_t*)big_alloc(ocap);
    if (!file || !out) {
        big_free(file, MW_FLOW_FILE_CAP);
        big_free(out, ocap);
        ui_err(MW_ERR_MEMORY);
        return;
    }
    link_state(MW_LINK_STATE_BUSY);        // the PC must not push files meanwhile
    size_t len = 0;
    char type[33];
    if (mw_screen_qr_scan_run(TX(XSTR_QR_SCAN_TITLE), file, MW_FLOW_FILE_CAP, &len,
                              type, sizeof(type))) {
        MW_LOGI("qr", "ur:%s received (%u bytes)", type, (unsigned)len);
        // By content, like the USB link: the UR type is only a label.
        const int kind = classify_file(file, len, NULL, 0);
        result_sink_t sink = { qr_sink_put, NULL, NULL, true };
        if (kind == MW_FILE_KIND_OUTPUTS) {
            mw_hal_crumb_set(MW_CRUMB_OP_KEYIMAGES, MW_CRUMB_STAGE_LOAD);
            handle_outputs(keys, file, len, out, ocap, &sink);
            mw_hal_crumb_clear();
        } else if (kind == MW_FILE_KIND_UNSIGNED_TX) {
            mw_hal_crumb_set(MW_CRUMB_OP_SIGN, MW_CRUMB_STAGE_LOAD);
            handle_unsigned(keys, file, len, out, ocap, &sink);
            mw_hal_crumb_clear();
        } else {
            char msg[160];
            snprintf(msg, sizeof(msg), TX(XSTR_QR_NOT_INPUT), type);
            mw_ui_message(TX(XSTR_FILE_ERROR), msg);
        }
    }
    mw_memzero(file, MW_FLOW_FILE_CAP);
    big_free(file, MW_FLOW_FILE_CAP);
    big_free(out, ocap);
    mw_link_bump_seq();
    link_state(MW_LINK_STATE_WALLET);
}

// ===========================================================================
//  Sound exchange (0.3.38, tools/docs/audio_link.md)
// ===========================================================================
// The menu item starts listening; the device never sounds first (§7.1). The
// PC is the initiator. Handshake v2 (0.3.40, §10.2): the page shows a random
// 6-digit code from the start, the user types it on the PC, the device checks
// it itself (PAKE) and nothing is pressed here; a wrong code -> a new code,
// 3 wrong codes -> the exchange stops. Then protocol 3 exactly as over USB. Files and
// requests arrive in the same link inbox, so handle_pending() runs them with
// the same confirmations (the view key only after "Да", §13.2).
// While a message of 1 KiB or more moves, the page shows
// "Принято / Отправлено X КБ из Y КБ" (§9.1).
static bool handle_pending(const mw_account_keys_t* keys);   // below

// ===========================================================================
//  Optional pairing of the PC (0.3.41, ble_link.md §8.8 / audio_link.md §10.8)
// ===========================================================================
// After a link with the code the PC program may offer to be remembered; the
// user ticks "Запомнить этот ПК" here and the device answers with its own
// static key. Later links of that PC need no code: both sides prove their
// static keys (Noise-KK style), so neither the PC nor the device can be
// swapped. Signing and exports still ask here as always. The table lives in
// the sealed file "pairs" (wallet/pairs.c); only this UI task reads or writes
// it, the link tasks get a RAM copy (they never touch flash).
static mw_pair_table_t* s_pairs;            // loaded while an exchange screen is open

static void pairs_open(void) {
    if (s_pairs) return;
    // 0.3.44: the table holds the device's static pairing key: internal RAM.
    s_pairs = (mw_pair_table_t*)mw_secure_alloc(sizeof *s_pairs);
    if (!s_pairs) return;
    if (mw_pairs_load(s_pairs) != MW_OK) {
        // no pairing in this opening (the PCs use the code), nothing overwritten
        MW_LOGE("pair", "paired PCs: store unreadable");
        mw_secure_free(s_pairs, sizeof *s_pairs);
        s_pairs = NULL;
    }
}

static void pairs_close(void) {
    if (!s_pairs) return;
    mw_secure_free(s_pairs, sizeof *s_pairs);
    s_pairs = NULL;
}

static bool pairs_has(const uint8_t pub[32]) {
    if (!s_pairs) return false;
    uint8_t id[MW_PAIR_ID_LEN];
    mw_pair_pc_id(pub, id);
    const bool r = mw_pair_find(s_pairs, id) != NULL;
    mw_memzero(id, sizeof id);
    return r;
}

// Ticked: store the PC (and the device key on the first pairing). The
// caller then hands the table to the link and sends PAIRED. false = shown why.
static bool pairs_remember(const char* title, const uint8_t pub[32], const char* name) {
    if (!s_pairs) { mw_ui_message(title, TX(XSTR_PAIR_SAVE_ERR)); return false; }
    mw_pair_table_t* t = (mw_pair_table_t*)mw_secure_alloc(sizeof *t);
    if (!t) { mw_ui_message(title, TX(XSTR_PAIR_SAVE_ERR)); return false; }
    *t = *s_pairs;
    // 0.3.76: this step hung on a board with the wheel turning (the AES
    // peripheral, aes_gcm.c); the log shows how far it gets.
    MW_LOGI("pair", "saving the PC");
    if (!t->have_key) mw_pair_new_dev_key(t, NULL);
    bool ok = mw_pair_add(t, pub, (const uint8_t*)name, strlen(name));
    if (!ok) {
        char msg[200];
        snprintf(msg, sizeof msg, TX(XSTR_PAIR_FULL), (int)MW_PAIR_MAX);
        mw_ui_message(title, msg);
    } else if (mw_pairs_save(t) != MW_OK) {
        ok = false;
        mw_ui_message(title, TX(XSTR_PAIR_SAVE_ERR));
    } else {
        *s_pairs = *t;
        MW_LOGI("pair", "PC remembered (%d paired)", s_pairs->n);
    }
    mw_secure_free(t, sizeof *t);
    return ok;
}

// Unticked again: the PC is forgotten (its next paired call gets ABORT 10
// and it falls back to the code).
static void pairs_forget(const uint8_t pub[32]) {
    if (!s_pairs) return;
    uint8_t id[MW_PAIR_ID_LEN];
    mw_pair_pc_id(pub, id);
    if (mw_pair_remove(s_pairs, id)) {
        if (mw_pairs_save(s_pairs) != MW_OK) MW_LOGE("pair", "paired PCs: save failed");
        else MW_LOGI("pair", "PC forgotten (%d paired)", s_pairs->n);
        if (s_pairs->n == 0) {
            mw_memzero(s_pairs, sizeof *s_pairs);   // the file and the device key are gone
        }
    }
    mw_memzero(id, sizeof id);
}

// "Office PC (paired, no code)" for a paired session, else the program name.
static const char* pair_peer_text(bool paired, const char* pair_name, const char* peer,
                                  char* buf, size_t cap) {
    if (!paired) return (peer && peer[0]) ? peer : "?";
    snprintf(buf, cap, TX(XSTR_PAIR_PEER), (pair_name && pair_name[0]) ? pair_name : "?");
    return buf;
}

static unsigned au_kb(uint32_t b) { return (unsigned)((b + 1023u) / 1024u); }

static void au_page(const char* text) {
    mw_ui_progress_cancellable(true);       // Cancel / Back = stop listening
    mw_ui_progress(TX(XSTR_AU_TITLE), 0, text);
}

// Text of the connected page (also the live subtitle of the pairing page).
static int au_ready_text(const cpa1_status_t& st, char* text, size_t cap) {
    int pm = 0;
    if (st.rx_prog && st.rx_total) {
        snprintf(text, cap, TX(XSTR_AU_RX_PROG), au_kb(st.rx_done), au_kb(st.rx_total));
        pm = (int)((uint64_t)st.rx_done * 1000u / st.rx_total);
    } else if (st.tx_prog && st.tx_total) {
        snprintf(text, cap, TX(XSTR_AU_TX_PROG), au_kb(st.tx_done), au_kb(st.tx_total));
        pm = (int)((uint64_t)st.tx_done * 1000u / st.tx_total);
    } else {
        char pb[64];
        snprintf(text, cap, TX(XSTR_AU_READY),
                 pair_peer_text(st.paired, st.pair_name, st.peer_name, pb, sizeof pb),
                 (unsigned)st.prof_rx, (unsigned)st.prof_tx, (int)st.snr_db);
    }
    return pm;
}

// 0.3.41: while the PC's pairing offer stands the connected page is a menu
// with the check box. Its live text leaves the menu (wake) as soon as the
// loop has something to do: a request, a file, the end of the session.
static uint32_t s_au_kick_ms;
static void au_offer_live(char* buf, size_t cap, void* ctx) {
    MW_UNUSED(ctx);
    cpa1_status_t st;
    mw_audio_status(&st);
    size_t len = 0;
    if (st.state != CPA1_S_READY || !st.pair_offer || st.new_link || mw_link_request_peek() ||
        mw_link_inbox_any(&len) >= 0 || lock_requested()) {
        mw_ui_wake();
        return;
    }
    char t[256];
    au_ready_text(st, t, sizeof t);
    char pb[48];
    snprintf(pb, sizeof pb, "%s", st.pair_offer_name[0] ? st.pair_offer_name : "?");
    snprintf(buf, cap, "%s\n\n", t);
    const size_t k = strlen(buf);
    snprintf(buf + k, cap - k, TX(XSTR_PAIR_OFFER), pb);
    const uint32_t now = mw_millis();
    if (mw_audio_idle_ms() < 5000 && now - s_au_kick_ms >= 5000) {
        s_au_kick_ms = now;
        mw_ui_activity_kick();
    }
}

static void audio_exchange(const mw_account_keys_t* keys) {
    mw_settings_t set;
    const unsigned vol = (mw_settings_load(&set) == MW_OK) ? mw_audio_vol_pct(set.audio_vol)
                                                           : (unsigned)MW_AUDIO_MAX_VOL_PCT;
    if (mw_audio_start(vol) != MW_OK) {
        // 2026-12-13: the reason under the text, so a photo of the screen tells a
        // silent bus from a missing codec or no RAM (mw_audio_diag()).
        char msg[320];
        const char* why = mw_audio_diag();
        snprintf(msg, sizeof msg, "%s%s%s%s", TX(XSTR_AU_NO_CODEC), (why && *why) ? "\n\n[" : "",
                 (why && *why) ? why : "", (why && *why) ? "]" : "");
        mw_ui_message(TX(XSTR_AU_TITLE), msg);
        return;
    }
    MW_LOGI("audio", "sound exchange: listening, max volume %u%%", vol);
    pairs_open();                               // 0.3.41: paired PCs, no code
    if (s_pairs) mw_audio_set_pairs(s_pairs);
    char text[448], shown[448];
    shown[0] = 0;
    int pm_shown = -1;
    bool asked_new = false;
    uint32_t kick_ms = mw_millis();
    au_page(TX(XSTR_AU_LISTEN));
    for (;;) {
        if (lock_requested() || mw_ui_progress_cancelled()) break;
        cpa1_status_t st;
        mw_audio_status(&st);
        if (st.locked) {
            mw_ui_progress_cancellable(false);
            mw_ui_progress_close();
            MW_LOGI("audio", "sound exchange: %u wrong codes, stopped", (unsigned)st.fails);
            mw_ui_message(TX(XSTR_AU_TITLE), TX(XSTR_AU_LOCKED));
            break;
        }

        if (st.state == CPA1_S_READY && handle_pending(keys)) {
            shown[0] = 0; pm_shown = -1;
            au_page(TX(XSTR_AU_LISTEN));
            continue;
        }
        if (st.new_link && !asked_new) {
            asked_new = true;
            mw_ui_progress_cancellable(false);
            mw_ui_progress_close();
            const bool again = mw_ui_confirm(TX(XSTR_AU_TITLE), TX(XSTR_AU_NEW_LINK_Q),
                                             TX(XSTR_AU_RESTART), T(STR_CANCEL));
            if (lock_requested()) break;
            if (again) mw_audio_restart(); else mw_audio_keep_link();
            asked_new = false;
            shown[0] = 0; pm_shown = -1;
            au_page(TX(XSTR_AU_LISTEN));
            continue;
        }
        if (st.state == CPA1_S_ABORTED || st.state == CPA1_S_CLOSED) {
            mw_ui_progress_cancellable(false);
            mw_ui_progress_close();
            if (st.state == CPA1_S_CLOSED && st.abort_reason == 0) {
                mw_ui_message_timeout(TX(XSTR_AU_TITLE), TX(XSTR_AU_CLOSED), 2500);
            } else if (st.abort_reason == CPA1_E_CODE) {
                mw_ui_message_timeout(TX(XSTR_AU_TITLE), TX(XSTR_LINK_BAD_CODE), 2500);
            } else if (st.abort_reason == CPA1_E_PAIR) {
                mw_ui_message_timeout(TX(XSTR_AU_TITLE), TX(XSTR_PAIR_BAD), 4000);
            } else {
                snprintf(text, sizeof(text), TX(XSTR_AU_ABORTED), (unsigned)st.abort_reason);
                mw_ui_message_timeout(TX(XSTR_AU_TITLE), text, 2500);
            }
            if (lock_requested()) break;
            mw_audio_status(&st);               // a new call may have started meanwhile
            if (st.state == CPA1_S_ABORTED || st.state == CPA1_S_CLOSED)
                mw_audio_restart();             // listening again, all keys forgotten
            shown[0] = 0; pm_shown = -1;
            au_page(TX(XSTR_AU_LISTEN));
            continue;
        }

        if (st.state == CPA1_S_READY && st.pair_offer && !st.new_link) {
            // 0.3.41: the PC offers to be remembered; check box until it ends.
            mw_ui_progress_cancellable(false);
            mw_ui_progress_close();
            const bool on = st.pair_sent && pairs_has(st.pair_offer_pub);
            const char* items[2] = { on ? TX(XSTR_PAIR_REMEMBERED) : TX(XSTR_PAIR_REMEMBER),
                                     TX(XSTR_AU_STOP) };
            const char* icons[2] = { on ? LV_SYMBOL_OK : LV_SYMBOL_SAVE, LV_SYMBOL_STOP };
            char sub[640];
            au_offer_live(sub, sizeof sub, NULL);
            mw_menu_t m;
            memset(&m, 0, sizeof m);
            m.title = TX(XSTR_AU_TITLE);
            m.subtitle = sub;
            m.items = items;
            m.icons = icons;
            m.count = 2;
            m.back = true;
            m.back_label = TX(XSTR_AU_STOP);
            m.wake = true;
            m.wake_seq = mw_ui_wake_seq();
            m.with_status = true;
            m.live = au_offer_live;
            s_au_kick_ms = kick_ms;
            const int r = (sub[0] && st.state == CPA1_S_READY) ? mw_ui_menu_run(&m) : MW_MENU_WAKE;
            kick_ms = s_au_kick_ms;
            shown[0] = 0; pm_shown = -1;
            mw_ui_progress_cancellable(true);
            if (r == MW_MENU_BACK || r == 1) break;
            if (r == 0) {
                mw_audio_status(&st);
                if (st.state == CPA1_S_READY && st.pair_offer) {
                    if (on) {
                        pairs_forget(st.pair_offer_pub);
                        mw_audio_set_pairs(s_pairs);
                    } else if (pairs_remember(TX(XSTR_AU_TITLE), st.pair_offer_pub, st.pair_offer_name)) {
                        mw_audio_set_pairs(s_pairs);
                        mw_audio_pair_accept(s_pairs->dev_pub);
                    }
                }
            }
            continue;
        }

        int pm = 0;
        if (st.state == CPA1_S_READY) {
            pm = au_ready_text(st, text, sizeof text);
        } else {
            // the code stays on the page until the PC proved it (§10.2)
            char code[8], line[48];
            snprintf(code, sizeof(code), "%.3s %.3s", st.code, st.code + 3);
            snprintf(line, sizeof(line), TX(XSTR_AU_SAS_Q), code);
            // 2026-12-13: microphone meter right under the code (until the link
            // is up), so "it does not hear" shows whether any sound reaches
            // it (mw_audio_meter_text); the instructions follow and may end in
            // "..." on a small screen.
            char meter[224];
            mw_audio_meter_text(meter, sizeof meter);
            const char* rest;
            char heard[96];
            if (st.state == CPA1_S_HANDSHAKE || st.bursts_rx) {
                snprintf(heard, sizeof(heard), TX(XSTR_AU_HEARD), (unsigned)st.prof_rx, (int)st.snr_db);
                rest = heard;
            } else {
                rest = TX(XSTR_AU_LISTEN);
            }
            snprintf(text, sizeof(text), "%s\n%s%s%s", line, meter, meter[0] ? "\n" : "", rest);
        }
        if (pm > 1000) pm = 1000;
        if (strcmp(text, shown) != 0 || pm != pm_shown) {
            snprintf(shown, sizeof(shown), "%s", text);
            pm_shown = pm;
            mw_ui_progress(TX(XSTR_AU_TITLE), pm, text);
        }
        // The PC is talking: that counts as use for the autolock.
        const uint32_t now = mw_millis();
        if (mw_audio_idle_ms() < 5000 && now - kick_ms >= 5000) {
            kick_ms = now;
            mw_ui_activity_kick();
        }
        mw_delay_ms(100);
    }
    mw_ui_progress_cancellable(false);
    mw_ui_progress_close();
    mw_audio_stop();                            // microphone and amplifier off, keys gone
    pairs_close();
    MW_LOGI("audio", "sound exchange: stopped");
    mw_link_bump_seq();
    link_state(MW_LINK_STATE_WALLET);
}

// ===========================================================================
//  Bluetooth LE exchange (0.3.39, tools/docs/ble_link.md)
// ===========================================================================
// The menu item turns the radio on and makes the device visible for T_ADV
// (§4.1). The PC connects without pairing, the session is the CPB1 one
// (handshake v2, 0.3.40): the device shows a random 6-digit code, the user
// types it into the PC program, the device checks it itself (PAKE, §8) and
// nothing has to be pressed here; protocol 3 as over USB inside SEALED.
// Requests and files land in the same link inbox, so handle_pending() runs
// them with the usual confirmations. Every exit (button, lock, Back) turns
// the controller off and wipes the session.
enum { BLE_K_STARTING = 0, BLE_K_ADV, BLE_K_CONNECTING, BLE_K_CODE, BLE_K_SESSION, BLE_K_OFF };

typedef struct {
    int     kind;
    uint8_t off_shown;          // MW_BLE_OFF_* or 0xFF = the user turned it off
    char    name[CPB1_NAME_MAX + 1];
    uint8_t opts;
    bool    have_id;
} ble_ui_t;
static ble_ui_t s_ble;

static void ble_wake(void) { mw_ui_wake(); }

// §7.2: 1 KB = 1024 bytes; below 10 KB one decimal, from 10 KB whole.
static void ble_kb(uint32_t b, char* out, size_t cap) {
    const uint32_t t = (uint32_t)(((uint64_t)b * 10u + 512u) / 1024u);   // tenths of KB
    if (t < 100u) snprintf(out, cap, TX(XSTR_BLE_KB), (unsigned)(t / 10u), (unsigned)(t % 10u));
    else          snprintf(out, cap, TX(XSTR_BLE_KB_INT), (unsigned)((t + 5u) / 10u));
}

static const char* ble_power_name(unsigned p) {
    return p == MW_BLE_PWR_LOW ? TX(XSTR_BLE_PWR_LOW)
         : p == MW_BLE_PWR_HIGH ? TX(XSTR_BLE_PWR_HIGH) : TX(XSTR_BLE_PWR_NORMAL);
}

static int ble_kind(const mw_ble_status_t& st, bool on) {
    if (!on || st.radio == MW_BLE_RADIO_OFF) return BLE_K_OFF;
    if (st.radio == MW_BLE_RADIO_STARTING) return BLE_K_STARTING;
    if (st.radio == MW_BLE_RADIO_CONN) {
        if ((st.link.state == CPB1_S_CONNECTED || st.link.state == CPB1_S_HELLO) && st.link.code[0])
            return BLE_K_CODE;
        if (st.link.state == CPB1_S_READY) return BLE_K_SESSION;
        return BLE_K_CONNECTING;
    }
    return BLE_K_ADV;
}

static void ble_text(const mw_ble_status_t& st, char* buf, size_t cap) {
    const char* peer = st.link.peer_name[0] ? st.link.peer_name : "?";
    switch (s_ble.kind) {
    case BLE_K_STARTING:
        snprintf(buf, cap, "%s", TX(XSTR_BLE_STARTING));
        break;
    case BLE_K_ADV: {
        const unsigned left = (st.adv_left_ms + 999u) / 1000u;
        const char* idn = !s_ble.have_id ? TX(XSTR_BLE_ID_NONE)
                        : mw_ble_no_id(s_ble.opts) ? TX(XSTR_BLE_ID_HIDDEN) : TX(XSTR_BLE_ID_SAME);
        snprintf(buf, cap, TX(XSTR_BLE_ADV), s_ble.name, left / 60u, left % 60u, idn,
                 ble_power_name(mw_ble_power_of(s_ble.opts)));
        break;
    }
    case BLE_K_CONNECTING:
        if (st.link.state >= CPB1_S_HELLO && st.link.peer_name[0])
            snprintf(buf, cap, TX(XSTR_BLE_CONNECTING_P), st.link.peer_name);
        else
            snprintf(buf, cap, "%s", TX(XSTR_BLE_CONNECTING));
        break;
    case BLE_K_CODE:
        snprintf(buf, cap, "%s", TX(XSTR_BLE_SAS));
        if (st.link.state == CPB1_S_HELLO && st.link.peer_name[0]) {
            const size_t k = strlen(buf);
            snprintf(buf + k, cap - k, "\n\n%s: %s", TX(XSTR_BLE_PROGRAM), peer);
        }
        break;
    case BLE_K_SESSION: {
        char line[96], a[24], b[24];
        if (st.link.rx_prog && st.link.rx_total) {
            ble_kb(st.link.rx_done, a, sizeof a);
            ble_kb(st.link.rx_total, b, sizeof b);
            snprintf(line, sizeof line, TX(XSTR_BLE_RX_PROG), a, b,
                     (unsigned)((uint64_t)st.link.rx_done * 100u / st.link.rx_total));
        } else if (st.link.tx_prog && st.link.tx_total) {
            ble_kb(st.link.tx_done, a, sizeof a);
            ble_kb(st.link.tx_total, b, sizeof b);
            snprintf(line, sizeof line, TX(XSTR_BLE_TX_PROG), a, b,
                     (unsigned)((uint64_t)st.link.tx_done * 100u / st.link.tx_total));
        } else {
            snprintf(line, sizeof line, "%s", TX(XSTR_BLE_WAIT));
        }
        char pb[64];
        snprintf(buf, cap, TX(XSTR_BLE_SESSION),
                 pair_peer_text(st.link.paired, st.link.pair_name, peer, pb, sizeof pb), s_ble.name, line);
        if (st.link.pair_offer) {
            const size_t k = strlen(buf);
            snprintf(buf + k, cap - k, "\n\n");
            const size_t k2 = strlen(buf);
            snprintf(buf + k2, cap - k2, TX(XSTR_PAIR_OFFER),
                     st.link.pair_offer_name[0] ? st.link.pair_offer_name : "?");
        }
        break;
    }
    default:
        snprintf(buf, cap, "%s",
                 s_ble.off_shown == MW_BLE_OFF_TIMEOUT ? TX(XSTR_BLE_OFF_TIMEOUT)
               : s_ble.off_shown == MW_BLE_OFF_FAILS   ? TX(XSTR_BLE_OFF_FAILS)
               : s_ble.off_shown == MW_BLE_OFF_ERROR   ? TX(XSTR_BLE_OFF_ERROR)
                                                       : TX(XSTR_BLE_OFF));
        break;
    }
}

// The menu's live subtitle (UI task, every 120 ms): countdown and progress.
static void ble_live(char* buf, size_t cap, void* ctx) {
    MW_UNUSED(ctx);
    if (s_ble.kind == BLE_K_OFF) return;
    mw_ble_status_t st;
    mw_ble_status(&st);
    ble_text(st, buf, cap);
}

// The name for this opening of the screen (§4.2): with the device ID, or
// "ColdPunk " + 4 random hex digits (setting "без ID"), or "ColdPunk ?XXXX"
// when the chip has no eFuse key (no ID at all).
static void ble_make_name(uint8_t opts, char* name, size_t cap, char id[17], bool* have_id) {
    char did[MW_DEVICE_ID_STR];
    *have_id = (mw_device_id(did) == MW_OK);
    uint8_t r[2];
    mw_random_bytes(r, sizeof r);
    if (*have_id) snprintf(id, 17, "%s", did);
    else id[0] = 0;
    if (*have_id && !mw_ble_no_id(opts)) snprintf(name, cap, "ColdPunk %s", did);
    else snprintf(name, cap, *have_id ? "ColdPunk %02X%02X" : "ColdPunk ?%02X%02X", r[0], r[1]);
    mw_memzero(r, sizeof r);
}

static void ble_exchange(const mw_account_keys_t* keys) {
    mw_settings_t set;
    memset(&s_ble, 0, sizeof s_ble);
    s_ble.opts = (mw_settings_load(&set) == MW_OK) ? set.ble_opts : 0;
    char id[17];
    ble_make_name(s_ble.opts, s_ble.name, sizeof s_ble.name, id, &s_ble.have_id);
    mw_ble_set_notify(ble_wake);
    pairs_open();                   // 0.3.41: paired PCs connect without the code

    bool on = true;                 // the user wants the radio on
    bool was_conn = false;
    bool user_end = false;          // the last connection was ended here (no notice)
    uint32_t kick_ms = mw_millis();
    int focus = 0, focus_kind = -1;
    for (;;) {
        if (lock_requested()) break;
        const uint32_t seq = mw_ui_wake_seq();
        if (on && !mw_ble_running()) {
            const mw_err_t e = mw_ble_start(s_ble.name, id, mw_ble_power_of(s_ble.opts));
            if (e != MW_OK) {
                if (e == MW_ERR_MEMORY) {
                    // The numbers tell what to free (0.3.39: the first boards refused).
                    uint32_t fr = 0, lg = 0, need = 0;
                    mw_ble_mem(&fr, &lg, &need);
                    char msg[160];
                    snprintf(msg, sizeof msg, "%s\nRAM: %lu / %lu KB (max %lu KB)", TX(XSTR_BLE_NO_MEM),
                             (unsigned long)(fr / 1024u), (unsigned long)(need / 1024u),
                             (unsigned long)(lg / 1024u));
                    mw_ui_message(TX(XSTR_BLE_TITLE), msg);
                } else {
                    mw_ui_message(TX(XSTR_BLE_TITLE), TX(XSTR_BLE_FAIL));
                }
                break;
            }
            if (s_pairs) mw_ble_set_pairs(s_pairs);
            MW_LOGI("ble", "bluetooth exchange: visible, power %u", mw_ble_power_of(s_ble.opts));
        }
        mw_ble_status_t st;
        mw_ble_status(&st);

        // A connection just ended: say why, unless the user ended it here.
        if (was_conn && st.radio != MW_BLE_RADIO_CONN) {
            const cpb1_status_t& l = st.link;
            // ABORT 10 of an unknown PC: it reconnects with the code at once,
            // so nothing is shown (the code page comes next).
            if (!user_end && !(l.end_reason == CPB1_E_PAIR && !l.paired)) {
                char text[200];
                if (l.end_reason == CPB1_E_CRYPTO && !l.end_by_peer)
                    snprintf(text, sizeof text, "%s", TX(XSTR_BLE_TAMPER));
                else if (l.end_reason == CPB1_E_CODE)
                    snprintf(text, sizeof text, "%s", TX(XSTR_LINK_BAD_CODE));
                else if (l.end_reason == CPB1_E_PAIR && l.paired)
                    snprintf(text, sizeof text, "%s", TX(XSTR_PAIR_BAD));
                else if (l.confirmed && l.end_by_peer && (l.end_reason == 0 || l.end_reason == CPB1_E_SCREEN))
                    snprintf(text, sizeof text, "%s", TX(XSTR_AU_CLOSED));
                else
                    snprintf(text, sizeof text, TX(XSTR_AU_ABORTED), (unsigned)l.end_reason);
                mw_ui_message_timeout(TX(XSTR_BLE_TITLE), text, 2500);
                if (lock_requested()) break;
            }
            user_end = false;
        }
        was_conn = (st.radio == MW_BLE_RADIO_CONN);

        if (st.radio == MW_BLE_RADIO_CONN && st.link.state == CPB1_S_READY && handle_pending(keys))
            continue;
        // T_ADV ran out / N_FAIL / stack error: the radio goes off entirely (§4.1).
        if (on && st.off_why != MW_BLE_OFF_NONE) {
            s_ble.off_shown = st.off_why;
            mw_ble_stop();
            on = false;
            MW_LOGI("ble", "bluetooth off (%u)", (unsigned)st.off_why);
        }
        // §2.3: waiting for the code and a talking PC count as use.
        const uint32_t now = mw_millis();
        const bool busy = st.radio == MW_BLE_RADIO_CONN &&
                          (st.link.state == CPB1_S_CONNECTED || st.link.state == CPB1_S_HELLO ||
                           mw_ble_idle_ms() < 5000);
        if (busy && now - kick_ms >= 5000) {
            kick_ms = now;
            mw_ui_activity_kick();
        }

        s_ble.kind = ble_kind(st, on);
        if (s_ble.kind != focus_kind) { focus = 0; focus_kind = s_ble.kind; }
        char text[512], title[48];
        ble_text(st, text, sizeof text);
        const char* items[4];
        const char* icons[4];
        int acts[4];
        int n = 0;
        enum { A_RADIO_OFF, A_DISCONNECT, A_SHOW, A_PAIR };
        const bool pair_on = st.link.pair_offer && st.link.pair_sent && pairs_has(st.link.pair_offer_pub);
        bool back = false;
        snprintf(title, sizeof title, "%s", TX(XSTR_BLE_TITLE));
        switch (s_ble.kind) {
        case BLE_K_CODE: {
            char code[8];
            snprintf(code, sizeof code, "%.3s %.3s", st.link.code, st.link.code + 3);
            snprintf(title, sizeof title, TX(XSTR_BLE_SAS_TITLE), code);
            items[n] = TX(XSTR_BLE_DISCONNECT); icons[n] = LV_SYMBOL_CLOSE; acts[n++] = A_DISCONNECT;
            break;
        }
        case BLE_K_SESSION:
            if (st.link.pair_offer) {
                items[n] = pair_on ? TX(XSTR_PAIR_REMEMBERED) : TX(XSTR_PAIR_REMEMBER);
                icons[n] = pair_on ? LV_SYMBOL_OK : LV_SYMBOL_SAVE;
                acts[n++] = A_PAIR;
            }
            items[n] = TX(XSTR_BLE_DISCONNECT); icons[n] = LV_SYMBOL_CLOSE; acts[n++] = A_DISCONNECT;
            break;
        case BLE_K_OFF:
            items[n] = TX(XSTR_BLE_SHOW_AGAIN); icons[n] = LV_SYMBOL_BLUETOOTH; acts[n++] = A_SHOW;
            back = true;
            break;
        case BLE_K_ADV:
        case BLE_K_STARTING:
            back = true;
            break;
        default:
            break;
        }
        if (s_ble.kind != BLE_K_OFF) {
            items[n] = TX(XSTR_BLE_RADIO_OFF); icons[n] = LV_SYMBOL_POWER; acts[n++] = A_RADIO_OFF;
        }

        mw_menu_t m;
        memset(&m, 0, sizeof m);
        m.title = title;
        m.subtitle = text;
        m.items = items;
        m.icons = icons;
        m.count = n;
        m.initial = focus;
        m.back = back;
        m.back_label = TX(XSTR_BLE_EXIT);
        m.wake = true;
        m.wake_seq = seq;
        m.with_status = true;
        m.live = (s_ble.kind == BLE_K_OFF) ? NULL : ble_live;
        const int r = mw_ui_menu_run(&m);
        if (r == MW_MENU_WAKE) continue;
        if (r == MW_MENU_BACK) break;
        if (r < 0 || r >= n) continue;
        focus = r;
        switch (acts[r]) {
        case A_DISCONNECT:
            user_end = true;
            mw_ble_disconnect();
            break;
        case A_RADIO_OFF:
            user_end = true;
            mw_ble_stop();
            on = false;
            s_ble.off_shown = 0xFF;
            was_conn = false;
            break;
        case A_SHOW:
            on = true;                  // new address, T_ADV and failure count; same name
            s_ble.off_shown = 0;
            break;
        case A_PAIR: {
            mw_ble_status_t now_st;
            mw_ble_status(&now_st);
            if (now_st.radio != MW_BLE_RADIO_CONN || now_st.link.state != CPB1_S_READY ||
                !now_st.link.pair_offer)
                break;                  // the session ended meanwhile
            if (pair_on) {
                pairs_forget(now_st.link.pair_offer_pub);
                mw_ble_set_pairs(s_pairs);
            } else if (pairs_remember(TX(XSTR_BLE_TITLE), now_st.link.pair_offer_pub,
                                      now_st.link.pair_offer_name)) {
                mw_ble_set_pairs(s_pairs);
                mw_ble_pair_accept(s_pairs->dev_pub);
            }
            break;
        }
        default:
            break;
        }
    }
    mw_ble_stop();                      // controller off, memory back, keys gone
    mw_ble_set_notify(NULL);
    pairs_close();
    MW_LOGI("ble", "bluetooth exchange: closed");
    mw_memzero(&s_ble, sizeof s_ble);
    mw_memzero(id, sizeof id);
    mw_link_bump_seq();
    link_state(MW_LINK_STATE_WALLET);
}

// ===========================================================================
//  SD card files (wallet menu)
// ===========================================================================
// The card root is scanned for the Feather files the device can process
// (outputs exports, unsigned transaction sets), newest first by the FAT date
// the PC set, or by the time in the name when the card has no date. The
// result is written next to its source with the source's date; a source that
// already has its result on the card is marked as processed.
#define MW_SD_LIST_MAX 64

typedef struct {
    const mw_sd_entry_t* in;
    mw_sdf_kind_t        kind;
    char                 name[MW_SD_ENTRY_NAME];
} sd_job_t;

static mw_err_t sd_sink_put(result_sink_t* s, int kind, const uint8_t* data, size_t len) {
    MW_UNUSED(kind);
    sd_job_t* j = (sd_job_t*)s->ctx;
    mw_err_t e = mw_sd_write_file(j->name, data, len);
    if (e != MW_OK) return e;
    // The device has no clock: the result gets the date of its source.
    const int64_t t = mw_sdf_sort_time(j->in);
    if (t > 0 && mw_sd_set_mtime(j->name, t) != MW_OK)
        MW_LOGI("sd", "could not set the date of the result");
    // Everything cached goes to the card now: it may be pulled out right after.
    mw_sd_release();
    s->saved_as = j->name;
    MW_LOGI("sd", "result written to the card (%u bytes)", (unsigned)len);
    return MW_OK;
}

// The help file in the card root, written once per card.
static void sd_readme_ensure(void) {
    if (mw_sd_exists(mw_sdf_readme_name)) return;
    const mw_err_t e = mw_sd_write_file(mw_sdf_readme_name,
                                        (const uint8_t*)mw_sdf_readme_text,
                                        strlen(mw_sdf_readme_text));
    mw_sd_release();                      // flush at once; the caller remounts
    MW_LOGI("sd", "%s written to the card: %s", mw_sdf_readme_name, mw_err_str(e));
}

static void sd_process(const mw_account_keys_t* keys, const mw_sd_entry_t* in,
                       mw_sdf_kind_t kind) {
    sd_job_t job;
    memset(&job, 0, sizeof(job));
    job.in = in;
    job.kind = kind;
    mw_err_t e = mw_sdf_result_name(kind, in->name, job.name, sizeof(job.name));
    if (e != MW_OK) { ui_err(e); return; }

    const size_t fcap = file_cap(in->size);
    size_t ocap = out_cap(in->size);
    uint8_t* file = (uint8_t*)big_alloc(fcap);
    uint8_t* out  = out_alloc(&ocap);
    if (!file || !out) {
        big_free(file, fcap);
        big_free(out, ocap);
        ui_err(MW_ERR_MEMORY);
        return;
    }
    size_t len = 0;
    link_state(MW_LINK_STATE_BUSY);        // the PC must not push files meanwhile
    mw_ui_progress(TX(XSTR_PROCESSING), 0, NULL);
    e = mw_sd_read_file(in->name, file, fcap, &len);
    mw_ui_progress_close();
    if (e != MW_OK) {
        ui_err(e);
    } else {
        result_sink_t sink = { sd_sink_put, &job, NULL, false };
        MW_LOGI("sd", "%s from the card (%u bytes)",
                kind == MW_SDF_OUTPUTS ? "outputs export" : "unsigned transaction",
                (unsigned)len);
        mw_hal_crumb_set(kind == MW_SDF_UNSIGNED ? MW_CRUMB_OP_SIGN : MW_CRUMB_OP_KEYIMAGES,
                         MW_CRUMB_STAGE_LOAD);
        if (kind == MW_SDF_OUTPUTS) handle_outputs(keys, file, len, out, ocap, &sink);
        else                        handle_unsigned(keys, file, len, out, ocap, &sink);
        mw_hal_crumb_clear();
    }
    mw_memzero(file, len);
    big_free(file, fcap);
    big_free(out, ocap);
    mw_link_bump_seq();
    link_state(MW_LINK_STATE_WALLET);
}

static void sd_format_date(int64_t t, char* out, size_t cap) {
    if (t <= 0) { snprintf(out, cap, "-"); return; }
    time_t tt = (time_t)t;
    struct tm tm;
    gmtime_r(&tt, &tm);          // the FAT date is the PC's local time, shown as is
    snprintf(out, cap, "%04d-%02d-%02d %02d:%02d", tm.tm_year + 1900, tm.tm_mon + 1,
             tm.tm_mday, tm.tm_hour, tm.tm_min);
}

// Lists what the device can process in the card root into the caller's
// arrays: the row count, or -1 when the card could not be read.
static int sd_scan(mw_sd_entry_t* all, mw_sd_row_t* rows, mw_sdf_kind_t* kind,
                   char (*detail)[96]) {
    int found = 0;
    if (mw_sd_list_files("/", all, MW_SD_LIST_MAX, &found) != MW_OK) return -1;
    // Keep only what the device can process.
    int n = 0;
    for (int i = 0; i < found; i++) {
        if (all[i].size == 0 || all[i].size > MW_TRANSFER_MAX_FILE) continue;
        uint8_t head[MW_SDF_HEAD_LEN];
        size_t  hl = 0;
        if (mw_sd_read_head(all[i].name, head, sizeof(head), &hl) != MW_OK) continue;
        if (mw_sdf_kind(head, hl) == MW_SDF_NONE) continue;
        if (n != i) all[n] = all[i];
        n++;
    }
    mw_sdf_sort(all, n);
    MW_LOGI("sd", "%d of %d files in the card root can be processed", n, found);
    for (int i = 0; i < n; i++) {
        uint8_t head[MW_SDF_HEAD_LEN];
        size_t  hl = 0;
        (void)mw_sd_read_head(all[i].name, head, sizeof(head), &hl);
        kind[i] = mw_sdf_kind(head, hl);
        char res[MW_SD_ENTRY_NAME];
        const bool done = mw_sdf_result_name(kind[i], all[i].name, res, sizeof(res)) == MW_OK &&
                          mw_sd_exists(res);
        char date[24];
        sd_format_date(mw_sdf_sort_time(&all[i]), date, sizeof(date));
        const uint32_t kb = (all[i].size + 1023u) / 1024u;
        snprintf(detail[i], 96, "%s | %u KB | %s%s%s",
                 kind[i] == MW_SDF_OUTPUTS ? TX(XSTR_SD_OUTPUTS) : TX(XSTR_SD_UNSIGNED),
                 (unsigned)kb, date, done ? " | " : "", done ? TX(XSTR_SD_DONE) : "");
        rows[i].icon   = kind[i] == MW_SDF_OUTPUTS ? LV_SYMBOL_REFRESH : LV_SYMBOL_EDIT;
        rows[i].name   = all[i].name;
        rows[i].detail = detail[i];
        rows[i].done   = done;
    }
    return n;
}

static bool sd_list_changed(void) { return mw_sd_watch_changed(); }

// The list stays open while cards come and go: a background watch notices a
// card pulled out (the list empties and asks for a card) or put in (the list
// is read at once), see mw_sd_watch_start().
static void sd_files_menu(const mw_account_keys_t* keys) {
    mw_sd_entry_t* all  = (mw_sd_entry_t*)big_alloc(sizeof(mw_sd_entry_t) * MW_SD_LIST_MAX);
    mw_sd_row_t*   rows = (mw_sd_row_t*)big_alloc(sizeof(mw_sd_row_t) * MW_SD_LIST_MAX);
    mw_sdf_kind_t* kind = (mw_sdf_kind_t*)big_alloc(sizeof(mw_sdf_kind_t) * MW_SD_LIST_MAX);
    char (*detail)[96]  = (char (*)[96])big_alloc(96u * MW_SD_LIST_MAX);
    if (!all || !rows || !kind || !detail) {
        ui_err(MW_ERR_MEMORY);
        goto out;
    }

    {
        int focus = 0;
        for (;;) {
            int n = 0;
            const char* empty = TX(XSTR_SD_INSERT);
            if (mw_sd_ensure() == MW_OK) {
                sd_readme_ensure();               // unmounts after a write
                if (mw_sd_mounted() || mw_sd_ensure() == MW_OK) {
                    n = sd_scan(all, rows, kind, detail);
                    if (n < 0) {                  // pulled out while reading
                        MW_LOGI("sd", "card read failed");
                        mw_sd_release();
                        n = 0;
                    } else if (n == 0) {
                        empty = TX(XSTR_SD_EMPTY);
                    }
                }
            } else {
                MW_LOGI("sd", "no card");
            }
            if (focus >= n) focus = n > 0 ? n - 1 : 0;

            mw_sd_watch_start();
            const int r = mw_screen_sd_files_run(TX(XSTR_SD_TITLE), rows, n, focus,
                                                 empty, sd_list_changed);
            mw_sd_watch_stop();
            if (lock_requested()) break;
            if (r == MW_SD_LIST_CHANGED) {
                MW_LOGI("sd", "card %s", mw_sd_mounted() ? "inserted" : "removed");
                focus = 0;
                continue;
            }
            if (r < 0 || r >= n) break;
            focus = r;
            sd_process(keys, &all[r], kind[r]);
            if (lock_requested()) break;
        }
    }

out:
    mw_sd_release();                      // nothing stays mounted outside this menu
    big_free(all, sizeof(mw_sd_entry_t) * MW_SD_LIST_MAX);
    big_free(rows, sizeof(mw_sd_row_t) * MW_SD_LIST_MAX);
    big_free(kind, sizeof(mw_sdf_kind_t) * MW_SD_LIST_MAX);
    big_free(detail, 96u * MW_SD_LIST_MAX);
}

// Writes the address and the private view key of the open wallet to
// "<wallet>_viewonly.txt" in the card root (a free "_2", "_3"... name when
// that one is taken - two wallets may map to the same file name), after the
// same kind of warning as showing the key on the screen.
static void sd_export_view_key(const mw_account_keys_t* keys) {
    if (mw_sc_is_zero(&keys->sec.view)) {
        mw_ui_message(TX(XSTR_VIEWKEY_TITLE), TX(XSTR_SD_VK_NONE));
        return;
    }
    if (!mw_ui_confirm(TX(XSTR_VIEWKEY_TITLE), TX(XSTR_SD_VK_WARN),
                       TX(XSTR_YES), TX(XSTR_NO))) {
        return;
    }
    if (mw_sd_ensure() != MW_OK) {
        mw_ui_message(TX(XSTR_SD_TITLE), TX(XSTR_SD_NO_CARD));
        return;
    }
    char name[MW_SD_ENTRY_NAME];
    mw_err_t e = MW_ERR_TOO_MANY;
    for (int i = 1; i <= 99; ++i) {
        e = mw_sdf_viewonly_name(s_open.name, i, name, sizeof(name));
        if (e != MW_OK) break;
        if (!mw_sd_exists(name)) break;
        e = MW_ERR_TOO_MANY;
    }
    static char text[1024];               // off the flow stack; wiped below
    size_t len = 0;
    if (e == MW_OK) {
        e = mw_ops_viewonly_text(keys, active_network(), s_open.name,
                                 birth_for_pc(), text, sizeof(text), &len);
    }
    if (e == MW_OK) e = mw_sd_write_file(name, (const uint8_t*)text, len);
    mw_memzero(text, sizeof(text));
    mw_sd_release();                      // flush now: the card may go right away
    if (e != MW_OK) { ui_err(e); return; }
    MW_LOGI("sd", "view-only wallet data written to the card");
    char body[160];
    snprintf(body, sizeof(body), TX(XSTR_SD_SAVED), name);
    mw_ui_message(T(STR_SUCCESS), body);
}

// Anything the PC queued since the last look. true when something was done.
static bool handle_pending(const mw_account_keys_t* keys) {
    const uint8_t req = mw_link_request_take();
    if (req) { handle_request(keys, req); return true; }
    size_t len = 0;
    const int kind = mw_link_inbox_any(&len);
    if (kind >= 0) { handle_file(keys, kind); return true; }
    return false;
}

// ===========================================================================
//  Wallet menu (task 3 item 1)
// ===========================================================================
// task2 item 6 / task 3: deleting needs the typed number, not a tap.
static bool delete_wallet(uint32_t id) {
    const wallet_entry_t* w = mw_wallet_get(id);
    char msg[WALLET_NAME_LEN + 96];
    snprintf(msg, sizeof(msg), TX(XSTR_WALLET_DELETE_Q), (w && w->name[0]) ? w->name : "");
    if (!mw_ui_confirm_code(T(STR_WALLET_DELETE), msg)) return false;
    mw_ki_cache_close();
    const mw_err_t e = mw_wallet_delete(id);
    if (e == MW_OK) {
        MW_LOGI("wallet", "wallet deleted");
        mw_ui_message(T(STR_SUCCESS), TX(XSTR_WALLET_DELETED));
        return true;
    }
    ui_err(e);
    return false;
}

static void rename_wallet(uint32_t id) {
    char name[WALLET_NAME_LEN];
    memset(name, 0, sizeof(name));
    if (ask_text(TX(XSTR_WALLET_NAME), TX(XSTR_FLD_NAME), name, sizeof(name)) != MW_OK || !name[0]) return;
    const mw_err_t e = mw_wallet_rename(id, name);
    if (e == MW_OK) {
        snprintf(s_open.name, sizeof(s_open.name), "%s", name);
        MW_LOGI("wallet", "wallet renamed");
        mw_ui_message_timeout(T(STR_SUCCESS), TX(XSTR_WL_RENAMED), 1500);
    } else {
        mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
    }
}

// ---- v0.3: network, seed check, balance -----------------------------------
static const char* net_label(mw_network_t n) {
    switch (n) {
    case MW_NET_TESTNET:  return TX(XSTR_NET_TEST);
    case MW_NET_STAGENET: return TX(XSTR_NET_STAGE);
    default:              return TX(XSTR_NET_MAIN);
    }
}

// 0.3.74: shows the creation block and changes it. 0.3.75: only for the open
// wallet; the other one of the record (without / with the passphrase) and the
// record itself keep theirs.
// 0.3.82 (owner): forgets the key images of the open wallet. The other
// passphrase variant is not touched and not mentioned.
static void ki_clear(void) {
    if (!mw_ki_cache_count()) {
        mw_ui_message(TX(XSTR_KI_CLEAR), TX(XSTR_KI_CLEAR_NONE));
        return;
    }
    char msg[640];
    snprintf(msg, sizeof(msg), TX(XSTR_KI_CLEAR_Q), (unsigned)mw_ki_cache_count());
    if (!mw_ui_confirm(TX(XSTR_KI_CLEAR), msg, TX(XSTR_KI_CLEAR_YES), T(STR_CANCEL))) return;
    if (lock_requested()) return;
    mw_ki_cache_clear();
    if (ki_save() != MW_OK) return;                // it told why
    MW_LOGI("wallet", "key images erased by the user");
    mw_ui_message(T(STR_SUCCESS), TX(XSTR_KI_CLEAR_DONE));
}

static void birth_menu(void) {
    const mw_network_t net = active_network();
    char msg[400], when[8];
    const uint32_t cur = birth_block(), first = first_payment(NULL, NULL);
    int n;
    if (cur) {
        mw_height_month(cur, net, when);
        n = snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_IS), (unsigned)birth_shown(cur), when,
                     (unsigned)birth_for_pc());
    } else {
        n = snprintf(msg, sizeof(msg), "%s", TX(XSTR_BIRTH_IS_NONE));
    }
    if (first > 1u && n > 0 && (size_t)n < sizeof(msg)) {
        mw_height_month(first, net, when);
        snprintf(msg + n, sizeof(msg) - (size_t)n, TX(XSTR_BIRTH_FIRST),
                 (unsigned)birth_shown(first), when);
    }
    if (!mw_ui_confirm(TX(XSTR_BIRTH_ITEM), msg, TX(XSTR_BIRTH_CHANGE), T(STR_BACK))) return;
    // The first payment, the block from before it was learned, or a new one.
    const uint16_t learned = mw_ki_cache_birth();
    const uint32_t take = first / MW_KI_BIRTH_UNIT * MW_KI_BIRTH_UNIT, prev = s_open.restore_height;
    char a[64], b[64];
    const char* items[3];
    int act[3], cnt = 0;
    if (take > cur) {
        snprintf(a, sizeof(a), TX(XSTR_BIRTH_TAKE_FIRST), (unsigned)birth_shown(take));
        items[cnt] = a; act[cnt++] = 0;
    }
    if (learned && learned != MW_KI_BIRTH_KEEP && prev < cur) {
        if (prev) snprintf(b, sizeof(b), TX(XSTR_BIRTH_BACK), (unsigned)birth_shown(prev));
        else      snprintf(b, sizeof(b), "%s", TX(XSTR_BIRTH_BACK_NONE));
        items[cnt] = b; act[cnt++] = 1;
    }
    items[cnt] = TX(XSTR_BIRTH_OTHER); act[cnt++] = 2;
    const int c = cnt > 1 ? mw_ui_choose(TX(XSTR_BIRTH_ITEM), items, cnt, 0) : 0;
    if (c < 0 || c >= cnt) return;
    uint32_t h = 0;
    uint16_t mark = MW_KI_BIRTH_KEEP;
    if (act[c] == 0) {
        mw_height_month(take, net, when);
        snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_TAKE_Q), (unsigned)birth_shown(take), when);
        if (!mw_ui_confirm(TX(XSTR_BIRTH_ITEM), msg, TX(XSTR_YES), TX(XSTR_NO))) return;
        mark = (uint16_t)(take / MW_KI_BIRTH_UNIT);
    } else if (act[c] == 2) {
        h = ask_birth_old();
        if (lock_requested()) return;
        // The first payment may move it again, or ask about it.
        mark = (uint16_t)(MW_KI_BIRTH_TYPED | (h / MW_KI_BIRTH_UNIT));
    }
    mw_ki_cache_set_birth(mark);
    if (mw_ki_cache_birth() != mark) { ui_err(MW_ERR_IO); return; }      // the container did not open
    if (mw_ki_cache_dirty() && ki_save() != MW_OK) return;               // it told why
    MW_LOGI("wallet", "creation block set to %u", (unsigned)birth_block());
    if (act[c] == 2 && !h) return;                 // ask_birth_old() explained it
    snprintf(msg, sizeof(msg), TX(XSTR_BIRTH_SAVED), (unsigned)birth_shown(birth_block()),
             (unsigned)birth_for_pc());
    mw_ui_message(T(STR_SUCCESS), msg);
}

static void change_network(uint32_t id) {
    const char* items[] = { TX(XSTR_NET_MAIN), TX(XSTR_NET_TEST), TX(XSTR_NET_STAGE) };
    const int cur = mw_wallet_network(id);
    const int i = mw_ui_choose(s_open.name, items, 3, cur);
    if (i < 0 || i == cur) return;
    static const uint8_t wnet[3] = { MW_WNET_MAINNET, MW_WNET_TESTNET, MW_WNET_STAGENET };
    const mw_err_t e = mw_wallet_set_network(id, wnet[i]);
    if (e != MW_OK) { ui_err(e); return; }
    MW_LOGI("wallet", "wallet network set to %s", net_label((mw_network_t)i));
    char msg[128];
    snprintf(msg, sizeof(msg), TX(XSTR_WL_NET_SET), net_label((mw_network_t)i));
    mw_ui_message(T(STR_SUCCESS), msg);
}

// The user types the phrase; the device says whether it is this wallet's.
// Constant-time comparison, nothing but match / no match is shown.
static void check_seed(uint32_t id) {
    const wallet_entry_t* w = mw_wallet_get(id);
    if (!w || (w->wallet_type != MW_SEED_MONERO_LEGACY && w->wallet_type != MW_SEED_POLYSEED))
        return;
    const mw_seed_type_t type = (mw_seed_type_t)w->wallet_type;
    const mw_wordlist_t* wl = wl_for(type);
    uint16_t indices[MW_MAX_SEED_WORDS];
    uint8_t  typed[MW_POLYSEED_BLOB_MAX + 32], stored[64];
    size_t   typed_len = 0, stored_len = 0;
    mw_polyseed_t ps;
    memset(indices, 0, sizeof(indices));
    memset(typed, 0, sizeof(typed));
    memset(stored, 0, sizeof(stored));
    memset(&ps, 0, sizeof(ps));

    mw_ui_message(TX(XSTR_CHECK_SEED), TX(XSTR_CHECK_SEED_HINT));
    if (ask_seed_words(type, TX(XSTR_CHECK_SEED), indices, 0, -1) == MW_OK) {
        mw_err_t e;
        if (type == MW_SEED_MONERO_LEGACY) {
            e = mw_legacy_seed_decode(indices, wl, typed);
            typed_len = 32;
        } else {
            e = mw_polyseed_decode(indices, wl, &ps);
            if (e == MW_OK) e = mw_polyseed_pack(&ps, typed, sizeof(typed), &typed_len);
        }
        if (e != MW_OK) {
            mw_ui_message(TX(XSTR_CHECK_SEED), TX(XSTR_CHECK_SEED_INVALID));
        } else if ((e = mw_wallet_unseal_seed(id, stored, sizeof(stored), &stored_len)) != MW_OK) {
            ui_err(e);
        } else {
            if (type == MW_SEED_MONERO_LEGACY && stored_len == 32) {
                // The same key whether the phrase encodes it reduced or not.
                mw_scalar_t a, b;
                memcpy(a.b, typed, 32);
                memcpy(b.b, stored, 32);
                mw_sc_reduce32(&a);
                mw_sc_reduce32(&b);
                memcpy(typed, a.b, 32);
                memcpy(stored, b.b, 32);
                mw_memzero(&a, sizeof(a));
                mw_memzero(&b, sizeof(b));
            }
            const bool same = typed_len == stored_len && stored_len <= sizeof(stored) &&
                              mw_ct_equal(typed, stored, stored_len) != 0;
            MW_LOGI("wallet", "seed check: %s", same ? "match" : "no match");
            mw_ui_message(TX(XSTR_CHECK_SEED),
                          same ? TX(XSTR_CHECK_SEED_OK) : TX(XSTR_CHECK_SEED_BAD));
        }
    }
    mw_memzero(indices, sizeof(indices));
    mw_memzero(typed, sizeof(typed));
    mw_memzero(stored, sizeof(stored));
    mw_memzero(&ps, sizeof(ps));
    mw_session_wipe_input();
}

// "1", "1.25", "0.000000000001" -> piconero. false when not an amount.
static bool parse_xmr(const char* in, uint64_t* out) {
    uint64_t whole = 0, frac = 0;
    int digits = 0, fd = 0;
    bool dot = false;
    for (const char* p = in; *p; ++p) {
        if (*p == '.' || *p == ',') {
            if (dot) return false;
            dot = true;
            continue;
        }
        if (*p < '0' || *p > '9') return false;
        digits++;
        if (!dot) {
            if (whole > 18000000ull) return false;          // > the supply
            whole = whole * 10u + (uint64_t)(*p - '0');
        } else {
            if (++fd > 12) return false;
            frac = frac * 10u + (uint64_t)(*p - '0');
        }
    }
    if (!digits) return false;
    for (; fd < 12; ++fd) frac *= 10u;
    *out = whole * 1000000000000ull + frac;
    return true;
}

// 0.3.5: every transaction the device knows of, from the key image cache:
//   received - the outputs of the outputs exports, grouped by the
//              transaction they came in (its public key), newest first by
//              the outputs' global index; change of a transaction signed
//              here is marked "*", an output without a known transaction "?"
//   signed   - the transactions signed on this device ("*")
//   ?        - outputs spent by transactions not signed here (only their sum
//              is known) and outputs whose amount is not known
typedef struct {
    mw_pubkey_t tx;
    uint64_t    amount, gidx;
    uint16_t    outs, spent;
    bool        change, notx;
} txl_group_t;

static int txl_cmp(const void* a, const void* b) {
    const txl_group_t* x = (const txl_group_t*)a;
    const txl_group_t* y = (const txl_group_t*)b;
    return x->gidx < y->gidx ? 1 : x->gidx > y->gidx ? -1 : 0;     // newest first
}

static int txl_cmp_tx(const void* a, const void* b) {
    const txl_group_t* x = (const txl_group_t*)a;
    const txl_group_t* y = (const txl_group_t*)b;
    if (x->notx != y->notx) return x->notx ? 1 : -1;
    return memcmp(x->tx.b, y->tx.b, 32);
}

static void show_signed_txs(void) {
    const uint32_t ne = mw_ki_cache_count();
    const uint32_t nt = mw_ki_cache_tx_count();
    uint64_t total = 0;
    uint32_t outs = 0, unknown = 0;
    (void)mw_ki_cache_balance(&total, &outs, &unknown);

    txl_group_t* g = ne ? (txl_group_t*)big_alloc((size_t)ne * sizeof(txl_group_t)) : NULL;
    if (ne && !g) { ui_err(MW_ERR_MEMORY); return; }
    uint32_t ng = 0, else_n = 0;
    uint64_t else_amt = 0;
    // One group per output first, then sorted by transaction key and merged
    // (n log n: a cache holds thousands of outputs).
    for (uint32_t i = 0; i < ne; i++) {
        mw_ki_entry_t e;
        if (!mw_ki_cache_get(i, &e)) continue;
        if (!(e.bal & MW_KI_B_AMOUNT)) continue;              // counted as unknown
        const bool spent_here = (e.flags & MW_KI_F_SPENT) != 0;
        const bool spent = spent_here || (e.bal & MW_KI_B_SPENT);
        if (spent && !spent_here) { else_amt += e.amount; else_n++; }
        txl_group_t* x = &g[ng++];
        memset(x, 0, sizeof *x);
        x->tx = e.tx_pub;
        x->notx = mw_ct_is_zero(e.tx_pub.b, 32) != 0;
        x->gidx = e.gidx;
        x->amount = e.amount;
        x->outs = 1;
        x->spent = spent ? 1 : 0;
        x->change = (e.flags & MW_KI_F_CHANGE) != 0;
        mw_memzero(&e, sizeof e);
    }
    qsort(g, ng, sizeof(txl_group_t), txl_cmp_tx);
    {
        uint32_t m = 0;
        for (uint32_t k = 0; k < ng; k++) {
            if (m && !g[k].notx && !g[m - 1].notx &&
                memcmp(g[m - 1].tx.b, g[k].tx.b, 32) == 0) {
                txl_group_t* y = &g[m - 1];
                y->amount += g[k].amount;
                if (y->outs < 0xFFFF) y->outs++;
                if (g[k].spent && y->spent < 0xFFFF) y->spent++;
                y->change = y->change || g[k].change;
                if (g[k].gidx > y->gidx) y->gidx = g[k].gidx;
            } else {
                g[m++] = g[k];
            }
        }
        ng = m;
    }
    if (!ng && !nt && !unknown) {
        big_free(g, (size_t)ne * sizeof(txl_group_t));
        mw_ui_message(TX(XSTR_BAL_TXS), TX(XSTR_BAL_TX_NONE));
        return;
    }
    qsort(g, ng, sizeof(txl_group_t), txl_cmp);

    const size_t cap = (size_t)ng * 72u + (size_t)nt * 128u + 512u;
    char* text = (char*)big_alloc(cap);
    if (!text) { big_free(g, (size_t)ne * sizeof(txl_group_t)); ui_err(MW_ERR_MEMORY); return; }
    size_t used = 0;
    text[0] = 0;
#define TXL_ADD(...) do { if (used < cap) { snprintf(text + used, cap - used, __VA_ARGS__); \
                                            used = strlen(text); } } while (0)
    char amt[32], fee[32], n[24];
    TXL_ADD("%s\n\n", TX(XSTR_TXL_LEGEND));
    if (ng) TXL_ADD("%s\n", TX(XSTR_TXL_RECEIVED));
    for (uint32_t k = 0; k < ng; k++) {
        mw_format_amount(g[k].amount, amt, sizeof(amt));
        snprintf(n, sizeof(n), TX(XSTR_TXL_OUTS), (unsigned)g[k].outs);
        TXL_ADD("%s+%s\n  %s%s%s%s%s\n", g[k].change ? "*" : g[k].notx ? "?" : " ", amt, n,
                g[k].spent ? ", " : "", g[k].spent ? TX(XSTR_TXL_SPENT) : "",
                g[k].change ? ", " : g[k].notx ? ", " : "",
                g[k].change ? TX(XSTR_TXL_CHANGE) : g[k].notx ? TX(XSTR_TXL_NOTX) : "");
    }
    if (nt) TXL_ADD("\n%s\n", TX(XSTR_TXL_SENT));
    for (uint32_t k = nt; k-- > 0; ) {                                 // newest first
        mw_ki_tx_t t;
        if (!mw_ki_cache_tx_get(k, &t)) continue;
        mw_format_amount(t.fee, fee, sizeof(fee));
        TXL_ADD("*");
        if (t.own_only) {
            TXL_ADD(TX(XSTR_BAL_TX_OWN), (unsigned)t.seq, fee);
        } else {
            mw_format_amount(t.sent, amt, sizeof(amt));
            TXL_ADD(TX(XSTR_BAL_TX_LINE), (unsigned)t.seq, amt, t.addr, fee);
        }
        switch (mw_ki_cache_tx_state(t.seq)) {             // 0.3.6
        case MW_KI_TXS_PENDING:   TXL_ADD("%s", TX(XSTR_TXS_PENDING)); break;
        case MW_KI_TXS_CONFIRMED: TXL_ADD("%s", TX(XSTR_TXS_CONFIRMED)); break;
        case MW_KI_TXS_UNSENT:    TXL_ADD("%s", TX(XSTR_TXS_UNSENT)); break;
        default: break;
        }
        TXL_ADD("\n");
    }
    if (else_n) {
        mw_format_amount(else_amt, amt, sizeof(amt));
        snprintf(n, sizeof(n), TX(XSTR_TXL_OUTS), (unsigned)else_n);
        TXL_ADD("\n%s\n?-%s\n  %s\n", TX(XSTR_TXL_ELSEWHERE), amt, n);
    }
    if (unknown) {
        TXL_ADD("\n");
        TXL_ADD(TX(XSTR_TXL_UNKNOWN), (unsigned)unknown);
        TXL_ADD("\n");
    }
#undef TXL_ADD
    big_free(g, (size_t)ne * sizeof(txl_group_t));
    mw_ui_text_view(TX(XSTR_BAL_TXS), text);
    big_free(text, cap);
}

// 0.3.6: the transactions signed here that no outputs export has settled
// yet. One that was not sent can be taken back by hand (its inputs return
// to the balance); a later export that shows it in the chain still wins.
static void pending_txs(void) {
    int focus = 0;
    for (;;) {
        if (lock_requested()) return;
        enum { PEND_MAX = 24 };
        MW_PSRAM_STATIC(char, labels, [PEND_MAX + 1][64]);
        const char* items[PEND_MAX + 1];
        const char* icons[PEND_MAX + 1];
        uint32_t seqs[PEND_MAX + 1];
        int n = 0;
        const uint32_t nt = mw_ki_cache_tx_count();
        for (uint32_t k = nt; k-- > 0 && n < PEND_MAX; ) {          // newest first
            mw_ki_tx_t t;
            if (!mw_ki_cache_tx_get(k, &t)) continue;
            if (mw_ki_cache_tx_state(t.seq) != MW_KI_TXS_PENDING) continue;
            char amt[32];
            if (t.own_only) {
                snprintf(labels[n], sizeof(labels[n]), TX(XSTR_PEND_ITEM_OWN), (unsigned)t.seq);
            } else {
                mw_format_amount(t.sent, amt, sizeof(amt));
                snprintf(labels[n], sizeof(labels[n]), TX(XSTR_PEND_ITEM), (unsigned)t.seq, amt,
                         t.addr);
            }
            seqs[n] = t.seq;
            items[n] = labels[n];
            icons[n] = LV_SYMBOL_UPLOAD;
            n++;
        }
        // Inputs pending without a number (signed by older firmware).
        uint32_t old_n = 0;
        uint64_t old_amt = 0;
        for (uint32_t i = 0, ne = mw_ki_cache_count(); i < ne; i++) {
            mw_ki_entry_t e;
            if (!mw_ki_cache_get(i, &e)) continue;
            if ((e.bal & MW_KI_B_PENDING) && e.spend_seq == 0) {
                old_n++;
                if (e.bal & MW_KI_B_AMOUNT) old_amt += e.amount;
            }
            mw_memzero(&e, sizeof e);
        }
        if (old_n) {
            snprintf(labels[n], sizeof(labels[n]), TX(XSTR_PEND_OLD), (unsigned)old_n);
            seqs[n] = 0;
            items[n] = labels[n];
            icons[n] = LV_SYMBOL_UPLOAD;
            n++;
        }
        if (!n) { mw_ui_message_timeout(TX(XSTR_BAL_PEND_MENU), TX(XSTR_PEND_NONE), MW_SUCCESS_MS); return; }
        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = TX(XSTR_BAL_PEND_MENU);
        m.items = items;
        m.icons = icons;
        m.count = n;
        m.initial = focus < n ? focus : n - 1;
        m.back = true;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        if (r < 0) return;
        focus = r;
        const uint32_t seq = seqs[r];
        // What goes back: the pending inputs of this transaction.
        uint64_t back = 0;
        for (uint32_t i = 0, ne = mw_ki_cache_count(); i < ne; i++) {
            mw_ki_entry_t e;
            if (!mw_ki_cache_get(i, &e)) continue;
            if ((e.bal & MW_KI_B_PENDING) && (e.bal & MW_KI_B_AMOUNT) && e.spend_seq == seq)
                back += e.amount;
            mw_memzero(&e, sizeof e);
        }
        char amt[32], ask[320];
        mw_format_amount(seq ? back : old_amt, amt, sizeof(amt));
        if (seq) snprintf(ask, sizeof(ask), TX(XSTR_PEND_ASK), (unsigned)seq, amt);
        else     snprintf(ask, sizeof(ask), TX(XSTR_PEND_ASK_OLD), amt);
        if (!mw_ui_confirm(TX(XSTR_BAL_PEND_MENU), ask, TX(XSTR_PEND_YES), T(STR_CANCEL))) continue;
        const uint32_t k = mw_ki_cache_pending_cancel(seq);
        MW_LOGI("bal", "transaction #%u marked not sent by the user: %u input(s) back",
                (unsigned)seq, (unsigned)k);
        (void)ki_save();                          // a failure is shown
    }
}

// The balance of the open wallet: the estimate from the key image cache, or
// what the user typed in; the list of signed transactions.
static void wallet_balance(uint32_t id) {
    int focus = 0;
    for (;;) {
        if (lock_requested()) return;
        const wallet_entry_t* w = mw_wallet_get(id);
        const bool manual = w && (w->bal_flags & MW_BAL_MANUAL);
        char amt[32], sub[320];
        uint64_t total = 0, pend = 0;
        uint32_t outs = 0, unknown = 0, pend_n = 0;
        (void)mw_ki_cache_balance(&total, &outs, &unknown);
        mw_ki_cache_pending(&pend, &pend_n);
        if (manual) {
            mw_format_amount(w->bal_manual, amt, sizeof(amt));
            snprintf(sub, sizeof(sub), TX(XSTR_BAL_MANUAL), amt);
        } else if (!outs && !unknown && !pend_n) {
            snprintf(sub, sizeof(sub), "%s", TX(XSTR_BAL_NONE));
        } else {
            mw_format_amount(total, amt, sizeof(amt));
            snprintf(sub, sizeof(sub), TX(XSTR_BAL_EST), amt, (unsigned)outs);
            if (unknown) {
                const size_t u = strlen(sub);
                snprintf(sub + u, sizeof(sub) - u, "\n");
                snprintf(sub + u + 1, sizeof(sub) - u - 1, TX(XSTR_BAL_UNKNOWN), (unsigned)unknown);
            }
            if (pend_n) {                                      // 0.3.6
                const size_t u = strlen(sub);
                mw_format_amount(pend, amt, sizeof(amt));
                snprintf(sub + u, sizeof(sub) - u, "\n");
                snprintf(sub + u + 1, sizeof(sub) - u - 1, TX(XSTR_BAL_PENDING), amt,
                         (unsigned)pend_n);
            }
        }
        enum { BA_TXS, BA_PEND, BA_SET, BA_CLEAR, BA_N };
        const char* all_items[BA_N] = { TX(XSTR_BAL_TXS), TX(XSTR_BAL_PEND_MENU),
                                        TX(XSTR_BAL_SET), TX(XSTR_BAL_CLEAR) };
        const char* all_icons[BA_N] = { LV_SYMBOL_LIST, LV_SYMBOL_UPLOAD, LV_SYMBOL_EDIT,
                                        LV_SYMBOL_REFRESH };
        const char* items[BA_N];
        const char* icons[BA_N];
        int acts[BA_N];
        int cnt = 0;
        for (int a = 0; a < BA_N; a++) {
            if (a == BA_PEND && !pend_n) continue;
            if (a == BA_CLEAR && !manual) continue;
            items[cnt] = all_items[a];
            icons[cnt] = all_icons[a];
            acts[cnt] = a;
            cnt++;
        }
        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = TX(XSTR_WL_BALANCE);
        m.subtitle = sub;
        m.items = items;
        m.icons = icons;
        m.count = cnt;
        m.initial = focus < cnt ? focus : cnt - 1;
        m.back = true;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        if (r < 0) return;
        focus = r;
        const int act = acts[r];
        if (act == BA_TXS) {
            show_signed_txs();
        } else if (act == BA_PEND) {
            pending_txs();
        } else if (act == BA_SET) {
            char in[32];
            memset(in, 0, sizeof(in));
            // 0.3.9: the large digit pad with a '.' key.
            mw_pad_opts_t po;
            memset(&po, 0, sizeof(po));
            po.title = TX(XSTR_BAL_ENTER);
            po.dot   = true;
            if (mw_screen_pad_run(&po, in, sizeof(in), NULL) != MW_OK || !in[0]) continue;
            uint64_t v = 0;
            if (!parse_xmr(in, &v)) { mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_BAL_BAD)); continue; }
            const mw_err_t e = mw_wallet_set_manual_balance(id, true, v);
            if (e != MW_OK) ui_err(e);
        } else {
            const mw_err_t e = mw_wallet_set_manual_balance(id, false, 0);
            if (e != MW_OK) ui_err(e);
        }
    }
}

// Shows the hint (if any) and asks for a new one; empty clears it.
static void edit_pp_hint(uint32_t id) {
    char cur[MW_PP_HINT_LEN], hint[MW_PP_HINT_LEN + 8];
    if (mw_wallet_pp_hint(id, cur, sizeof(cur)) != MW_OK) cur[0] = 0;
    if (cur[0]) {
        char msg[MW_PP_HINT_LEN + 96];
        snprintf(msg, sizeof(msg), "%s:\n%s", TX(XSTR_PP_HINT), cur);
        mw_ui_message(TX(XSTR_PP_HINT), msg);
        mw_memzero(msg, sizeof(msg));
    }
    if (ask_pp_hint(hint, sizeof(hint))) {          // cancel keeps the old one
        const mw_err_t e = mw_wallet_set_pp_hint(id, hint);
        if (e == MW_OK) mw_ui_message_timeout(T(STR_SUCCESS), TX(XSTR_SETTINGS_SAVED), 1500);
        else            mw_ui_message(T(STR_ERR_GENERIC), mw_err_str(e));
    }
    mw_memzero(cur, sizeof(cur));
    mw_memzero(hint, sizeof(hint));
}

static bool open_wallet_pp(uint32_t id, mw_account_keys_t* keys);
static void pin_menu(uint32_t id, const mw_account_keys_t* keys);

// The open wallet. Returns WH_PP when the user opened its passphrase wallet
// ("Open passphrase"): `keys` then holds that wallet and the caller opens it
// as variant 1; WH_BASE (2026-11) after "Close Wallet" of a passphrase
// session: the caller opens the wallet without a passphrase; WH_CLOSED when
// the wallet was closed.
enum { WH_CLOSED = 0, WH_PP, WH_BASE };
static int wallet_home(uint32_t id, mw_account_keys_t* keys, uint8_t variant) {
    bool reopen_pp = false, reopen_base = false;
    const wallet_entry_t* w = mw_wallet_get(id);
    memset(&s_open, 0, sizeof(s_open));
    s_usb_signed.armed = false;                   // 0.3.35: only this wallet's
    s_open.open = true;
    s_open.id = id;
    s_open.variant = variant;
    s_open.restore_height = w ? w->restore_height : 0;
    {
        // Each wallet has its own shift, the one with a passphrase too:
        // round numbers in one of them would tell them apart.
        mw_keccak_ctx c;
        mw_keccak_init(&c);
        mw_keccak_update(&c, (const uint8_t*)"mw.birth.key", 12);
        mw_keccak_update(&c, keys->sec.view.b, 32);
        mw_keccak_update(&c, keys->pub.spend.b, 32);
        mw_keccak_final(&c, s_open.shift_key);
        mw_memzero(&c, sizeof(c));
    }
    snprintf(s_open.name, sizeof(s_open.name), "%s", w ? w->name : "");

    // Reading and opening the account's container (64 KiB and up).
    mw_ui_progress(s_open.name, 500, TX(XSTR_KI_LOADING));
    const uint32_t t0 = mw_millis();
    const mw_err_t ke = mw_ki_cache_open(id, variant, keys);
    MW_LOGD("wallet", "key image cache loaded in %u ms", (unsigned)(mw_millis() - t0));
    mw_ui_progress_close();
    if (ke != MW_OK) {
        MW_LOGE("wallet", "key image cache unavailable");
    } else if (mw_ki_cache_rolled_back()) {
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_KI_ROLLBACK));
    }
    s_ki_low_warned = false;
    if (s_ki_lost_at_lock) {
        // 2026-11: the key images of the last session went with a lock.
        s_ki_lost_at_lock = false;
        mw_ui_message(TX(XSTR_KI_RAM_TITLE), TX(XSTR_KI_RAM_CLOSE));
    }
    ki_ram_notice();                              // the container did not read
    if (ke == MW_OK) ki_low_warning(true);
    // Leftovers from before the wallet was open are not for this wallet.
    for (int k = 0; k < MW_FILE_KIND_COUNT; ++k) mw_link_inbox_clear((mw_file_kind_id_t)k);
    (void)mw_link_request_take();
    (void)mw_link_chain_take(NULL);
    link_state(MW_LINK_STATE_WALLET);
    MW_LOGI("wallet", "wallet '%s' open, %u known key images: ready for files",
            s_open.name, (unsigned)mw_ki_cache_count());

    // Bluetooth first (owner, 0.3.74): it is switched on here every time.
    // 0.3.75 (owner): the rest in groups. A group with one visible item is
    // shown as that item, an empty one not at all.
    enum { WA_BLE = 0, WA_ADDR, WA_BALANCE, WA_PC_QR, WA_VK, WA_SD_VK, WA_QR, WA_SD, WA_AUDIO,
           WA_OPEN_PP, WA_PP_CLOSE, WA_PIN, WA_PP_HINT, WA_RENAME, WA_BIRTH, WA_KI_CLEAR, WA_NETWORK,
           WA_CHECK_SEED, WA_SPACE, WA_DELETE, WA_COUNT };
    enum { WG_TOP = 0, WG_CONNECT, WG_EXCHANGE, WG_PP, WG_SETTINGS, WG_COUNT };
    static const uint8_t group_of[WA_COUNT] = {
        WG_TOP, WG_TOP, WG_TOP, WG_CONNECT, WG_CONNECT, WG_CONNECT, WG_EXCHANGE, WG_EXCHANGE,
        WG_EXCHANGE, WG_PP, WG_PP, WG_PP, WG_PP, WG_SETTINGS, WG_SETTINGS, WG_SETTINGS,
        WG_SETTINGS, WG_SETTINGS, WG_SETTINGS, WG_SETTINGS
    };
    // SD card files only on boards with a card slot.
    const bool with_sd = mw_hal_caps()->has_sd;
    int group = WG_TOP;                           // the open group
    int focus_in[2] = { 0, 0 };                   // the row in the top menu / in the group
    for (;;) {
        if (lock_requested()) break;
        const uint32_t seq = mw_ui_wake_seq();
        if (handle_pending(keys)) continue;
        if (lock_requested()) break;
        ki_ram_notice();                          // 2026-11: any save that failed meanwhile

        char net_item[48];
        snprintf(net_item, sizeof(net_item), TX(XSTR_WL_NETWORK), net_label(active_network()));
        char birth_item[64];
        const uint32_t born = birth_block();
        if (born) snprintf(birth_item, sizeof(birth_item), TX(XSTR_BIRTH_ITEM_AT), (unsigned)birth_shown(born));
        else      snprintf(birth_item, sizeof(birth_item), "%s", TX(XSTR_BIRTH_ITEM_NONE));
        const char* all_items[WA_COUNT] = {
            TX(XSTR_BLE_ITEM), TX(XSTR_WL_ADDR_TEXT), TX(XSTR_WL_BALANCE),
            TX(XSTR_WL_PC_QR), TX(XSTR_WL_VK_TEXT), TX(XSTR_WL_SD_VK),
            TX(XSTR_WL_QR), TX(XSTR_WL_SD), TX(XSTR_AU_ITEM),
            TX(XSTR_WL_OPEN_PP), TX(XSTR_WL_PP_CLOSE), TX(XSTR_WL_PIN), TX(XSTR_PP_HINT),
            TX(XSTR_WL_RENAME), birth_item, TX(XSTR_KI_CLEAR), net_item, TX(XSTR_CHECK_SEED), TX(XSTR_FREE_SPACE),
            T(STR_WALLET_DELETE)
        };
        const char* all_icons[WA_COUNT] = {
            LV_SYMBOL_BLUETOOTH, LV_SYMBOL_HOME, LV_SYMBOL_LIST,
            LV_SYMBOL_IMAGE, LV_SYMBOL_EYE_OPEN, LV_SYMBOL_SAVE,
            LV_SYMBOL_IMAGE, LV_SYMBOL_SD_CARD, LV_SYMBOL_AUDIO,
            LV_SYMBOL_KEYBOARD, LV_SYMBOL_CLOSE, LV_SYMBOL_SETTINGS, LV_SYMBOL_KEYBOARD,
            LV_SYMBOL_EDIT, LV_SYMBOL_BELL, LV_SYMBOL_REFRESH, LV_SYMBOL_SHUFFLE, LV_SYMBOL_OK, LV_SYMBOL_DRIVE, LV_SYMBOL_TRASH
        };
        const char* const group_items[WG_COUNT] = {
            NULL, TX(XSTR_WG_CONNECT), TX(XSTR_WG_EXCHANGE), TX(XSTR_WG_PP), TX(XSTR_WG_SETTINGS)
        };
        static const char* const group_icons[WG_COUNT] = {
            NULL, LV_SYMBOL_EYE_OPEN, LV_SYMBOL_REFRESH, LV_SYMBOL_KEYBOARD, LV_SYMBOL_SETTINGS
        };
        const wallet_entry_t* we = mw_wallet_get(id);
        const bool has_seed = we && (we->wallet_type == MW_SEED_MONERO_LEGACY ||
                                     we->wallet_type == MW_SEED_POLYSEED);
        const bool balance_on = !(mw_wallet_store_opts() & MW_ACC_OPT_NO_BALANCE);
        // What this board and this wallet have.
        bool avail[WA_COUNT];
        int  in_group[WG_COUNT];
        memset(avail, 0, sizeof(avail));
        memset(in_group, 0, sizeof(in_group));
        for (int a = 0; a < WA_COUNT; a++) {
            if ((a == WA_SD || a == WA_SD_VK) && !with_sd) continue;
            // 0.3.6: animated QR both ways needs a camera (and a view key:
            // a view-only record has nothing to sign or derive key images for).
            if (a == WA_QR && (!mw_hal_caps()->has_camera || keys->view_only)) continue;
            // 0.3.38: sound exchange only on boards with a codec (ES3C28P).
            if (a == WA_AUDIO && !(mw_hal_caps()->has_audio && mw_audio_available())) continue;
            // 0.3.39: Bluetooth only in a build with LINKS=...,ble.
            if (a == WA_BLE && !mw_ble_available()) continue;
            // Too dense for a tiny screen (57 modules and more).
            if (a == WA_PC_QR && (mw_sc_is_zero(&keys->sec.view) || mw_metrics()->tier == MW_TIER_TINY)) continue;
            // A view-only record without the key has nothing to export.
            if (a == WA_SD_VK && mw_sc_is_zero(&keys->sec.view)) continue;
            // 0.3.5: "Open passphrase" in EVERY wallet (nothing shows whether
            // one exists), only from the session without a passphrase; the
            // hint can be set on every wallet too.
            if (a == WA_OPEN_PP && variant != 0) continue;
            // 2026-11: "Close Wallet" only in a passphrase session; the PIN
            // is set from there too (it needs the passphrase wallet's keys).
            if (a == WA_PP_CLOSE && variant == 0) continue;
            if (a == WA_PIN && (variant == 0 || keys->view_only)) continue;
            if (a == WA_KI_CLEAR && keys->view_only) continue;
            if (a == WA_CHECK_SEED && !has_seed) continue;
            if (a == WA_BALANCE && !balance_on) continue;
            avail[a] = true;
            in_group[group_of[a]]++;
        }
        // Menu position -> action; WA_COUNT + g opens group g.
        const char* items[WA_COUNT];
        const char* icons[WA_COUNT];
        bool        danger[WA_COUNT];
        int         action[WA_COUNT];
        int         shown = 0;
        bool        group_row[WG_COUNT];
        memset(group_row, 0, sizeof(group_row));
        for (int a = 0; a < WA_COUNT; a++) {
            const int g = group_of[a];
            if (!avail[a]) continue;
            if (group != WG_TOP) {
                if (g != group) continue;
            } else if (g != WG_TOP && in_group[g] > 1) {
                if (group_row[g]) continue;
                group_row[g] = true;
                items[shown]  = group_items[g];
                icons[shown]  = group_icons[g];
                danger[shown] = false;
                action[shown] = WA_COUNT + g;
                shown++;
                continue;
            }
            items[shown]  = all_items[a];
            icons[shown]  = all_icons[a];
            danger[shown] = (a == WA_DELETE);
            action[shown] = a;
            shown++;
        }
        // The passphrase mark only inside a passphrase session.
        char sub[192];
        snprintf(sub, sizeof(sub), "%s%s%s%s%s%s",
                 variant ? TX(XSTR_WL_VARIANT_PP) : "",
                 keys->view_only ? (variant ? " / view-only" : "view-only") : "",
                 (variant || keys->view_only) ? "\n" : "",
                 mw_link_is_up() ? TX(XSTR_WL_READY) : TX(XSTR_WL_NO_LINK),
                 mw_ki_cache_ram_only() ? "\n" : "",
                 mw_ki_cache_ram_only() ? TX(XSTR_WL_RAM_MODE) : "");

        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = group != WG_TOP ? group_items[group] : s_open.name;
        m.subtitle = group != WG_TOP ? s_open.name : sub;
        m.items = items;
        m.icons = icons;
        m.danger = danger;
        m.count = shown;
        m.initial = focus_in[group != WG_TOP];
        m.back = true;
        // 2026-11: a passphrase session stays remembered until the device
        // locks: Back only goes to the list, "Close Wallet" forgets it.
        m.back_label = (variant || group != WG_TOP) ? T(STR_BACK) : TX(XSTR_WL_CLOSE);
        m.wake = true;
        m.wake_seq = seq;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        if (r == MW_MENU_WAKE) continue;
        if (r == MW_MENU_BACK && group != WG_TOP && !lock_requested()) {
            group = WG_TOP;
            continue;
        }
        if (r == MW_MENU_BACK) {
            // 2026-11: key images that only RAM holds go with the close.
            if (mw_ki_cache_ram_only() && mw_ki_cache_dirty() && !lock_requested() &&
                !mw_ui_confirm(TX(XSTR_KI_RAM_TITLE), TX(XSTR_KI_RAM_CLOSE_ASK),
                               TX(XSTR_WL_CLOSE), T(STR_CANCEL)))
                continue;
            break;
        }
        if (r < 0 || r >= shown) continue;
        focus_in[group != WG_TOP] = r;
        if (action[r] >= WA_COUNT) {
            group = action[r] - WA_COUNT;
            focus_in[1] = 0;
            continue;
        }
        mw_hal_crumb_clear();           // 0.3.78: past the "Bluetooth is off" mark
        switch (action[r]) {
        case WA_ADDR:    show_address(keys); break;
        case WA_VK:      show_view_key(keys); break;
        case WA_PC_QR:   show_pc_qr(keys, s_open.name, birth_for_pc()); break;
        case WA_BIRTH:   birth_menu(); break;
        case WA_KI_CLEAR: ki_clear(); break;
        case WA_SD:      sd_files_menu(keys); break;
        case WA_QR:      qr_exchange(keys); break;
        case WA_AUDIO:   audio_exchange(keys); break;
        case WA_BLE:     ble_exchange(keys); break;
        case WA_SD_VK:   sd_export_view_key(keys); break;
        case WA_OPEN_PP: {
            mw_account_keys_t pk;
            memset(&pk, 0, sizeof(pk));
            if (open_wallet_pp(id, &pk)) {
                *keys = pk;
                reopen_pp = true;
            }
            mw_memzero(&pk, sizeof(pk));
            break;
        }
        case WA_PIN:     pin_menu(id, keys); break;
        case WA_SPACE:   mw_flow_free_space(); break;
        case WA_PP_CLOSE:
            // Forgets the passphrase; the wallet without it opens.
            mw_wallet_pp_ram_forget(id);
            MW_LOGI("wallet", "passphrase session closed: back to the wallet without it");
            reopen_base = true;
            break;
        case WA_RENAME:  rename_wallet(id); break;
        case WA_PP_HINT: edit_pp_hint(id); break;
        case WA_BALANCE: wallet_balance(id); break;
        case WA_NETWORK: change_network(id); break;
        case WA_CHECK_SEED: check_seed(id); break;
        case WA_DELETE:
            if (delete_wallet(id)) goto closed;
            break;
        default: break;
        }
        if (reopen_pp || reopen_base) break;
    }
    // 0.3.35: locked before the PC took the signed set over USB: it never
    // left the device, so its transactions are "not sent" (like the user's
    // own cancel in the pending list) and the inputs are back.
    if (lock_requested() && s_usb_signed.armed &&
        mw_link_outbox_take_back(MW_FILE_KIND_SIGNED_TX)) {
        uint32_t k = 0;
        for (uint32_t i = 0; i < s_usb_signed.n; ++i)
            k += mw_ki_cache_pending_cancel(s_usb_signed.first_seq + i);
        MW_LOGI("file", "locked before the PC took the signed set: %u input(s) back",
                (unsigned)k);
    }
    s_usb_signed.armed = false;
    if (mw_ki_cache_dirty()) {
        const mw_err_t se = ki_save_bar(s_open.name);     // 0.3.48: a moving bar
        mw_ui_progress_close();
        // 2026-11: the RAM-only key images are gone now, whatever the error;
        // at a lock the message waits for the next open.
        if (se != MW_OK) {
            (void)mw_ki_cache_ram_notice_take();
            if (lock_requested()) s_ki_lost_at_lock = true;
            else mw_ui_message(TX(XSTR_KI_RAM_TITLE), TX(XSTR_KI_RAM_CLOSE));
        }
    }
closed:
    mw_ki_cache_close();
    memset(&s_open, 0, sizeof(s_open));
    link_state(lock_requested() ? MW_LINK_STATE_LOCKED : MW_LINK_STATE_MENU);
    MW_LOGI("wallet", "wallet closed");
    if (lock_requested()) return WH_CLOSED;
    return reopen_pp ? WH_PP : reopen_base ? WH_BASE : WH_CLOSED;
}

// Opens a wallet: always the wallet without a passphrase (0.3.5) - nothing
// is asked and nothing shows whether the record has a passphrase wallet.
static bool open_wallet(uint32_t id, mw_account_keys_t* keys, uint8_t* variant) {
    bool verified = false;
    const mw_err_t e = mw_wallet_open(id, "", keys, &verified);
    if (e != MW_OK) {
        ui_err(e);
        return false;
    }
    *variant = 0;
    // 2026-11: a passphrase wallet opened since the last lock opens again.
    mw_account_keys_t pk;
    if (mw_wallet_pp_ram_get(id, &pk)) {
        *keys = pk;
        *variant = 1;
        MW_LOGI("wallet", "passphrase wallet remembered until the lock: opened");
    }
    mw_memzero(&pk, sizeof(pk));
    return true;
}

// "Open passphrase" (0.3.5): the same screen, the same work (~1 s and more,
// MW_PP_KDF_ROUNDS) and the same "wrong passphrase" for every wallet; only
// the right passphrase of a wallet that has one opens its passphrase wallet.
static bool open_wallet_pp(uint32_t id, mw_account_keys_t* keys) {
    // 2026-11: remembered until the device locks: no question.
    if (mw_wallet_pp_ram_get(id, keys)) {
        MW_LOGI("wallet", "passphrase wallet opened from RAM (remembered until the lock)");
        return true;
    }
    const wallet_entry_t* w = mw_wallet_get(id);
    char name[WALLET_NAME_LEN];
    char pass[MW_PASSPHRASE_MAX];
    snprintf(name, sizeof(name), "%s", w ? w->name : "");
    memset(pass, 0, sizeof(pass));
    {
        char hint[MW_PP_HINT_LEN];
        if (mw_wallet_pp_hint(id, hint, sizeof(hint)) != MW_OK) hint[0] = 0;
        if (hint[0]) {
            char msg[MW_PP_HINT_LEN + 96];
            snprintf(msg, sizeof(msg), TX(XSTR_PP_HINT_SHOW), hint);
            mw_ui_message(name, msg);                 // stays until tapped
            mw_memzero(msg, sizeof(msg));
        }
        mw_memzero(hint, sizeof(hint));
    }
    if (mw_screen_passphrase_open_run(name, pass, sizeof(pass)) != MW_OK) {
        mw_memzero(pass, sizeof(pass));
        return false;
    }
    // 2026-11-28 (owner): one entry - the PIN when it is the PIN, otherwise
    // the passphrase (mw_wallet_open_pp_or_pin).
    slow_progress_t sp;
    slow_progress_begin_pp(&sp, TX(XSTR_WALLET_UNLOCK));
    const bool pin_shaped = mw_pin_valid(pass);
    uint8_t left = MW_PIN_TRIES;
    bool by_pin = false;
    const mw_err_t e = mw_wallet_open_pp_or_pin(id, pass, keys, &left, &by_pin);
    slow_progress_end();
    mw_memzero(pass, sizeof(pass));
    mw_session_wipe_input();
    if (e == MW_ERR_DECRYPT) {
        if (!pin_shaped) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PP_WRONG));
        } else if (left == 0) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PIN_ERASED));
        } else {
            char msg[96];
            snprintf(msg, sizeof(msg), TX(XSTR_PIN_WRONG), (unsigned)left);
            mw_ui_message(T(STR_ERR_GENERIC), msg);
        }
        return false;
    }
    if (e == MW_OK && by_pin) MW_LOGI("wallet", "passphrase wallet opened with the PIN");
    if (e != MW_OK) {
        ui_err(e);
        return false;
    }
    // 2026-11: remembered until the device locks ("Close Wallet" forgets it).
    (void)mw_wallet_pp_ram_set(id, keys);
    return true;
}

// 2026-11-28: the PIN of the passphrase wallet open now (`keys`).
static void pin_menu(uint32_t id, const mw_account_keys_t* keys) {
    mw_ui_message(TX(XSTR_WL_PIN), TX(XSTR_PIN_INFO));
    const char* items[2] = { TX(XSTR_PIN_SET_NEW), TX(XSTR_PIN_FORGET) };
    const int r = mw_ui_choose(TX(XSTR_WL_PIN), items, 2, 0);
    if (r == 1) {
        if (!mw_ui_confirm(TX(XSTR_WL_PIN), TX(XSTR_PIN_FORGET_ASK), TX(XSTR_PIN_FORGET),
                           T(STR_CANCEL)))
            return;
        const mw_err_t e = mw_wallet_pin_forget(id);
        if (e == MW_OK) mw_ui_message_timeout(TX(XSTR_WL_PIN), TX(XSTR_PIN_FORGOTTEN), 1500);
        else            ui_err(e);
        return;
    }
    if (r != 0) return;
    // 2026-11-29 (owner): a PIN weakens the protection - said every time.
    if (!mw_ui_confirm(TX(XSTR_WL_PIN), TX(XSTR_PIN_WEAK), TX(XSTR_PIN_WEAK_OK), T(STR_CANCEL)))
        return;
    char pin[MW_PIN_MAX + 1], again[MW_PIN_MAX + 1];
    for (;;) {
        memset(pin, 0, sizeof(pin));
        memset(again, 0, sizeof(again));
        if (mw_screen_pin_run(TX(XSTR_WL_PIN), TX(XSTR_PIN_NEW), pin, sizeof(pin), true) != MW_OK)
            break;
        if (!mw_pin_valid(pin)) {
            mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_PIN_RULES));
            continue;
        }
        // 0.3.10: an empty repeat is never a real answer: ask again.
        mw_err_t re = MW_OK;
        do {
            memset(again, 0, sizeof(again));
            re = mw_screen_pin_run(TX(XSTR_WL_PIN), TX(XSTR_PIN_REPEAT), again, sizeof(again),
                                   true);
        } while (re == MW_OK && !again[0] && !mw_ui_lock_requested());
        if (re != MW_OK || !again[0]) break;
        if (strcmp(pin, again) != 0) {
            char msg[160];
            snprintf(msg, sizeof(msg), TX(XSTR_PIN_MISMATCH), (unsigned)strlen(pin),
                     (unsigned)strlen(again));
            mw_ui_message(T(STR_ERR_GENERIC), msg);
            continue;
        }
        slow_progress_t sp;
        slow_progress_begin_pp(&sp, TX(XSTR_SAVING));
        const mw_err_t e = mw_wallet_pin_set(id, pin, keys);
        slow_progress_end();
        if (e == MW_OK) mw_ui_message(TX(XSTR_WL_PIN), TX(XSTR_PIN_SET_DONE));
        else            ui_err(e);
        break;
    }
    mw_memzero(pin, sizeof(pin));
    mw_memzero(again, sizeof(again));
}

// 2026-11-28: free space in the account's slot (KB and key images) and on
// the whole storage. From the wallet menu the open wallet's key images count
// as RAM holds them; from the settings only what the container holds.
void mw_flow_free_space(void) {
    mw_ki_room_t r;
    size_t total = 0;
    const mw_err_t e = mw_ki_store_room(&r);
    if (e != MW_OK) { ui_err(e); return; }
    if (mw_fstore_total_bytes(&total) != MW_OK) total = 0;
    MW_PSRAM_STATIC(char, body, [800]);
    char line[256];
    size_t n = 0;
    auto put = [&](const char* s) {
        const size_t l = strlen(s);
        if (n + l < sizeof(body)) { memcpy(body + n, s, l); n += l; body[n] = 0; }
    };
    body[0] = 0;
    snprintf(line, sizeof(line), TX(XSTR_SPACE_SLOT), (unsigned)((r.container + 1023) / 1024),
             (unsigned)r.stored);
    put(line);
    if (r.stored_open) {
        snprintf(line, sizeof(line), TX(XSTR_SPACE_OPEN), (unsigned)r.stored_open);
        put(line);
    }
    if (!r.opened) put(TX(XSTR_SPACE_UNREAD));
    if (r.full) {
        put(TX(XSTR_SPACE_SLOT_FULL));
    } else {
        const size_t free_slot = r.limit > r.need ? r.limit - r.need : 0;
        snprintf(line, sizeof(line), TX(XSTR_SPACE_SLOT_FREE), (unsigned)(free_slot / 1024),
                 (unsigned)r.more);
        put(line);
        if (r.by_ram) put(TX(XSTR_SPACE_BY_RAM));
    }
    const size_t used = total > r.store_free ? total - r.store_free : 0;
    snprintf(line, sizeof(line), TX(XSTR_SPACE_DISK), (unsigned)(total / 1024),
             (unsigned)((used + 1023) / 1024), (unsigned)(r.store_free / 1024),
             (unsigned)(r.reserve / 1024));
    put(line);
    // 0.3.83: the storage is only a part of the chip (owner: "Почему total
    // flash 8мб на 16мб плате").
    mw_flash_info_t fi;
    mw_flash_info(&fi);
    if (fi.board_bytes) {
        snprintf(line, sizeof(line), TX(XSTR_SPACE_CHIP), (unsigned)(fi.board_bytes / 1024));
        put(line);
    }
    mw_ui_text_view(TX(XSTR_FREE_SPACE), body);
}

// ===========================================================================
//  Wallet list
// ===========================================================================
static void wallets_menu(void) {
    int focus = 0;
    for (;;) {
        if (lock_requested()) return;
        // Off the crypto task stack: up to 64 wallets (the short lists
        // static). 0.3.45: the directory copy (passphrase hints, the sealed
        // PIN/passphrase records) in internal RAM only (secure_mem.h).
        static uint32_t ids[MAX_WALLETS];
        MW_PSRAM_STATIC(char, labels, [MAX_WALLETS][WALLET_NAME_LEN + 8]);
        static const char* items[MAX_WALLETS + 2];
        static const char* icons[MAX_WALLETS + 2];
        int n = 0;

        // 0.3.48: not keys (names, hints, sealed records) - PSRAM, wiped.
        wallet_store_t* store = (wallet_store_t*)big_alloc(sizeof(wallet_store_t));
        if (store && mw_wallet_store_load(store) == MW_OK) {
            for (uint32_t i = 0; i < store->count && n < MAX_WALLETS; i++) {
                const wallet_entry_t* w = &store->wallets[i];
                if (w->is_hidden) continue;
                snprintf(labels[n], sizeof(labels[n]), "%s", w->name);
                ids[n] = w->id;
                items[n] = labels[n];
                icons[n] = LV_SYMBOL_DIRECTORY;
                n++;
            }
        }
        big_free(store, sizeof(wallet_store_t));
        const int n_wallets = n;
        items[n] = T(STR_WALLET_CREATE); icons[n] = LV_SYMBOL_PLUS;     n++;
        items[n] = T(STR_WALLET_IMPORT); icons[n] = LV_SYMBOL_DOWNLOAD; n++;

        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = T(STR_MAIN_WALLETS);
        m.subtitle = n_wallets ? NULL : TX(XSTR_WALLET_EMPTY);
        m.items = items;
        m.icons = icons;
        m.count = n;
        m.initial = focus;
        m.back = true;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        // The names stay in RAM no longer than the list is on screen.
        mw_memzero(labels, sizeof(labels));
        if (r < 0) return;
        focus = r;

        if (r < n_wallets) {
            mw_account_keys_t keys;
            uint8_t variant = 0;
            memset(&keys, 0, sizeof(keys));
            if (open_wallet(ids[r], &keys, &variant)) {
                mw_wallet_set_active(ids[r]);
                // "Open passphrase" closes the session and opens the
                // passphrase wallet of the same record.
                for (;;) {
                    const int wh = wallet_home(ids[r], &keys, variant);
                    if (wh == WH_PP) { variant = 1; continue; }
                    if (wh != WH_BASE) break;
                    // 2026-11: "Close Wallet" of a passphrase session.
                    bool verified = false;
                    const mw_err_t oe = mw_wallet_open(ids[r], "", &keys, &verified);
                    if (oe != MW_OK) { ui_err(oe); break; }
                    variant = 0;
                }
                // 0.3.6: back on the wallet just closed (the menu clamps
                // the row when it was deleted).
            }
            mw_memzero(&keys, sizeof(keys));
        } else if (r == n_wallets) {
            (void)flow_create_wallet();
        } else {
            (void)flow_import_wallet();
        }
    }
}

// ===========================================================================
//  Links & apps (0.3.85, owner): the web wallet, the site and GitHub as a code
//  and as text; the browser extension to an SD card, on boards that can hold it
// ===========================================================================
#define MW_URL_WALLET "https://decolorized.github.io/ColdPunk/"   // index.html in the root opens the wallet
#define MW_URL_SITE   "https://monerocoldwallet.diy"
#define MW_URL_GITHUB "https://github.com/decolorized/ColdPunk"

static void links_menu(void) {
    int focus = 0;
    while (!lock_requested()) {
        const char* items[4] = { TX(XSTR_LINK_WALLET), TX(XSTR_LINK_SITE), "GitHub", TX(XSTR_MAIN_EXT) };
        const char* const icons[4] = { LV_SYMBOL_EYE_OPEN, LV_SYMBOL_HOME, LV_SYMBOL_FILE, LV_SYMBOL_SD_CARD };
        static const char* const urls[3] = { MW_URL_WALLET, MW_URL_SITE, MW_URL_GITHUB };
        const bool ext = mw_hal_caps()->has_sd && mw_ext_known() && (mw_ext_embedded() || mw_ext_can_store());
        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = TX(XSTR_LINKS_TITLE);
        m.subtitle = mw_metrics()->h < 240 ? NULL : TX(XSTR_LINKS_SUB);   // low screens: room for the rows
        m.items = items;
        m.icons = icons;
        m.count = ext ? 4 : 3;
        m.initial = focus;
        m.back = true;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        if (r < 0) return;
        focus = r;
        if (r < 3) mw_screen_qr_link_run(items[r], urls[r]);
        else       mw_settings_ext_write();
    }
}

// ===========================================================================
//  Main menu (task 3 item 1): Wallets, Settings, Links & apps, Lock
// ===========================================================================
static void main_menu(void) {
    int focus = 0;
    for (;;) {
        if (lock_requested()) return;
        enum { M_WALLETS, M_SETTINGS, M_LINKS, M_LOCK };
        const char* items[4];
        const char* icons[4];
        int act[4];
        int n = 0;
        items[n] = T(STR_MAIN_WALLETS);  icons[n] = LV_SYMBOL_LIST;     act[n++] = M_WALLETS;
        items[n] = T(STR_MAIN_SETTINGS); icons[n] = LV_SYMBOL_SETTINGS; act[n++] = M_SETTINGS;
        items[n] = TX(XSTR_LINKS_TITLE); icons[n] = LV_SYMBOL_GPS;      act[n++] = M_LINKS;
        items[n] = TX(XSTR_MAIN_LOCK);   icons[n] = LV_SYMBOL_POWER;    act[n++] = M_LOCK;
        // The account's name under the title (only this account's own).
        static char account[MW_ACCOUNT_NAME_LEN];
        if (mw_wallet_store_account_name(account, sizeof(account)) != MW_OK) account[0] = 0;
        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = TX(XSTR_APP_NAME);
        m.subtitle = account[0] ? account : NULL;
        m.items = items;
        m.icons = icons;
        m.count = n;
        m.initial = focus;
        m.back = false;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        if (r < 0) {
            if (lock_requested()) return;
            continue;
        }
        focus = r;
        static const char* const names[] = { "wallets", "settings", "links", "lock" };
        MW_LOGI("menu", "main menu: %s", names[act[r]]);
        if (act[r] == M_WALLETS)       wallets_menu();
        else if (act[r] == M_SETTINGS) mw_screen_settings_run();
        else if (act[r] == M_LINKS)    links_menu();
        else                           return;
    }
}

// ===========================================================================
//  Recovery mode (0.3.19, tools/docs/rollback_once.md): this firmware was
//  started once from the other slot (Settings -> Firmware check, or BOOT
//  held for a minute while locked). After the password only this menu: no
//  wallet files are read and nothing in the storage changes.
// ===========================================================================
static void recovery_menu(void) {
    int focus = 0;
    for (;;) {
        if (lock_requested()) return;
        enum { R_CHECK, R_SD, R_BACKUP, R_BACK, R_KEEP, R_LEAVE, R_LOCK };
        char back_ver[16];
        const bool way_back = mw_fw_recovery_way_back(back_ver);
        static char sub[200], back_item[64];
        snprintf(sub, sizeof(sub), TX(XSTR_RCV_SUB), mw_fw_self_info()->version);
        const char* items[7];
        const char* icons[7];
        int act[7], n = 0;
        items[n] = TX(XSTR_FW_CHECK);  icons[n] = LV_SYMBOL_OK;       act[n++] = R_CHECK;
        items[n] = TX(XSTR_FWU_TITLE); icons[n] = LV_SYMBOL_DOWNLOAD; act[n++] = R_SD;
        if (mw_hal_caps()->has_sd) {                                   // 0.3.27
            items[n] = TX(XSTR_BK_TITLE); icons[n] = LV_SYMBOL_SD_CARD; act[n++] = R_BACKUP;
        }
        if (way_back) {
            snprintf(back_item, sizeof(back_item), TX(XSTR_RCV_BACK), back_ver);
            items[n] = back_item;         icons[n] = LV_SYMBOL_REFRESH; act[n++] = R_BACK;
            items[n] = TX(XSTR_RCV_KEEP); icons[n] = LV_SYMBOL_SAVE;    act[n++] = R_KEEP;
        } else {
            items[n] = TX(XSTR_RCV_LEAVE); icons[n] = LV_SYMBOL_REFRESH; act[n++] = R_LEAVE;
        }
        items[n] = TX(XSTR_MAIN_LOCK); icons[n] = LV_SYMBOL_POWER; act[n++] = R_LOCK;
        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = TX(XSTR_RCV_TITLE);
        m.subtitle = sub;
        m.items = items;
        m.icons = icons;
        m.count = n;
        m.initial = focus < n ? focus : 0;
        m.back = false;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        if (r < 0) {
            if (lock_requested()) return;
            continue;
        }
        focus = r;
        switch (act[r]) {
        case R_CHECK: mw_settings_firmware_check(true); break;
        case R_SD:    mw_settings_fw_sd_update();       break;
        case R_BACKUP: mw_settings_backup();            break;
        case R_BACK:
        case R_LEAVE:
            // On trial: the bootloader gives this slot up and starts the
            // firmware that started it. One slot: a normal start.
            MW_LOGE("shell", "recovery: restart (%s)", act[r] == R_BACK ? "back" : "leave");
            mw_ui_message_timeout(TX(XSTR_RCV_TITLE), TX(XSTR_RCV_RESTARTING), 1200);
            mw_reboot();
            break;
        case R_KEEP: {
            char q[600];
            snprintf(q, sizeof(q), TX(XSTR_RCV_KEEP_Q), mw_fw_self_info()->version, back_ver);
            if (!mw_ui_confirm(TX(XSTR_RCV_TITLE), q, TX(XSTR_RCV_KEEP), T(STR_CANCEL))) break;
            const mw_err_t e = mw_fw_recovery_keep();
            if (e != MW_OK) { ui_err(e); break; }
            mw_ui_message_timeout(TX(XSTR_RCV_TITLE), TX(XSTR_RCV_RESTARTING), 1200);
            mw_reboot();
            break;
        }
        default: return;                          // lock
        }
    }
}

// Recovery mode while the password cannot be checked: its record is damaged,
// lost, written by a newer firmware (MW_AUTH_CORRUPT), or there is none
// (MW_AUTH_NONE). Only what needs no password: restoring a copy of THIS
// device (bound to it by the eFuse key), leaving recovery, and what the
// password screen offers anyway in that state (a first password, or the
// factory reset). true: a first password was set, go on to recovery_menu().
static bool rescue_menu(void) {
    int focus = 0;
    MW_LOGE("shell", "recovery: password cannot be checked (state %d)",
            (int)mw_device_auth_state());
    mw_fw_rescue_arm(false);
    mw_ui_autolock_arm(true);
    for (;;) {
        if (lock_requested()) return false;
        const mw_device_auth_state_t st = mw_device_auth_state();
        if (st == MW_AUTH_SET) return false;            // back to the password
        enum { X_BACKUP, X_WHY, X_AUTH, X_LEAVE, X_LOCK };
        const char* items[5];
        const char* icons[5];
        int act[5], n = 0;
        if (mw_hal_caps()->has_sd) {
            items[n] = TX(XSTR_BK_TITLE); icons[n] = LV_SYMBOL_SD_CARD; act[n++] = X_BACKUP;
        }
        items[n] = TX(XSTR_RCV_NOPW_WHY); icons[n] = LV_SYMBOL_LIST; act[n++] = X_WHY;
        items[n] = st == MW_AUTH_NONE ? TX(XSTR_RCV_SETPW) : T(STR_SETTINGS_RESET);
        icons[n] = st == MW_AUTH_NONE ? LV_SYMBOL_EDIT : LV_SYMBOL_TRASH; act[n++] = X_AUTH;
        items[n] = TX(XSTR_RCV_LEAVE); icons[n] = LV_SYMBOL_REFRESH; act[n++] = X_LEAVE;
        items[n] = TX(XSTR_MAIN_LOCK); icons[n] = LV_SYMBOL_POWER;   act[n++] = X_LOCK;
        mw_menu_t m;
        memset(&m, 0, sizeof(m));
        m.title = TX(XSTR_RCV_TITLE);
        m.subtitle = TX(XSTR_RCV_NOPW_SUB);
        m.items = items;
        m.icons = icons;
        m.count = n;
        m.initial = focus < n ? focus : 0;
        m.back = false;
        m.with_status = true;
        const int r = mw_ui_menu_run(&m);
        if (r < 0) {
            if (lock_requested()) return false;
            continue;
        }
        focus = r;
        switch (act[r]) {
        case X_BACKUP: mw_settings_backup_rescue(); break;
        case X_WHY:    mw_ui_message(TX(XSTR_RCV_TITLE), TX(XSTR_RCV_NOPW_INFO)); break;
        case X_AUTH:
            // The password screen as it is outside: a first password
            // (nothing to protect yet) or the factory reset offer.
            if (device_auth()) return true;
            break;
        case X_LEAVE:
            MW_LOGE("shell", "recovery (no password check): restart");
            mw_ui_message_timeout(TX(XSTR_RCV_TITLE), TX(XSTR_RCV_RESTARTING), 1200);
            mw_reboot();
            break;
        case X_LOCK:
        default:
            return false;
        }
    }
}

// ===========================================================================
//  USB link glue
// ===========================================================================
// PUT auto: files are recognised by their content (task 3 item 6).
static int classify_file(const uint8_t* data, size_t len, char* why, size_t cap) {
    static char dummy[8];
    if (!why || cap == 0) { why = dummy; cap = sizeof(dummy); }
    const mw_file_format_t f = mw_file_detect(data, len);
    switch (f) {
    case MW_FMT_OUTPUTS:     return MW_FILE_KIND_OUTPUTS;
    case MW_FMT_UNSIGNED_TX: return MW_FILE_KIND_UNSIGNED_TX;
    case MW_FMT_KEYIMAGES:
        snprintf(why, cap, "this is a key image export (made by the device): import it in Feather");
        return -1;
    case MW_FMT_SIGNED_TX:
        snprintf(why, cap, "this is a signed transaction (made by the device): load it in Feather");
        return -1;
    case MW_FMT_MULTISIG:
        snprintf(why, cap, "multisig transaction sets are not supported");
        return -1;
    case MW_FMT_UNSUPPORTED_VERSION:
        snprintf(why, cap, "unsupported version of a Monero file - update the wallet software");
        return -1;
    default:
        snprintf(why, cap, "not a Monero outputs export or unsigned transaction file");
        return -1;
    }
}

static void link_event(void* ctx) {
    MW_UNUSED(ctx);
    mw_ui_wake();
}

extern "C" void mw_shell_link_install(void) {
    mw_link_set_classifier(classify_file);
    mw_link_set_event_hook(link_event, NULL);
    link_state(MW_LINK_STATE_LOCKED);
}

// ===========================================================================
//  The shell
// ===========================================================================
static void* ops_alloc(size_t n)         { return big_alloc(n); }
static void  ops_free(void* p, size_t n) { big_free(p, n); }

extern "C" mw_err_t mw_usb_link_init(void);
extern "C" bool     mw_usb_link_running(void);
extern "C" void     mw_usb_link_bus(bool on);
static void lock_device(void) {
    mw_ui_autolock_arm(false);
    mw_ki_cache_close();
    memset(&s_open, 0, sizeof(s_open));
    mw_session_lock();
    mw_device_auth_forget();
    for (int k = 0; k < MW_FILE_KIND_COUNT; ++k) {
        mw_link_inbox_clear((mw_file_kind_id_t)k);
        mw_link_outbox_clear((mw_file_kind_id_t)k);
    }
    link_state(MW_LINK_STATE_LOCKED);
    MW_LOGI("shell", "device locked");
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
    // 0.3.6: off the USB bus while locked. A moment first, so the program on
    // the PC still gets the "locked" state.
    mw_delay_ms(150);
    mw_usb_link_bus(false);
#endif
}

// USB comes up only after a correct device password (user request: no USB
// link while the device is locked). Started at the first unlock; a lock
// takes the device off the bus (lock_device) and the next unlock puts it back.
static void ensure_usb_link(void) {
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)
    if (mw_usb_link_running()) {
        mw_usb_link_bus(true);
        return;
    }
    const mw_err_t e = mw_usb_link_init();
    MW_LOGI("shell", "usb link started after unlock -> %s", mw_err_str(e));
#endif
}

// The very first step after the game, before the device password: the device
// does not work without its eFuse key (nothing is sealed without it). The key
// goes into the highest free key block; declining returns to the game.
static bool efuse_gate(void) {
    if (mw_secure_key_status() == MW_OK) return true;
    // mw_screen_efuse_provision_run() refuses with a faulty RNG and says why.
    MW_LOGI("boot", "no eFuse key: offering to provision it");
    if (mw_secure_key_target_block() >= 0)
        mw_ui_message(TX(XSTR_EFUSE_PROVISION), TX(XSTR_EFUSE_FIRST));
    return mw_screen_efuse_provision_run();
}

// Progress of the one-off storage conversion (FAT -> LittleFS, v0.3).
static void fs_progress(int permille) {
    mw_ui_progress(TX(XSTR_FS_CONVERT), permille, TX(XSTR_FS_CONVERT_NOTE));
}

// Firmware before 0.3 left the storage as FAT: the slots beyond the current
// count go first (less to copy), the files are read into PSRAM and checked,
// and after the user's confirmation the partition becomes LittleFS.
static void convert_storage(void) {
    MW_LOGI("boot", "converting the storage to LittleFS");
    fs_progress(0);
    (void)mw_wallet_store_decoys_ensure();
    mw_fstore_mig_info_t info;
    mw_err_t e = mw_fstore_migrate_prepare(&info);
    mw_ui_progress_close();
    char msg[256];
    if (e != MW_OK) {
        MW_LOGE("boot", "storage conversion not possible: %s", mw_err_str(e));
        snprintf(msg, sizeof(msg), TX(XSTR_FS_CONVERT_FAIL), mw_err_str(e),
                 (unsigned)info.files, (unsigned)((info.bytes + 1023u) / 1024u));
        mw_ui_message(T(STR_ERR_GENERIC), msg);
        return;
    }
    snprintf(msg, sizeof(msg), TX(XSTR_FS_CONVERT_Q), (unsigned)info.files,
             (unsigned)((info.bytes + 1023u) / 1024u));
    if (!mw_ui_confirm_code(TX(XSTR_FS_CONVERT), msg)) {
        mw_fstore_migrate_abort();
        mw_ui_message(TX(XSTR_FS_CONVERT), TX(XSTR_FS_LATER));
        return;
    }
    fs_progress(450);
    e = mw_fstore_migrate_commit();
    mw_ui_progress_close();
    if (e != MW_OK) {
        MW_LOGE("boot", "storage conversion failed after the erase: %s", mw_err_str(e));
        mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_FS_LOST));
    }
}

// Layout names as the build scripts take them ("16", "8ab", ...) and the
// board's size: "build.bat release 8ab".
extern "C" void mw_shell_flash_check(void) {
#ifndef MW_FLASH_ALLOW_SMALLER
#define MW_FLASH_ALLOW_SMALLER 0
#endif
    mw_flash_info_t fi;
    mw_flash_info(&fi);
    if (fi.header_small) {
        // 2026-11-28: built in the Arduino IDE with a smaller Tools > Flash
        // Size than the layout needs (8 MB under the 16 MB table): ESP-IDF
        // sees only that much flash. Stopped before the storage is touched.
        MW_LOGE("boot", "image header says %u MB flash, the layout needs %u MB: "
                "Tools > Flash Size is wrong; stopped, nothing touched",
                (unsigned)(fi.header_bytes >> 20), (unsigned)fi.built_mb);
        char msg[400];
        snprintf(msg, sizeof(msg), TX(XSTR_FLASH_HDR), (unsigned)fi.built_mb,
                 (unsigned)(fi.header_bytes >> 20), (unsigned)fi.built_mb);
        mw_ui_message(TX(XSTR_FLASH_SMALLER_TITLE), msg);
        for (;;) {                           // until it is flashed again
            mw_ui_tick();
            mw_delay_ms(50);
        }
    }
    if (!fi.smaller_build || MW_FLASH_ALLOW_SMALLER) return;
    const unsigned board_mb = (unsigned)(fi.board_bytes >> 20);
    MW_LOGE("boot", "firmware for %u MB on a %u MB board: stopped, nothing touched",
            (unsigned)fi.built_mb, board_mb);
    char msg[400];
    snprintf(msg, sizeof(msg), TX(XSTR_FLASH_SMALLER), (unsigned)fi.built_mb, board_mb,
             board_mb >= 16 ? "16" : board_mb >= 8 ? "8ab" : "4ab");
    mw_ui_message(TX(XSTR_FLASH_SMALLER_TITLE), msg);
    for (;;) {                               // until the right firmware is flashed
        mw_ui_tick();
        mw_delay_ms(50);
    }
}

extern "C" void mw_shell_run(void) {
    // 0.3.19: started once in recovery mode (rollback_once.md)? Then the
    // account opens with its key only and no storage conversion runs.
    const bool recovery = mw_fw_recovery();
    if (recovery) mw_device_auth_minimal(true);
    const mw_ops_alloc_t a = { ops_alloc, ops_free };
    mw_ops_set_allocator(&a);
    mw_fstore_set_progress(fs_progress);
    (void)mw_fstore_init();                   // may finish an interrupted conversion
    // A factory reset or wipe cut short by a power loss: finished first.
    if (mw_store_blob_exists(WIPE_MARK) == 1) mw_shell_wipe_device();
    if (mw_store_blob_exists(QWIPE_MARK) == 1) mw_shell_wipe_device_quiet();
    if (s_fault_note == FAULT_MAGIC) {        // after a masked wipe (0.3.22)
        s_fault_note = 0;
        fault_show();
    }
    // The wipe after MW_PW_WIPE_AT wrong passwords; also finishes one a
    // power cut interrupted.
    // 0.3.22: both erase masked as a storage fault (owner's rule).
    mw_device_auth_set_wipe_hook(mw_shell_wipe_device_quiet);
    mw_device_auth_set_duress_hook(mw_shell_wipe_device_quiet);
    mw_device_auth_wipe_check();
    if (mw_fstore_migration_lost()) mw_ui_message(T(STR_ERR_GENERIC), TX(XSTR_FS_LOST));
    if (mw_fstore_adopted()) mw_ui_message(TX(XSTR_FS_ADOPT_TITLE), TX(XSTR_FS_ADOPTED));
    if (mw_fstore_foreign()) {
        char msg[400];
        snprintf(msg, sizeof(msg), TX(XSTR_FS_FOREIGN), mw_fstore_foreign(), mw_fstore_foreign());
        mw_ui_message(TX(XSTR_FS_ADOPT_TITLE), msg);
    }
    if (mw_fstore_on_fat() && !recovery) convert_storage();
    mw_fstore_set_progress(NULL);

    for (;;) {
        link_state(MW_LINK_STATE_LOCKED);
        mw_ui_show(MW_SCREEN_MAIN_MENU);          // neutral background
        // Settings -> Minesweeper: the game as a disguise, left only by the
        // gesture. Off (the default): straight to the password screen.
        // BOOT held for a minute starts the other firmware once (or this
        // one) in recovery mode - only while nobody is logged in.
        mw_fw_rescue_arm(true);
        if (mw_ui_settings()->game) {
            login_wait_mark();                    // 0.3.66
            mw_screen_game_run();
            mw_ui_login_wait(false);
        }
        if (!efuse_gate()) continue;
        // 0.3.27 (owner's ask): in recovery mode a password that cannot be
        // checked (record damaged, lost, from a newer firmware, or none)
        // still lets a copy of this device be restored.
        if (recovery && mw_device_auth_state() != MW_AUTH_SET) {
            if (!rescue_menu()) continue;
        } else if (!device_auth()) {
            continue;
        }
        mw_fw_rescue_arm(false);
        if (recovery) {
            // No USB link, no notes, no firmware confirmation: the recovery
            // menu only (wallet files stay unread).
            mw_ui_autolock_arm(true);
            link_state(MW_LINK_STATE_MENU);
            recovery_menu();
            lock_device();
            continue;
        }
        ensure_usb_link();

        {   // 2026-11-28: a firmware from the SD card stays from the first
            // correct password on; the note of the last update (fw_update.h).
            mw_fw_boot_confirm();
            char from[16], to[16];
            const mw_fw_note_t n = mw_fw_boot_note(from, to);
            if (n != MW_FW_NOTE_NONE) {
                char msg[200];
                if (n == MW_FW_NOTE_UPDATED)
                    snprintf(msg, sizeof(msg), TX(XSTR_FWU_UPDATED), from, to);
                else
                    snprintf(msg, sizeof(msg), TX(XSTR_FWU_ROLLED_BACK), to, from);
                mw_ui_message(TX(XSTR_FWU_TITLE), msg);
            }
        }

        {   // A crash crumb from the previous run (enums only, no secrets).
            uint8_t op = 0, st = 0;
            if (mw_hal_last_crash(&op, &st)) {
                MW_LOGE("boot", "previous run crashed during op %u stage %u, "
                        "crypto stack min free %u B", (unsigned)op, (unsigned)st,
                        (unsigned)mw_hal_last_crash_stack_free());
                char note[400], where[112];
                snprintf(note, sizeof(note), TX(XSTR_LAST_CRASH), (unsigned)op, (unsigned)st);
                // 0.3.78: for a photo; code addresses only.
                mw_hal_last_crash_detail(where, sizeof(where));
                MW_LOGE("boot", "crash: %s", where);
                const size_t nl = strlen(note);
                if (where[0]) snprintf(note + nl, sizeof(note) - nl, "\n[%s]", where);
                mw_ui_message(T(STR_ERR_GENERIC), note);
                mw_hal_last_crash_forget();
            }
        }

        // RNG degraded mode: said at every unlock until the next power-on
        // shows a healthy generator again.
        if (!mw_random_healthy()) {
            mw_ui_message(TX(XSTR_RNG_FAULT_TITLE), TX(XSTR_RNG_FAULT));
        }

        mw_ui_autolock_arm(true);
        mw_settings_ext_staged();                 // 0.3.58: normally nothing to do
        link_state(MW_LINK_STATE_MENU);
        main_menu();
        lock_device();
    }
}
