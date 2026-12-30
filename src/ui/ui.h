// LVGL UI layer (TZ 4). Screens are created lazily and destroyed on exit so a
// 240x320 board never holds more than two screens' worth of objects.
#ifndef MW_UI_H
#define MW_UI_H

#include "../monero/monero_types.h"
#include "../monero/tx.h"
#include "../wallet/secure_storage.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    MW_SCREEN_BOOT = 0,
    MW_SCREEN_MAIN_MENU,
    MW_SCREEN_WALLET_LIST,
    MW_SCREEN_WALLET_CREATE,
    MW_SCREEN_WALLET_IMPORT,
    MW_SCREEN_SEED_DISPLAY,
    MW_SCREEN_SEED_INPUT,
    MW_SCREEN_SEED_VERIFY,
    MW_SCREEN_PASSPHRASE,
    MW_SCREEN_DICE,
    MW_SCREEN_TX_REVIEW,
    MW_SCREEN_KEYIMAGE_SYNC,
    MW_SCREEN_QR_DISPLAY,
    MW_SCREEN_QR_SCAN,
    MW_SCREEN_SETTINGS,
    MW_SCREEN_PROGRESS,
    MW_SCREEN_MESSAGE
} mw_screen_id_t;

// 0.3.11: screen rotation, quarter turns on top of the board's own
// (mw_settings_t::rotation). Applied at once, from any task; the next page
// that opens is laid out for the new frame. False / MW_ERR_NOT_SUPPORTED on
// the monochrome OLEDs.
bool     mw_ui_rotation_supported(void);
mw_err_t mw_ui_set_rotation(uint8_t quarter_turns);

mw_err_t mw_ui_init(void);
void     mw_ui_tick(void);                 // call from the LVGL task loop
void     mw_ui_show(mw_screen_id_t id);
mw_screen_id_t mw_ui_current(void);

// Status bar indicators (TZ 4.2).
void mw_ui_set_status(int battery_percent, bool sd, bool usb);

// Blocking helpers driven from the crypto task via a queue.
bool mw_ui_confirm(const char* title, const char* body,
                   const char* ok, const char* cancel);
void mw_ui_message(const char* title, const char* body);
void mw_ui_progress(const char* title, int permille, const char* detail);

// ---------------- keyboard (TZ 5.4) ----------------------------------------
typedef enum {
    MW_KB_MODE_SEED_LEGACY = 0,   // constrained to the 1626-word list
    MW_KB_MODE_SEED_POLYSEED,     // constrained to the 2048-word list
    MW_KB_MODE_FREE_TEXT,         // passphrase / wallet name
    MW_KB_MODE_SEED_SLIP39        // 0.3.33: constrained to the 1024-word SLIP-39 list
    // BIP-39 phrases use MW_KB_MODE_SEED_POLYSEED: the lists are identical.
} mw_kb_mode_t;

typedef struct {
    mw_kb_mode_t    mode;
    keyboard_type_t type;         // FULL or SCROLL
    const char*     title;
    int             word_index;   // 1-based, for "Слово 5 из 25"
    int             word_total;
    bool            allow_back;   // step back to the previous word
    // TZ 5.8: this word is the one a failed checksum / RS code points at, so
    // the keyboard marks it in the danger colour instead of the plain counter.
    bool            highlight;
    // 0.3.6, free text only: the text the keyboard opens with (back from the
    // "is this the passphrase?" page); NULL = empty.
    const char*     initial;
    // 0.3.9, free text only: label of an extra header key between the
    // caption and [OK] ("123": the large digit pad). Pressing it ends the
    // input like OK does (the text goes to `out`) and sets *alt_hit.
    // NULL = no such key.
    const char*     alt_label;
    bool*           alt_hit;
    // 0.3.24: the alt key takes the caption's place and width (the caption
    // itself is not shown): one wide key that names what it opens, e.g.
    // "ID 7F3A-91C2" on the login.
    bool            alt_wide;
    // 0.3.45, free text only: the name of the field on the typed line
    // ("Password: ab_", "Name: ..."); NULL = the generic "Input".
    const char*     label;
} mw_kb_ctx_t;

// Runs one word / one string of input. Returns MW_OK and fills `out`, or
// MW_ERR_ABORTED when the user cancels.
mw_err_t mw_kb_run(const mw_kb_ctx_t* ctx, char* out, size_t out_cap);

// ---------------- the device shell (flows.cpp, task 3) ---------------------
// The crypto task's whole life: Minesweeper -> device password -> main menu
// (Wallets / Settings / Lock) -> wallet menu, and back to the game on lock or
// autolock. Never returns.
void mw_shell_run(void);
// 2026-11: stops the device when this firmware is built for less flash than
// the board has (flash_layout.h): called in setup() before the settings or
// the storage are touched. Returns when the build fits the board.
void mw_shell_flash_check(void);
// Installs the USB link hooks (file classifier, wake on PC events).
void mw_shell_link_install(void);
// Shows the progress of the device-password KDF on the open progress page
// (flows.cpp); turn it off again after the call.
void mw_flow_auth_progress_on(const char* title);
void mw_flow_auth_progress_off(void);
// The open wallet, for the link's INFO answer. Empty name when none.
void mw_shell_info(char* name, size_t cap, uint8_t* variant, uint8_t* network);

// TZ 5.2: asked at wallet creation / import, with an explicit "no
// passphrase" confirmation and a double entry.
mw_err_t mw_flow_passphrase(char* out, size_t out_cap);
// 2026-11-28: the "Free space" page (account slot and the whole storage),
// from the wallet menu and the settings.
void mw_flow_free_space(void);

// ---------------- LVGL task plumbing (lvgl_port.cpp) ------------------------
// The LVGL task calls mw_ui_task_register() before its first tick; setup()
// calls mw_ui_task_expect() before creating it, so no other task drives LVGL
// in the meantime.
void mw_ui_task_expect(void);
void mw_ui_task_register(void);

// Autolock: armed by the shell while the device is unlocked; the LVGL task
// calls mw_ui_autolock_tick() once a second.
void mw_ui_autolock_arm(bool on);
bool mw_ui_autolock_armed(void);   // 0.3.32
void mw_ui_autolock_tick(void);
bool mw_ui_lock_requested(void);
void mw_ui_lock_request(void);
// 0.3.29: counts as user input for the autolock (and the screen timeout):
// long operations the user waits on (Format SD) call it now and then.
void mw_ui_activity_kick(void);
// 0.3.66: the shell marks the login screens; the LVGL task asks how long
// nobody has used them. 0 while not marked, and whenever the crypto task is
// not waiting for the user (a password check, a wipe, a storage write): the
// power may be cut only while it waits. Counts from the mark at the earliest.
void     mw_ui_login_wait(bool on);
uint32_t mw_ui_login_idle_ms(void);
void     mw_ui_login_idle_restart(void);

#ifdef __cplusplus
}
#endif
#endif
