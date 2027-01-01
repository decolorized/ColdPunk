// ---------------------------------------------------------------------------
//  Shared UI internals: cross-task plumbing, the page frame, the status bar,
//  the message/progress/list helpers and every screen entry point.
//
//  THREADING (see the header comment of lvgl_port.cpp for the full rule):
//    * Everything named mw_screen_*_build / mw_ui_page_* / any lv_* call runs
//      ONLY on the LVGL task.
//    * Everything named mw_screen_*_run and every mw_ui_* helper below is safe
//      to call from the crypto task; it marshals the work onto the LVGL task.
//
//  i18n.c includes this header with MW_UI_STRINGS_ONLY defined so it can see
//  the extended string table without pulling LVGL in.
// ---------------------------------------------------------------------------
#ifndef MW_UI_SCREEN_COMMON_H
#define MW_UI_SCREEN_COMMON_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifndef MW_UI_STRINGS_ONLY
#include "theme.h"
#include "ui.h"
#include "i18n.h"
#include "../hal/hal.h"
#include "../wallet/secure_storage.h"
#include "../monero/monero_types.h"
#include "../monero/tx.h"
#include "../config/app_config.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

// ===========================================================================
//  Extended string table
//
//  i18n.h is a frozen contract and its mw_str_id_t cannot grow, but the
//  screens need far more strings than it carries. They live in the same
//  RU/EN table in i18n.c and are reached with TX(...) instead of T(...).
//  No screen is allowed to hardcode a user-visible string.
// ===========================================================================
typedef enum {
    XSTR_APP_NAME = 0, XSTR_VERSION, XSTR_BOOT, XSTR_LOCKED,
    XSTR_YES, XSTR_NO, XSTR_OK, XSTR_CLOSE, XSTR_MENU, XSTR_PROCESSING,
    XSTR_ABORTED, XSTR_UNSUPPORTED,

    XSTR_WALLET_ACTIVE, XSTR_WALLET_NONE, XSTR_WALLET_EMPTY, XSTR_WALLET_NAME,
    XSTR_WALLET_DELETE_Q, XSTR_WALLET_DELETED, XSTR_WALLET_CREATED,
    XSTR_WALLET_FULL, XSTR_WALLET_UNLOCK, XSTR_WALLET_SELECTED,

    XSTR_CREATE_TITLE, XSTR_IMPORT_TITLE, XSTR_SEED_SOURCE_TITLE,
    XSTR_ENTROPY_SOURCE, XSTR_DICE_ROLLS, XSTR_DICE_UNDO, XSTR_DICE_BITS,
    XSTR_DICE_NEED_MORE,

    XSTR_SEED_WRITE_DOWN, XSTR_SEED_WRITTEN_Q, XSTR_SEED_PAGE,
    XSTR_VERIFY_PROMPT, XSTR_VERIFY_FAIL, XSTR_VERIFY_OK, XSTR_SEED_WORD_BAD,

    XSTR_PASSPHRASE_ENTER, XSTR_PASSPHRASE_HINT, XSTR_PASSPHRASE_EMPTY_Q,
    XSTR_PASSPHRASE_OK,

    XSTR_ADDRESS, XSTR_SHOW_QR, XSTR_RESTORE_HEIGHT_HINT,

    XSTR_CHANNEL, XSTR_CHANNEL_SD, XSTR_CHANNEL_QR,
    XSTR_WAITING_FILE,

    XSTR_TX_CHANGE, XSTR_TX_TOTAL, XSTR_TX_FULL_ADDR, XSTR_TX_UNLOCK_TIME,
    XSTR_TX_SIGNED, XSTR_TX_BALANCE_FAIL, XSTR_TX_RECIPIENT,

    XSTR_KI_PROCESSED, XSTR_KI_ERRORS,

    XSTR_QR_PART, XSTR_QR_PAUSE, XSTR_QR_RESUME, XSTR_SCAN_TITLE,
    XSTR_SCAN_HINT, XSTR_NO_CAMERA, XSTR_NO_QRCODE,

    XSTR_KB_FULL, XSTR_KB_SCROLL, XSTR_LETTERS, XSTR_SHIFT, XSTR_DIGITS,
    XSTR_SYMBOLS, XSTR_SPACE,

    XSTR_SETTINGS_LANG, XSTR_SETTINGS_NETWORK, XSTR_SETTINGS_ABOUT,
    XSTR_SETTINGS_SAVED, XSTR_FORMAT_SD_Q, XSTR_CALIB_PROMPT, XSTR_CALIB_DONE,
    XSTR_MINUTES, XSTR_NET_MAIN, XSTR_NET_TEST, XSTR_NET_STAGE,
    XSTR_LANG_RU, XSTR_LANG_EN, XSTR_EFUSE_MISSING,

    // eFuse provisioning (TZ 8.1) - the one-shot, irreversible key burn.
    XSTR_EFUSE_PROVISION, XSTR_EFUSE_WARN1, XSTR_EFUSE_WARN2,
    XSTR_EFUSE_DONE, XSTR_EFUSE_NEEDED, XSTR_EFUSE_FIRST, XSTR_EFUSE_NO_BLOCK,
    XSTR_EFUSE_BLOCKS, XSTR_EFUSE_BLOCKS_HINT,

    // TZ 12.4: the unsigned set carries more than one transaction.
    XSTR_TX_MULTI,
    // TZ 11.3: one line per failed key-image record.
    XSTR_KI_FAIL_ITEM,
    // TZ 5.9: the input buffer is full and the key was refused.
    XSTR_INPUT_LIMIT,
    // TZ 5.8: the phrase failed its checksum; this word is the suspect.
    XSTR_SEED_FIX_WORD,
    // TZ 4.2: import from raw spend/view keys.
    XSTR_IMPORT_KEYS, XSTR_KEY_SPEND_SEC, XSTR_KEY_VIEW_SEC,
    XSTR_KEY_SPEND_PUB, XSTR_KEY_HEX_BAD, XSTR_KEY_VIEW_ONLY,

    // TZ 2.0 stage 1: the CDC/HID link driven by the host program.
    XSTR_CHANNEL_LINK, XSTR_LINK_WAIT_HINT, XSTR_LINK_READY,

    // task2 item 4 / 7: keyboard layout and the input line captions.
    XSTR_KB_LAYOUT, XSTR_KB_QWERTY, XSTR_KB_ABC, XSTR_WORD_START, XSTR_INPUT,
    // task2 item 3: debug log toggle.
    XSTR_DEBUG_LOG, XSTR_ON, XSTR_OFF,
    // task2 item 6: typed-number confirmation of critical actions.
    XSTR_CODE_TITLE, XSTR_CODE_PROMPT, XSTR_CODE_ENTER, XSTR_CODE_WRONG,
    // task2 item 1: device password.
    XSTR_PW_TITLE, XSTR_PW_SET_HINT, XSTR_PW_ENTER, XSTR_PW_REPEAT,
    XSTR_PW_MISMATCH, XSTR_PW_WRONG, XSTR_PW_LOCKED, XSTR_PW_RULES,
    XSTR_PW_CHANGE, XSTR_PW_OLD, XSTR_PW_NEW, XSTR_PW_CHANGED, XSTR_PW_REQUIRED,
    // task2 item 5: per-wallet actions.
    XSTR_WL_SET_ACTIVE, XSTR_WL_SHOW_ADDR, XSTR_WL_SHOW_VIEWKEY,
    XSTR_VIEWKEY_TITLE, XSTR_VIEWKEY_WARN,

    // task 3: game, shell, wallet menu, files and requests from the PC.
    XSTR_GAME_TITLE, XSTR_GAME_WON, XSTR_GAME_LOST, XSTR_GAME_MINES,
    XSTR_MAIN_LOCK,
    XSTR_WL_ADDR_TEXT, XSTR_WL_VK_TEXT,
    XSTR_WL_RENAME, XSTR_WL_RENAMED, XSTR_WL_CLOSE, XSTR_WL_VARIANT_BASE,
    XSTR_WL_VARIANT_PP, XSTR_WL_READY, XSTR_WL_NO_LINK, XSTR_WL_PP_MARK,
    XSTR_PP_OPEN_HINT, XSTR_PP_WRONG, XSTR_PP_UNVERIFIED,
    XSTR_FILE_ERROR, XSTR_KI_REFUSED, XSTR_KI_CONFIRM, XSTR_KI_DONE,
    XSTR_TX_REFUSED, XSTR_TX_SPENT_WARN, XSTR_TX_OF, XSTR_TX_DONE,
    XSTR_REQ_ADDR_Q, XSTR_REQ_VK_Q, XSTR_REQ_SENT, XSTR_REQ_DENIED,

    // v5:change (ids of the change package; keep inside this block)
    XSTR_TX_CHANGE_ROW, XSTR_TX_CHANGE_NONE, XSTR_TX_CHANGE_ADDR, XSTR_TX_OWNED_BY,
    XSTR_TX_OWN_MARK, XSTR_TX_DUMMY, XSTR_TX_IN_OUT, XSTR_TX_HIGH_FEE_TITLE,
    XSTR_TX_HIGH_FEE_BODY,
    // end v5:change

    // v5:auth (ids of the auth package; keep inside this block)
    XSTR_PW_FAILED_SINCE, XSTR_PW_CHECKING, XSTR_PW_EMPTY,
    // end v5:auth

    // v5:touch (ids of the touch package; keep inside this block)
    XSTR_TOUCH_TEST, XSTR_TOUCH_TEST_HINT, XSTR_TOUCH_TEST_WAIT, XSTR_CALIB_FAILED,
    // end v5:touch

    // v5:ui (ids of the ui package; keep inside this block)
    // end v5:ui

    // v5:game (ids of the game package; keep inside this block)
    // end v5:game

    // v5:crash (ids of the crash package; keep inside this block)
    XSTR_LAST_CRASH,
    // end v5:crash

    // v6 (ColdPunk audit fixes; keep inside this block)
    XSTR_PW_CORRUPT,
    XSTR_DICE_MIXED,
    XSTR_BIRTH_MONTH,
    XSTR_KI_CACHE_FULL,
    XSTR_KI_ROLLBACK,
    XSTR_PW_STAGE_CHECK,
    XSTR_PW_STAGE_UPGRADE,
    XSTR_PW_STAGE_NEW,
    XSTR_PW_STAGE_REKEY,
    XSTR_SEED_CAKE,
    XSTR_PP_REQUIRED,
    XSTR_PP_OPEN_CAKE,
    XSTR_WL_SD,
    XSTR_SD_TITLE,
    XSTR_SD_NO_CARD,
    XSTR_SD_EMPTY,
    XSTR_SD_SAVED,
    XSTR_SD_OUTPUTS,
    XSTR_SD_UNSIGNED,
    XSTR_SD_DONE,
    XSTR_SD_INSERT,
    XSTR_WL_SD_VK,
    XSTR_SD_VK_WARN,
    XSTR_SD_VK_NONE,
    XSTR_PW_WEAK,
    // end v6

    // v9: users
    XSTR_USER_ADD, XSTR_USER_DELETE, XSTR_USER_ADD_HINT, XSTR_USER_ADDED,
    XSTR_USER_FULL, XSTR_USER_DEL_WARN, XSTR_USER_DELETED, XSTR_PW_TAKEN,
    XSTR_USER_NA, XSTR_ACCOUNT_NAME, XSTR_ACCOUNT_RULES,
    XSTR_PP_HINT, XSTR_PP_HINT_ASK, XSTR_PP_HINT_WARN, XSTR_PP_HINT_SHOW, XSTR_PP_HINT_RULES,
    XSTR_KI_STORAGE_FULL, XSTR_KI_SAVE_FAIL,
    // v0.3
    XSTR_RESET_PHRASE_Q, XSTR_PW_LEFT, XSTR_CHILD_PIN, XSTR_WIPING,
    XSTR_WAIT_H, XSTR_WAIT_M, XSTR_WAIT_S,
    XSTR_FS_CONVERT, XSTR_FS_CONVERT_NOTE, XSTR_FS_CONVERT_FAIL,
    XSTR_FS_CONVERT_Q, XSTR_FS_LATER, XSTR_FS_LOST,
    XSTR_PW_STAGE_OPEN, XSTR_BUSY, XSTR_KI_LOADING, XSTR_SAVING,
    XSTR_WL_NETWORK, XSTR_WL_NET_SET,
    XSTR_CHECK_SEED, XSTR_CHECK_SEED_HINT, XSTR_CHECK_SEED_OK, XSTR_CHECK_SEED_BAD,
    XSTR_CHECK_SEED_INVALID,
    XSTR_KI_GROWN,
    XSTR_WL_BALANCE, XSTR_BAL_EST, XSTR_BAL_UNKNOWN, XSTR_BAL_MANUAL, XSTR_BAL_NONE,
    XSTR_BAL_TXS, XSTR_BAL_TX_NONE, XSTR_BAL_TX_LINE, XSTR_BAL_TX_OWN, XSTR_BAL_SET,
    XSTR_BAL_ENTER, XSTR_BAL_BAD, XSTR_BAL_CLEAR, XSTR_SET_BALANCE, XSTR_BAL_OFF_Q,
    XSTR_JTAG_LOCK, XSTR_JTAG_W1, XSTR_JTAG_W2, XSTR_JTAG_W3, XSTR_JTAG_DONE,
    XSTR_JTAG_LOCKED, XSTR_JTAG_FAIL,
    XSTR_SET_GAME, XSTR_GAME_HOWTO, XSTR_GAME_TURN_ON,
    XSTR_WL_OPEN_PP,
    XSTR_TXL_RECEIVED, XSTR_TXL_SENT, XSTR_TXL_ELSEWHERE, XSTR_TXL_UNKNOWN,
    XSTR_TXL_OUTS, XSTR_TXL_SPENT, XSTR_TXL_CHANGE, XSTR_TXL_NOTX, XSTR_TXL_LEGEND,
    XSTR_TXL_HINT_FULL,
    XSTR_KI_ALL_SAVED, XSTR_KI_SAVED_FULL, XSTR_KI_SAVED_NONE, XSTR_KI_SAVED_ADDED,
    XSTR_PP_REVIEW, XSTR_PP_REVIEW_EMPTY, XSTR_PP_OPEN,
    XSTR_WL_QR, XSTR_QR_SCAN_TITLE, XSTR_SCAN_PROGRESS, XSTR_QR_KI_TITLE,
    XSTR_QR_SIGNED_TITLE, XSTR_QR_KI_DONE, XSTR_QR_TX_DONE, XSTR_QR_NOT_INPUT,
    XSTR_BOOTONLY, XSTR_BOOTONLY_W1, XSTR_BOOTONLY_W2, XSTR_BOOTONLY_DONE, XSTR_BOOTONLY_ALREADY,
    XSTR_BAL_PENDING, XSTR_BAL_PEND_MENU, XSTR_PEND_ITEM, XSTR_PEND_ITEM_OWN, XSTR_PEND_OLD,
    XSTR_PEND_ASK, XSTR_PEND_ASK_OLD, XSTR_PEND_YES, XSTR_PEND_NONE,
    XSTR_TXS_PENDING, XSTR_TXS_CONFIRMED, XSTR_TXS_UNSENT,
    XSTR_SYNC_SETTLED, XSTR_SYNC_PENDING,
    // RNG degraded mode and imported-seed check (2026-11)
    XSTR_RNG_FAULT_TITLE, XSTR_RNG_FAULT, XSTR_RNG_FAULT_CREATE, XSTR_RNG_FAULT_EFUSE,
    XSTR_SEED_WEAK_TITLE, XSTR_SEED_WEAK_HEAD, XSTR_SEED_WEAK_WORDS,
    XSTR_SEED_WEAK_BITS, XSTR_SEED_WEAK_SMALL, XSTR_SEED_WEAK_TAIL,
    // Flash layout warnings before the lock (2026-11)
    XSTR_JTAG_W_NOAB, XSTR_JTAG_W_PT, XSTR_JTAG_W_SMALLFW,
    XSTR_FW_CHECK, XSTR_FW_CHECKING, XSTR_FW_CHECK_BODY, XSTR_FW_OK, XSTR_FW_BAD,
    XSTR_FW_EMPTY, XSTR_FW_OTHER, XSTR_FW_NOSLOT, XSTR_FLASH_LINE,
    XSTR_PT_UPDATE, XSTR_PT_W1, XSTR_PT_W_UNLOCKED, XSTR_PT_W_LOCKED, XSTR_PT_W_POWER,
    XSTR_PT_LOW_BATT, XSTR_PT_LOCKED_OFF, XSTR_PT_WRITING, XSTR_PT_DONE,
    XSTR_PT_TEST_FAIL, XSTR_PT_RESTORED, XSTR_PT_BROKEN,
    XSTR_FLASH_SMALLER_TITLE, XSTR_FLASH_SMALLER, XSTR_FLASH_HDR,
    XSTR_FS_ADOPT_TITLE, XSTR_FS_ADOPTED, XSTR_FS_FOREIGN,
    // Key image storage nearly full / RAM fallback (2026-11)
    XSTR_KI_LOW_TITLE, XSTR_KI_LOW, XSTR_KI_RAM_TITLE, XSTR_KI_RAM_MODE, XSTR_KI_FULL_OPEN,
    XSTR_KI_RAM_CLOSE, XSTR_KI_RAM_CLOSE_ASK, XSTR_WL_RAM_MODE,
    // The passphrase session remembered until the lock (2026-11)
    XSTR_WL_PP_CLOSE,
    // The fallback on any save error, RAM in the room estimate (2026-11)
    XSTR_KI_WHY_FULL, XSTR_KI_WHY_RAM, XSTR_KI_WHY_IO, XSTR_KI_RAM_OPEN, XSTR_KI_LOW_RAM,
    XSTR_KI_FULL_OPEN_RAM,
    // PIN in place of the passphrase, the free space page (2026-11-28)
    XSTR_PP_PAD_HINT, XSTR_WL_PIN, XSTR_PIN_ENTER, XSTR_PIN_NEW, XSTR_PIN_REPEAT,
    XSTR_PIN_MISMATCH, XSTR_PIN_RULES, XSTR_PIN_INFO, XSTR_PIN_SET_NEW, XSTR_PIN_FORGET,
    XSTR_PIN_SET_DONE, XSTR_PIN_FORGET_ASK, XSTR_PIN_FORGOTTEN, XSTR_PIN_WRONG,
    XSTR_PIN_ERASED, XSTR_PIN_WEAK, XSTR_PIN_WEAK_OK, XSTR_FREE_SPACE, XSTR_SPACE_SLOT, XSTR_SPACE_SLOT_FREE, XSTR_SPACE_SLOT_FULL,
    XSTR_SPACE_OPEN, XSTR_SPACE_BY_RAM, XSTR_SPACE_UNREAD, XSTR_SPACE_DISK, XSTR_SPACE_CHIP,
    // Firmware update from the SD card (2026-11-28)
    XSTR_FWU_TITLE, XSTR_FWU_NO_SLOT, XSTR_FWU_NO_KEY, XSTR_FWU_NO_FILES,
    XSTR_FWU_CHECKING, XSTR_FWU_WHY_NOT_IMAGE, XSTR_FWU_WHY_TOO_BIG, XSTR_FWU_WHY_NO_SIG,
    XSTR_FWU_WHY_BAD_SIG, XSTR_FWU_WHY_UNKNOWN_KEY, XSTR_FWU_WHY_NO_INFO, XSTR_FWU_WHY_BOARD,
    XSTR_FWU_WHY_LAYOUT, XSTR_FWU_WHY_OLDER, XSTR_FWU_WHY_SAME, XSTR_FWU_WHY_EPOCH, XSTR_FWU_WHY_USERS, XSTR_FWU_FEWER_SLOTS,
    XSTR_FWU_REINSTALL, XSTR_FWU_CONFIRM, XSTR_FWU_INSTALL, XSTR_FWU_WRITING,
    XSTR_FWU_FAIL_IO, XSTR_FWU_FAIL_CHECK, XSTR_FWU_DONE, XSTR_FWU_UPDATED,
    XSTR_FWU_ROLLED_BACK, XSTR_JTAG_W_NOKEY,
    // One firmware slot: the update over the running one (2026-11-29)
    XSTR_FWU_INPLACE_GO, XSTR_FWU_INPLACE_LAST, XSTR_FWU_INPLACE_READ,
    XSTR_FWU_INPLACE_WRITING, XSTR_FWU_INPLACE_NOMEM, XSTR_FWU_INPLACE_BATT,
    // Screen rotation in Settings (0.3.11)
    XSTR_ROTATION, XSTR_ROT_DEG, XSTR_ROT_KEEP_Q, XSTR_ROT_KEEP, XSTR_ROT_UNDO,
    // Start once from the other slot, recovery mode (0.3.19, rollback_once.md)
    XSTR_FW_TRIAL, XSTR_FW_NEXT, XSTR_FW_GO_NO_INFO, XSTR_FW_GO_BOARD, XSTR_FW_GO_LAYOUT,
    XSTR_FW_GO_EPOCH, XSTR_FW_GO_TRIAL, XSTR_FW_ONCE_BTN, XSTR_FW_FOREVER_BTN,
    XSTR_FW_ONCE_Q, XSTR_FW_FMT_OLDER, XSTR_FW_ONCE_GO, XSTR_FW_FOREVER_Q,
    XSTR_FW_FOREVER_CODE, XSTR_RCV_TITLE, XSTR_RCV_SUB, XSTR_RCV_BACK, XSTR_RCV_KEEP,
    XSTR_RCV_KEEP_Q, XSTR_RCV_LEAVE, XSTR_RCV_RESTARTING,
    // Device ID and authenticity challenge on the password screen (0.3.21)
    XSTR_DEVID_TITLE, XSTR_DEVID_BODY, XSTR_DEVID_CHECK, XSTR_DEVID_PHRASE, XSTR_DEVID_ANSWER,
    // Settings groups (0.3.21)
    XSTR_SETG_SCREEN, XSTR_SETG_INPUT, XSTR_SETG_SECURITY, XSTR_SETG_ACCOUNT,
    XSTR_SETG_FIRMWARE, XSTR_SETG_SYSTEM,
    // Wipe password, warning before the last attempts (0.3.21)
    XSTR_WIPE_PW, XSTR_WIPE_HINT, XSTR_WIPE_SET, XSTR_WIPE_CLEAR, XSTR_WIPE_NEW,
    XSTR_WIPE_DONE, XSTR_WIPE_CLEARED, XSTR_WIPE_TAKEN, XSTR_PW_WARN_LEFT, XSTR_PW_WARN_GO,
    // Masked wipe, wipe limit in Settings (0.3.22)
    XSTR_FAULT_TITLE, XSTR_FAULT_RESTART, XSTR_FAULT_FINAL, XSTR_FAULT_L1, XSTR_FAULT_L2,
    XSTR_FAULT_L3, XSTR_FAULT_L4, XSTR_FAULT_L5, XSTR_WIPE_LIMIT, XSTR_WIPE_LIMIT_Q,
    // Logo of the progress page in Settings (0.3.20)
    XSTR_LOGO, XSTR_LOGO_STICKER, XSTR_LOGO_HEART, XSTR_LOGO_COIN, XSTR_LOGO_PUNK,
    // The device's own logo (0.3.21, logo_custom.cpp)
    XSTR_LOGO_OWN, XSTR_LOGO_OWN_ITEM, XSTR_OWNLOGO_TITLE, XSTR_OWNLOGO_GREET,
    XSTR_OWNLOGO_FROM_SD, XSTR_OWNLOGO_SHOW, XSTR_OWNLOGO_REMOVE, XSTR_OWNLOGO_REMOVE_Q,
    XSTR_OWNLOGO_PICK, XSTR_OWNLOGO_NO_FILES, XSTR_OWNLOGO_NOT_BMP, XSTR_OWNLOGO_KIND,
    XSTR_OWNLOGO_SIZE, XSTR_OWNLOGO_NO_MEM, XSTR_OWNLOGO_NO_ROOM, XSTR_OWNLOGO_NO_KEY,
    XSTR_OWNLOGO_FAIL, XSTR_OWNLOGO_KEEP_Q, XSTR_OWNLOGO_KEEP,
    // 0.3.27 device backup
    XSTR_BK_TITLE, XSTR_BK_SUB, XSTR_BK_NEW, XSTR_BK_FOREIGN, XSTR_BK_FILE_SUB,
    XSTR_BK_CHECK, XSTR_BK_RESTORE, XSTR_BK_WIPE, XSTR_BK_CREATE_Q,
    XSTR_BK_ST_READ, XSTR_BK_ST_VERIFY, XSTR_BK_ST_CHECK, XSTR_BK_ST_SCAN,
    XSTR_BK_ST_WRITE, XSTR_BK_ST_WIPE, XSTR_BK_DONE, XSTR_BK_NO_ROOM, XSTR_BK_TOO_MANY,
    XSTR_BK_VERIFY_FAIL, XSTR_BK_FAIL_IO, XSTR_BK_WHY_OK, XSTR_BK_WHY_NOT,
    XSTR_BK_WHY_OTHER, XSTR_BK_WHY_NO_KEY, XSTR_BK_WHY_DAMAGED, XSTR_BK_WHY_SIZE,
    XSTR_BK_WHY_SECURITY, XSTR_BK_WHY_LAYOUT, XSTR_BK_WHY_EPOCH, XSTR_BK_WHY_FMT,
    XSTR_BK_WHY_SAME, XSTR_BK_WHY_BOOT_BAD, XSTR_BK_NEED_RCV, XSTR_BK_RCV_GO,
    XSTR_BK_PLAN, XSTR_BK_PLAN_RUN, XSTR_BK_PLAN_BOOT, XSTR_BK_RESTORE_W,
    XSTR_BK_RESTORE_CODE, XSTR_BK_RESTORED, XSTR_BK_RESTORE_FAIL, XSTR_BK_WIPE_Q,
    XSTR_BK_WIPED, XSTR_BK_BEFORE_FWU, XSTR_BK_MAKE, XSTR_BK_SKIP,
    XSTR_BK_INFO, XSTR_BK_INFO_TEXT,
    // 0.3.28: the eFuse counter of wrong-password series
    XSTR_EFC_TITLE, XSTR_EFC_ST_ON, XSTR_EFC_ST_OFF, XSTR_EFC_ST_NA, XSTR_EFC_ABOUT,
    XSTR_EFC_NA, XSTR_EFC_R_SB, XSTR_EFC_R_FE, XSTR_EFC_R_ARB, XSTR_EFC_R_USED,
    XSTR_EFC_R_WRDIS, XSTR_EFC_R_HW, XSTR_EFC_ENABLE, XSTR_EFC_ENABLE_Q, XSTR_EFC_ENABLED,
    XSTR_EFC_ACTIVE, XSTR_EFC_TURN_OFF, XSTR_EFC_OFF_Q, XSTR_EFC_OFF_DONE, XSTR_EFC_OFF_TEXT,
    XSTR_EFC_POWER, XSTR_EFC_IO, XSTR_EFC_FORCE_FEW, XSTR_EFC_FORCE_ARB, XSTR_EFC_NEXT,
    XSTR_EFC_FORCE_GO, XSTR_EFC_FORCE_YES, XSTR_EFC_FORCE_AGAIN, XSTR_EFC_OFF_Q_ARB,
    XSTR_RCV_NOPW_SUB, XSTR_RCV_NOPW_INFO, XSTR_RCV_NOPW_WHY, XSTR_RCV_SETPW, XSTR_BK_RESCUE_SUB, XSTR_PW_CORRUPT_BK,
    XSTR_FMT_ST_ERASE, XSTR_FMT_ST_VERIFY, XSTR_FMT_ST_MKFS, XSTR_FMT_OK, XSTR_FMT_NOERASE,
    XSTR_FMT_SKIPPED, XSTR_FMT_DIRTY, XSTR_FMT_RDERR, XSTR_FMT_DONE,
    XSTR_FORMAT_NOFS_Q, XSTR_FORMAT_NOFS_FAIL,
    XSTR_FMT_ST_RANDOM, XSTR_FMT_RND_FULL, XSTR_FMT_RND_PART, XSTR_FMT_WRERR,
    XSTR_FMT_DEBUG,
    // 0.3.33 import of BIP-39 (Trezor / Cake / Unstoppable) and SLIP-39
    XSTR_IMP_BIP39,
    XSTR_IMP_SLIP39,
    XSTR_IMP_SRC,
    XSTR_IMP_SRC_TREZOR,
    XSTR_IMP_SRC_CAKE, XSTR_IMP_SRC_LEDGER,
    XSTR_IMP_WORDS,
    XSTR_IMP_BIP39_BAD,
    XSTR_IMP_FIX_Q,
    XSTR_IMP_RETYPE,
    XSTR_IMP_PP_TITLE,
    XSTR_IMP_PP_INFO,
    XSTR_IMP_PP_NONE,
    XSTR_IMP_PP_ENTER,
    XSTR_IMP_DERIVE,
    XSTR_IMP_ADDR_Q,
    XSTR_IMP_ADDR_OK,
    XSTR_IMP_ADDR_OTHER,
    XSTR_IMP_SAVED, XSTR_IMP_SHOW25, XSTR_IMP_SKIP,
    XSTR_SLIP_INFO,
    XSTR_SLIP_SHARE,
    XSTR_SLIP_SHARE_BAD,
    XSTR_SLIP_FORMAT,
    XSTR_SLIP_DUP,
    XSTR_SLIP_OTHER,
    XSTR_SLIP_MISMATCH,
    XSTR_SLIP_GROUP_FULL,
    XSTR_SLIP_FULL,
    XSTR_SLIP_STATUS_HEAD,
    XSTR_SLIP_STATUS_GROUP,
    XSTR_SLIP_NEXT,
    XSTR_SLIP_DIGEST,
    XSTR_AU_ITEM,
    XSTR_AU_TITLE,
    XSTR_AU_LISTEN,
    XSTR_AU_HEARD,
    XSTR_AU_SAS_Q,
    XSTR_AU_LOCKED,
    XSTR_AU_SAS_YES,
    XSTR_AU_SAS_NO,
    XSTR_AU_READY,
    XSTR_AU_RX_PROG,
    XSTR_AU_TX_PROG,
    XSTR_AU_NEW_LINK_Q,
    XSTR_AU_RESTART,
    XSTR_AU_CLOSED,
    XSTR_AU_ABORTED,
    XSTR_AU_NO_CODEC,
    XSTR_AU_STOP,
    XSTR_REQ_PUB_Q,
    XSTR_AU_MAX_VOL,
    XSTR_BLE_ITEM,
    XSTR_BLE_TITLE,
    XSTR_BLE_STARTING,
    XSTR_BLE_ADV,
    XSTR_BLE_ID_SAME,
    XSTR_BLE_ID_HIDDEN,
    XSTR_BLE_ID_NONE,
    XSTR_BLE_CONNECTING,
    XSTR_BLE_CONNECTING_P,
    XSTR_BLE_SAS_TITLE,
    XSTR_BLE_SAS,
    XSTR_BLE_PROGRAM,
    XSTR_LINK_BAD_CODE,
    XSTR_BLE_SESSION,
    XSTR_BLE_WAIT,
    XSTR_BLE_RX_PROG,
    XSTR_BLE_TX_PROG,
    XSTR_BLE_OFF,
    XSTR_BLE_OFF_TIMEOUT,
    XSTR_BLE_OFF_FAILS,
    XSTR_BLE_OFF_ERROR,
    XSTR_BLE_SHOW_AGAIN,
    XSTR_BLE_RADIO_OFF,
    XSTR_BLE_DISCONNECT,
    XSTR_BLE_EXIT,
    XSTR_BLE_TAMPER,
    XSTR_BLE_NO_MEM,
    XSTR_BLE_FAIL,
    XSTR_BLE_PWR,
    XSTR_BLE_PWR_LOW,
    XSTR_BLE_PWR_NORMAL,
    XSTR_BLE_PWR_HIGH,
    XSTR_BLE_NAME,
    XSTR_BLE_NAME_ID,
    XSTR_BLE_NAME_NOID,
    XSTR_BLE_KB,
    XSTR_BLE_KB_INT,
    XSTR_PAIR_REMEMBER,
    XSTR_PAIR_REMEMBERED,
    XSTR_PAIR_FULL,
    XSTR_PAIR_SAVE_ERR,
    XSTR_PAIR_PEER,
    XSTR_PAIR_BAD,
    XSTR_PAIR_OFFER,
    XSTR_PAIRS_TITLE,
    XSTR_PAIRS_NONE,
    XSTR_PAIRS_DEL_Q,
    XSTR_PAIRS_DEL_ALL,
    XSTR_PAIRS_DEL_ALL_Q,
    XSTR_PAIRS_LOAD_ERR,
    // 0.3.45: names of input fields, date mask, PMS on the About page
    XSTR_FLD_PASSWORD,
    XSTR_FLD_NAME,
    XSTR_FLD_HINT,
    XSTR_FLD_PHRASE,
    XSTR_FLD_KEY_HEX,
    XSTR_DATE_YM_FMT,
    XSTR_DATE_YM_HINT,
    XSTR_PMS_LINE,
    XSTR_PMS_LOCKED,
    XSTR_PMS_UNLOCKED,
    XSTR_PMS_OFF,
    XSTR_PMS_ABSENT,
    XSTR_PMS_ERR,
    // 0.3.58: the Chrome extension kept on the device (wallet/ext_pack.h)
    XSTR_EXT_TITLE, XSTR_EXT_SUB_NONE, XSTR_EXT_SUB_HAVE, XSTR_EXT_SUB_OLD,
    XSTR_EXT_SUB_CARD, XSTR_EXT_SUB_FW, XSTR_EXT_STORED_RAW, XSTR_EXT_LOAD, XSTR_EXT_WRITE, XSTR_EXT_CHECK,
    XSTR_EXT_REMOVE, XSTR_EXT_REMOVE_Q, XSTR_EXT_ST_CHECK, XSTR_EXT_ST_STORE,
    XSTR_EXT_ST_CARD, XSTR_EXT_ST_VERIFY, XSTR_EXT_NOT_FOUND, XSTR_EXT_OTHER_VER,
    XSTR_EXT_BAD, XSTR_EXT_NO_ROOM, XSTR_EXT_SD_FULL, XSTR_EXT_FAIL,
    XSTR_EXT_LOADED, XSTR_EXT_WRITTEN, XSTR_EXT_CHECKED, XSTR_EXT_REMOVED, XSTR_EXT_WRITE_Q,
    XSTR_EXT_INFO, XSTR_EXT_INFO_TEXT,
    // 0.3.74: the creation block
    XSTR_BIRTH_ITEM,
    XSTR_KI_CLEAR,                                          // 0.3.82
    XSTR_KI_CLEAR_Q,
    XSTR_KI_CLEAR_YES,
    XSTR_KI_CLEAR_NONE,
    XSTR_KI_CLEAR_DONE,
    XSTR_SHOW_TEXT,
    XSTR_BIRTH_ITEM_AT,
    XSTR_BIRTH_ITEM_NONE,
    XSTR_BIRTH_NEW_Q,
    XSTR_BIRTH_FROM_KNOWN,
    XSTR_BIRTH_BY_DATE,
    XSTR_BIRTH_BY_BLOCK,
    XSTR_BIRTH_DUNNO,
    XSTR_BIRTH_NEW_INFO, XSTR_BIRTH_NEW_TOLD,
    XSTR_BIRTH_ASK_INFO,
    XSTR_BIRTH_DATE,
    XSTR_BIRTH_DATE_HINT,
    XSTR_BIRTH_DATE_BAD,
    XSTR_BIRTH_BLOCK_BAD,
    XSTR_BIRTH_CHECK,
    XSTR_BIRTH_UNKNOWN_OK,
    XSTR_BIRTH_IS,
    XSTR_BIRTH_IS_NONE,
    XSTR_BIRTH_FIRST,
    XSTR_BIRTH_SAVED,
    XSTR_BIRTH_LEARNED,
    XSTR_BIRTH_ASK_MOVE,
    XSTR_BIRTH_ASK_SCAN,
    XSTR_BIRTH_ASK_NONE,                                    // 0.3.84
    XSTR_BIRTH_ASK_LATE,
    XSTR_BIRTH_NOT_TAKEN,
    XSTR_BIRTH_NOT_WHOLE,
    XSTR_BIRTH_KEEP,
    XSTR_BIRTH_CHANGE,
    XSTR_BIRTH_OTHER,
    XSTR_BIRTH_BACK,
    XSTR_BIRTH_BACK_NONE,
    XSTR_BIRTH_TAKE_FIRST,
    XSTR_BIRTH_TAKE_Q,
    XSTR_WL_PC_QR,
    // 0.3.75: groups of the wallet menu, the extension in the main menu
    XSTR_WG_CONNECT, XSTR_WG_EXCHANGE, XSTR_WG_PP, XSTR_WG_SETTINGS, XSTR_MAIN_EXT,
    XSTR_LINKS_TITLE, XSTR_LINKS_SUB, XSTR_LINK_WALLET, XSTR_LINK_SITE,   // 0.3.85
    XSTR_COUNT
} mw_xstr_id_t;

const char* mw_strx(mw_xstr_id_t id);
#define TX(id) mw_strx(id)

#ifndef MW_UI_STRINGS_ONLY

// ===========================================================================
//  Cross-task plumbing (lvgl_port.cpp)
// ===========================================================================
typedef void (*mw_ui_job_fn)(void* arg);

// True when the caller is the task that owns LVGL.
bool mw_ui_is_ui_task(void);

// Runs fn(arg) on the LVGL task and returns once it has returned.
void mw_ui_sync_call(mw_ui_job_fn fn, void* arg);

// Runs fn(arg) on the LVGL task and returns immediately. `arg` must stay
// valid until the job has run (use a static buffer).
void mw_ui_async_call(mw_ui_job_fn fn, void* arg);

// Runs fn(arg) on the LVGL task and blocks until something on that task calls
// mw_ui_modal_done(). Returns the value passed to mw_ui_modal_done().
int32_t mw_ui_modal_call(mw_ui_job_fn fn, void* arg);
void    mw_ui_modal_done(int32_t result);

// Recursive LVGL lock. The LVGL task holds it while pumping timers; anything
// that has to touch LVGL outside a job must take it.
void mw_ui_lock(void);
void mw_ui_unlock(void);

// Starts the LVGL task itself. The reference firmware creates its own task and
// calls mw_ui_tick() instead, so this is only for host/bring-up sketches.
void mw_ui_task_start(void);

// ===========================================================================
//  Physical buttons (TZ 2.5 / 5.6)
//
//  By default lvgl_port feeds the keypad indev so lv_group navigation works on
//  every screen. A screen that needs raw 2-D navigation (both keyboards)
//  installs a hook; while a hook is installed the indev is fed nothing and the
//  hook sees every edge, including the long-press timings of TZ 5.6.
// ===========================================================================
typedef bool (*mw_ui_btn_hook_t)(mw_button_t btn, uint32_t hold_ms,
                                 bool released, void* user);
void mw_ui_set_button_hook(mw_ui_btn_hook_t hook, void* user);

// Long-press thresholds of TZ 5.6.
#define MW_BACK_LONG_MS      600
#define MW_BACK_VERY_LONG_MS 2000

// How many buttons the board has (button_modes.h, 0.3.53): 2, 3, 4 or 6.
// Below six there is no LEFT/RIGHT (they play UP/DOWN); with 2 or 3 there is
// no BACK key either: screens add an on-screen "< Back" (mw_ui_has_back_key).
#include "button_modes.h"
mw_bmode_t mw_ui_button_mode(void);
// A physical BACK key exists (touch-only boards: true - they have Back rows
// anyway where it matters). False on 2- and 3-button boards.
bool mw_ui_has_back_key(void);
// Two buttons: pass PREV/NEXT to the hook as plain UP/DOWN edges and holds
// (Minesweeper reads its own gestures); off again when the hook goes.
void mw_ui_set_button_raw(bool raw);
// Scrolls the text of the focused message / confirm / text viewer one step
// (dir < 0 up, > 0 down); false when there is none or it is at that end.
bool mw_ui_scroll_focused_text(int dir);

// Binds `g` to the keypad indev (no-op on touch-only boards).
void        mw_ui_group_activate(lv_group_t* g);
lv_group_t* mw_ui_group_current(void);

// ===========================================================================
//  Settings cache
// ===========================================================================
const mw_settings_t* mw_ui_settings(void);
// 0.3.20: the progress page's logo (MW_LOGO_PICK_* of logo_select.h):
// whether the build carries `pick`, and the one shown now (-1: none).
bool                 mw_ui_logo_available(int pick);
int                  mw_ui_logo_pick(void);
// 0.3.21: the device's own logo (wallet/dev_logo.h, logo_custom.cpp).
//   reload()      crypto task: opens the file again (after a login, after a
//                 change); the progress page shows it while someone is
//                 logged in, in place of the logo above
//   set()         one is open
//   pixels()      unpacked into PSRAM (only with the reserve left, see
//                 logo_alloc), w*h*3 bytes RGB565A8; NULL: none or no memory.
//                 Freed with mw_ui_logo_psram_free(), as is mw_ui_logo_psram()
//   greet()       after a login: shows it (a few seconds or a tap), nothing
//                 when there is none
//   custom_menu() Settings > Logo > own logo: from the SD card, show, remove
void                 mw_ui_logo_custom_reload(void);
bool                 mw_ui_logo_custom_set(void);
uint8_t*             mw_ui_logo_custom_pixels(int* w, int* h);
void*                mw_ui_logo_psram(size_t n);
void                 mw_ui_logo_psram_free(void* p);
void                 mw_ui_logo_greet(void);
void                 mw_ui_logo_custom_menu(void);
void                 mw_ui_settings_reload(void);
mw_err_t             mw_ui_settings_store(const mw_settings_t* s);
// 0.3.11: mw_ui_rotation_supported / mw_ui_set_rotation are in ui.h.

// ===========================================================================
//  Per-screen focus memory
//
//  Every list screen remembers the row the user was on when they left it, so
//  Back returns the cursor there instead of the first row. The builder calls
//  mw_ui_focus_restore(slot) before laying out its rows, and the click handler
//  calls mw_ui_focus_remember(slot, index) before it hands control back.
// ===========================================================================
typedef enum {
    MW_FOCUS_MAIN = 0,   // main menu
    MW_FOCUS_WALLETS,    // wallet list
    MW_FOCUS_SETTINGS,   // settings list
    MW_FOCUS_TX,         // tx review: recipient rows
    MW_FOCUS_KI,         // key-image screen (reserved)
    MW_FOCUS_CHOOSE,     // generic chooser
    MW_FOCUS_COUNT
} mw_focus_slot_t;

void mw_ui_focus_remember(mw_focus_slot_t slot, int index);
// Focus a row and scroll it into view (0.3.6: also on touch screens).
void mw_ui_focus_show(lv_obj_t* row);
int  mw_ui_focus_restore (mw_focus_slot_t slot);

// ===========================================================================
//  Page frame (LVGL task only)
//
//  TZ memory rule: at most two LVGL screens exist at any moment - the root
//  screen loaded by mw_ui_show() and at most one page on top of it. Every
//  mw_screen_*_run() creates its page, waits, and destroys it before
//  returning, so pages never nest.
// ===========================================================================
typedef struct mw_page mw_page_t;
struct mw_page {
    lv_obj_t*   scr;        // the screen (page) or the overlay root
    lv_obj_t*   prev;       // screen to restore; NULL for an overlay
    lv_obj_t*   status;     // NULL when the tier is compact or with_status=false
    lv_obj_t*   title;
    lv_obj_t*   body;       // put content here
    lv_obj_t*   footer;     // created lazily by mw_ui_page_footer()
    lv_group_t* group;      // focus group for button boards
    lv_group_t* prev_group; // group to restore on destroy
    bool        overlay;
    void      (*on_escape)(void* user);   // hardware Back / LV_KEY_ESC
    void*       escape_user;
};

// A full new screen. At most one page may be alive on top of the root screen.
void      mw_ui_page_create(mw_page_t* p, const char* title, bool with_status);
// A full-screen container on top of whatever is already displayed. Overlays
// nest safely and do not count as a second screen.
void      mw_ui_overlay_create(mw_page_t* p, const char* title);
void      mw_ui_page_destroy(mw_page_t* p);      // idempotent
// 0.3.44 (lvgl_port.cpp): wipes the free blocks of LVGL's pool and the draw
// buffer, so that text of a closed page (seed words, typed password, view
// key) does not linger in RAM - PSRAM in BLE builds. _later() runs it on the
// UI task 120 ms on (after the async delete); mw_ui_page_destroy() calls it.
void      mw_ui_secret_scrub(void);
void      mw_ui_secret_scrub_later(void);
lv_obj_t* mw_ui_page_footer(mw_page_t* p);       // bottom row, horizontal
void      mw_ui_focus_add(mw_page_t* p, lv_obj_t* obj);
void      mw_ui_page_set_escape(mw_page_t* p, void (*cb)(void*), void* user);
// Tears down the page currently on top of the root screen, if any, and
// releases the crypto task that was waiting on it with a "cancelled" result.
void      mw_ui_page_cancel_active(void);

// ===========================================================================
//  Widget helpers (LVGL task only)
// ===========================================================================
lv_obj_t* mw_ui_label(lv_obj_t* parent, const char* text, lv_style_t* style);
lv_obj_t* mw_ui_button(lv_obj_t* parent, const char* text,
                       lv_event_cb_t cb, void* user);
lv_obj_t* mw_ui_list(lv_obj_t* parent);
lv_obj_t* mw_ui_list_row(lv_obj_t* list, const char* icon, const char* text,
                         lv_event_cb_t cb, void* user);
lv_obj_t* mw_ui_bar(lv_obj_t* parent);
// Height a flex-grow child of the flex COLUMN `column` would get right now:
// lays the screen out with a temporary probe and deletes it again. Lets a
// page size fixed content from the room the rest of the page leaves.
lv_coord_t mw_ui_free_height(lv_obj_t* column);

// Status bar (TZ 4.2): battery / SD / USB. Created by the page frame.
lv_obj_t* mw_ui_status_bar(lv_obj_t* parent);
void      mw_ui_status_apply(void);   // repaints every live status bar
// Latest values published by mw_ui_set_status() (lvgl_port.cpp).
void      mw_ui_status_values(int* battery_percent, bool* sd, bool* usb);
// 0.3.90: free internal RAM and PSRAM in KB. False where there is no such
// heap to ask (host and browser builds): nothing is shown then.
bool      mw_ui_mem_free_kb(uint32_t* ram_kb, uint32_t* psram_kb);

// ===========================================================================
//  Blocking modals - safe from any task
// ===========================================================================
// Simple single-choice list. Returns the index, or -1 when cancelled.
int  mw_ui_choose(const char* title, const char* const* items, int count,
                  int initial);
// Full-screen scrollable read-only text (used for the full address, TZ 12.3).
void mw_ui_text_view(const char* title, const char* text);
// Closes the progress page opened by mw_ui_progress().
void mw_ui_progress_close(void);
// Optional Cancel on the progress page. Call mw_ui_progress_cancellable(true)
// BEFORE mw_ui_progress() opens the page: it adds a Cancel button and binds
// hardware Back to it, and resets the cancelled flag. Long waits (a file
// over the USB link) poll mw_ui_progress_cancelled() and give up when it is
// set. The flag is cleared again by mw_ui_progress_cancellable(false) or by
// the next mw_ui_progress_cancellable(true).
void mw_ui_progress_cancellable(bool on);
bool mw_ui_progress_cancelled(void);
// 0.3.90: free RAM / PSRAM in small print at the top right of the progress
// page, renewed with every mw_ui_progress() call (signing). Call it BEFORE
// the mw_ui_progress() that opens the page.
void mw_ui_progress_mem(bool on);

// Message dialog. mw_ui_message() blocks until the user dismisses it.
// mw_ui_message_timeout() dismisses itself after timeout_ms milliseconds
// (timeout_ms = 0 falls back to the blocking form).
void mw_ui_message(const char* title, const char* body);
void mw_ui_message_timeout(const char* title, const char* body,
                           uint32_t timeout_ms);

// ---- modal cancellation (task 3: autolock) ---------------------------------
// A modal builder (LVGL task) registers how to close itself as "cancelled";
// mw_ui_modal_done() clears the registration. mw_ui_cancel_modal() (LVGL
// task) closes whatever modal is open, falling back to the active page.
typedef void (*mw_ui_cancel_fn)(void);
void mw_ui_modal_set_cancel(mw_ui_cancel_fn fn);
void mw_ui_modal_clear_cancel(void);
void mw_ui_cancel_modal(void);

// ---- wake signal (task 3: files from the PC while a menu is open) ----------
// Any task may call mw_ui_wake(); a menu run with `wake` set returns
// MW_MENU_WAKE once the sequence number differs from `wake_seq`.
void     mw_ui_wake(void);
uint32_t mw_ui_wake_seq(void);

// ---- generic menu page (screen_menu.cpp) -----------------------------------
#define MW_MENU_BACK  (-1)
#define MW_MENU_WAKE  (-2)
#define MW_MENU_MAX   72     // the wallet list: MAX_WALLETS + 2

typedef struct {
    const char*        title;
    const char*        subtitle;       // dim text above the list, may be NULL
    const char*        footnote;       // dim text below the list, may be NULL
    const char* const* items;
    const char* const* icons;          // LV_SYMBOL_*, may be NULL
    const bool*        danger;         // per item, may be NULL
    int                count;
    int                initial;        // focused row
    bool               back;           // Back button + hardware Back
    const char*        back_label;     // default: "Back"
    bool               wake;           // return MW_MENU_WAKE on mw_ui_wake()
    uint32_t           wake_seq;       // mw_ui_wake_seq() read BEFORE the
                                       // caller looked for pending events
    bool               with_status;
    // 0.3.39: when set, called every 120 ms on the UI task; a text that
    // differs from the shown subtitle replaces it in place (countdowns,
    // progress) without rebuilding the page. Needs a subtitle.
    void             (*live)(char* buf, size_t cap, void* ctx);
    void*              live_ctx;
} mw_menu_t;

// Blocking: index of the chosen row, MW_MENU_BACK or MW_MENU_WAKE.
int mw_ui_menu_run(const mw_menu_t* m);

// ===========================================================================
//  Screen entry points
// ===========================================================================
// --- screen_main.cpp (LVGL task) ---
void mw_screen_main_build(lv_obj_t* scr);
void mw_screen_boot_build(lv_obj_t* scr);

// --- screen_seed.cpp ---
#define MW_DICE_TARGET_ROLLS MW_DICE_ROLLS_REQUIRED   // TZ 6.4: 100 d6 ~ 258 bits
#define MW_DICE_MAX_ROLLS    160
bool mw_screen_seed_display_run(const char* const* words, int n);
bool mw_screen_seed_verify_run(const char* const* words, int n,
                               mw_kb_mode_t mode);
bool mw_screen_dice_run(uint8_t* rolls, int max_rolls, int* n_out);

// --- screen_game.cpp (task 3 item 7) ---
// Minesweeper shown at power-on and after every lock. Returns only when the
// user taps the exploded mine three times in a row (within 2 seconds).
void mw_screen_game_run(void);

// --- screen_passphrase.cpp (task 3 item 5) ---
// Opening a wallet: ONE entry of the passphrase; an empty entry is allowed
// and opens the wallet without a passphrase. MW_ERR_ABORTED on cancel.
mw_err_t mw_screen_passphrase_open_run(const char* wallet_name, char* out,
                                       size_t out_cap);

// --- screen_passphrase.cpp ---
// TZ 5.9: "произвольная длина". The ceiling is the session scratch buffer
// (MW_SESSION_INPUT_CAP in session.c); the keyboard buffer MW_KB_TEXT_MAX
// matches it, so nothing on the way from the key cap to mw_seed_to_keys()
// truncates a long passphrase behind the user's back.
#define MW_PASSPHRASE_MAX 256
// The complete TZ 5.2 flow: mandatory prompt, explicit "no passphrase" with a
// second confirmation, double entry with comparison, buffers wiped on every
// exit path.
mw_err_t mw_screen_passphrase_run(char* out, size_t out_cap);

// --- screen_sd.cpp ---
// One file of the SD card list: name line and a detail line.
typedef struct {
    const char* icon;      // LV_SYMBOL_* of the file type
    const char* name;
    const char* detail;    // type . size . date . done
    bool        done;      // a result for this file is already on the card
} mw_sd_row_t;
// The chosen row, -1 (Back), or MW_SD_LIST_CHANGED when changed() turned
// true while the list was shown (the card was pulled out or put in; polled
// a few times a second). With count == 0 the screen shows `empty` instead.
#define MW_SD_LIST_CHANGED (-2)
int mw_screen_sd_files_run(const char* title, const mw_sd_row_t* rows, int count,
                           int initial, const char* empty, bool (*changed)(void));

// --- screen_tx.cpp ---
bool mw_screen_tx_run(const mw_tx_summary_t* s, uint64_t unlock_time);

// --- screen_qr.cpp ---
bool mw_screen_qr_show_run(const char* title, const char* ur_type,
                           const uint8_t* data, size_t len);
// task2 item 5: ONE static QR code of `text` (a wallet address), no UR
// animation. The text is also shown under the code so it can be compared.
bool mw_screen_qr_static_run(const char* title, const char* text);
// 0.3.86: the code of a web address, the address under it always in one line
// (without "https://", which every browser adds).
void mw_screen_qr_link_run(const char* title, const char* url);
// The same with a "Text" button: true when it was pressed.
bool mw_screen_qr_text_run(const char* title, const char* text);

// --- screen_pin.cpp (task2 item 6) ---
// Numeric keypad. Returns MW_OK with the digits in `out`, MW_ERR_ABORTED on
// cancel. `hint` is shown above the digits.
mw_err_t mw_screen_pin_run(const char* title, const char* hint, char* out,
                           size_t out_cap, bool mask);
// 2026-11-28: the same pad with a button `alt_label` (the tiny pad: OK with
// nothing typed); pressing it returns MW_OK with *alt_out true and `out`
// holding what was typed so far.
mw_err_t mw_screen_pin_run_alt(const char* title, const char* hint, char* out,
                               size_t out_cap, bool mask, const char* alt_label,
                               bool* alt_out);
// 0.3.9: the general large pad.
//   alt_label  a header key [<] caption [alt] [OK], laid out exactly like the
//              keyboard header, so the keyboard's [123] and the pad's [ABC]
//              sit on the same spot (the tiny 128x64 pad: OK with nothing
//              typed). It returns MW_OK, *alt_out true, `out` = the text so
//              far.
//   initial    the text the pad opens with (may be `out` itself); any
//              characters, digits are appended to it.
//   dot        a '.' key (one per number) for amounts.
//   format     0.3.45: a mask for dates and the like, e.g. "YYYY-MM": every
//              letter or digit is a place for one digit, anything else
//              ('-', '.', ' ', ':') is a separator the pad puts in by itself.
//              The not yet typed rest of the mask is shown after the value
//              ("2026-MM"), so the format is always on screen; no more
//              characters than the mask has.
// Up to out_cap - 1 characters (at most 256).
typedef struct {
    const char* title;
    const char* hint;
    bool        mask;
    bool        dot;
    const char* alt_label;
    const char* initial;
    const char* format;
} mw_pad_opts_t;
mw_err_t mw_screen_pad_run(const mw_pad_opts_t* o, char* out, size_t out_cap,
                           bool* alt_out);
// The critical-action gate: shows `body`, then a random 4-digit number the
// user has to type back on the keypad. true only when the number matched.
bool     mw_ui_confirm_code(const char* title, const char* body);
// mw_ui_confirm() with a check box `check` under the text; *checked is its
// start state and, on return, what the user left it at (whichever button).
bool     mw_ui_confirm_check(const char* title, const char* body, const char* ok,
                             const char* cancel, const char* check, bool* checked);
// "Too many attempts. Wait 1 h 05 min." for a lockout of `ms`.
void     mw_ui_lockout_text(uint32_t ms, char* out, size_t cap);
// 0.3.2: the progress page is up; the automatic "Please wait" page (run on
// the UI task only, see lvgl_port.cpp).
bool     mw_ui_progress_is_open(void);
bool     mw_ui_page_is_active(void);   // a page is on screen (a dialog, a scan)
void     mw_ui_busy_show_job(void);
void     mw_ui_busy_hide_job(void);
// Erases the device: the file storage first, then the NVS (the password
// record with its counter last, so a cut in between wipes again at the next
// start). Restarts; never returns.
void     mw_shell_wipe_device(void);
// 0.3.21: the same, shown as the password check (the wipe password).
void     mw_shell_wipe_device_quiet(void);
// Viewfinder + UR assembly progress. Returns true when the sequence completed:
// the payload (the CBOR byte string unwrapped) at buf[0..*len_out), the UR
// type in `type_out` (may be NULL).
bool mw_screen_qr_scan_run(const char* title, uint8_t* buf, size_t cap,
                           size_t* len_out, char* type_out, size_t type_cap);

// --- screen_settings.cpp ---
void mw_screen_settings_run(void);
// Also the recovery menu (flows.cpp, rollback_once.md): Firmware check
// (recovery: shows only) and the update from the SD card.
void mw_settings_firmware_check(bool recovery);
void mw_settings_fw_sd_update(void);
// 0.3.27: device backup to the SD card (Settings > Firmware, recovery menu).
void mw_settings_backup(void);
// 0.3.58: keep / check / remove the Chrome extension (wallet/ext_pack.h).
void mw_settings_ext(void);
// 0.3.75, the main menu: writes the archive to the card at once; when the
// device does not hold it, opens the menu above.
void mw_settings_ext_write(void);
// After the login: the zip flash.sh / flash.bat left in the second slot.
void mw_settings_ext_staged(void);
// Recovery mode while the password cannot be checked (its record is damaged,
// lost or from a newer firmware, or there is none): the backup menu with
// only this device's copies, check and restore, no password asked. Does
// nothing outside recovery mode or once the record reads as valid.
void mw_settings_backup_rescue(void);
// 0.3.28: the eFuse counter of wrong-password series (efuse_counter.h):
// Settings > Security, and the screen after a login that does not let the
// owner go on until the counter is off (mw_efc_must_turn_off()).
void mw_settings_efuse_counter(void);
void mw_settings_efc_force_off(void);
// Makes a copy after asking; true when a verified copy is on the card.
bool mw_settings_backup_create(void);
// TZ 8.1: the one-shot, IRREVERSIBLE eFuse HMAC key burn, behind a double
// confirmation that spells out what is burned and that it can never be
// changed without replacing the chip. Returns true when the key is
// provisioned by the time it returns (including "it already was").
bool mw_screen_efuse_provision_run(void);
// "KEY0  free" ... "KEY5  HMAC UP, no read  <- wallets": one line per eFuse
// key block, for the read-only Settings page and the "no free block" notice.
void mw_efuse_blocks_text(char* out, size_t cap);

#endif /* MW_UI_STRINGS_ONLY */

#ifdef __cplusplus
}
#endif
#endif