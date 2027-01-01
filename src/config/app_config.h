// Project-wide, board-independent settings.
#ifndef MW_APP_CONFIG_H
#define MW_APP_CONFIG_H

#define MW_FIRMWARE_VERSION      "0.3.89"
// 2026-12-01 (rollback_once.md): the format of what the firmware stores
// (password record, directories, wallet and key image files, settings).
// Raised whenever an older firmware could no longer read the files of a
// newer one; it goes into the firmware info (flags bits 4-7, 1..15), and
// Firmware check warns before starting an image with a lower one.
#define MW_DATA_FORMAT           1
// 2026-11-28 (SD update, docs/sd_update.md): an update from the card must
// have at least this epoch. Raised by hand after a security fix, so that no
// firmware from before the fix can be put back from the card, even one of a
// higher number on another branch. Not in eFuse (yet): a cable flash can
// still go back.
#ifndef MW_FW_SECURITY_EPOCH
#define MW_FW_SECURITY_EPOCH     0
#endif
#define MW_FIRMWARE_NAME         "Monero Cold Wallet"

// TZ 7.1. Per user (multi-user, v9): every user has a directory of its own.
#define MAX_WALLETS              64
// Accounts with their own password (Settings > Add account). Each account
// only sees its own wallets; nothing shows how many exist (security.md §4a).
// The device holds MW_USERS_SLOTS slots; how many accounts it takes is
// MW_USERS_MIN..MW_USERS_SLOTS, fixed per chip by its eFuse key.
// 2026-11: per flash layout (flash_layout.h; the build profile sets
// MW_FLASH_MB / MW_FLASH_AB): a slot takes about 84 KB of the storage
// (docs/flash_layouts.md), the 4 MB storages hold fewer of them
// (4ab: two accounts, each with up to MAX_WALLETS seeds).
// 2026-11-28: configure (USERS= in coldpunk.conf) can give a build FEWER
// slots, e.g. one account on a 4 MB board: more room for its key images, and
// no decoys. The build scripts write src/config/users_config.h (not in git)
// for the one layout they build; it defines nothing for any other layout.
// 0.3.79 (owner): the default on 8 and 16 MB is 16 slots (was 24); configure
// can still give up to MW_USERS_SLOTS_MOST, the most a layout ever holds. A
// device with 24 slots loses surely empty ones only (decoys_ensure).
#if !defined(MW_HOST_BUILD) && defined(__has_include)
#  if __has_include("users_config.h")
#    include "users_config.h"
#  endif
#endif
#if defined(MW_FLASH_MB) && MW_FLASH_MB == 4
#  if !defined(MW_FLASH_AB) || MW_FLASH_AB
#    define MW_USERS_SLOTS_MOST  2
#  else
#    define MW_USERS_SLOTS_MOST  12
#  endif
#else
#  define MW_USERS_SLOTS_MOST    24
#endif
#ifndef MW_USERS_SLOTS
#  if defined(MW_FLASH_MB) && MW_FLASH_MB == 4 && (!defined(MW_FLASH_AB) || MW_FLASH_AB)
#    define MW_USERS_MIN         2
#    define MW_USERS_SLOTS       2
#  elif defined(MW_FLASH_MB) && MW_FLASH_MB == 4
#    define MW_USERS_MIN         8
#    define MW_USERS_SLOTS       12
#  else
#    define MW_USERS_MIN         10
#    define MW_USERS_SLOTS       16
#  endif
#endif
#ifndef MW_USERS_MIN
#define MW_USERS_MIN             (MW_USERS_SLOTS * 2 / 3)
#endif
#define MW_USERS_MAX             MW_USERS_SLOTS
#define WALLET_NAME_LEN          32

// Typed into the password field, this erases the device (after one more
// confirmation). It can never be a password.
#ifndef MW_RESET_PHRASE
#define MW_RESET_PHRASE          "Reset My Device 1029384756"
#endif

// Wrong passwords (all accounts share one counter, security.md §4a):
//   up to MW_PW_FREE_TRIES        no delay
//   then                          1 min, doubling, at most MW_PW_MAX_DELAY_MS
//                                 (MW_PW_DELAY_AFTER_LOGIN_MS once any account
//                                 has logged in since the counter was cleared)
//   from MW_PW_CHILD_AT           a random PIN shown on screen must be typed
//                                 before each password
//   at MW_PW_WIPE_AT              everything is erased
// Any correct password clears the counter.
#ifndef MW_PW_WIPE_AT
#define MW_PW_WIPE_AT            50
#endif
#ifndef MW_PW_CHILD_AT
#define MW_PW_CHILD_AT           (MW_PW_WIPE_AT - 5)
#endif
// 0.3.22: from this many attempts left the login warns and asks before
// every password (until the random number of MW_PW_CHILD_AT takes over).
#ifndef MW_PW_WARN_LEFT
#define MW_PW_WARN_LEFT          5
#endif
// 0.3.22: the owner chooses the wipe limit in Settings (the default stays
// MW_PW_WIPE_AT). The random-number gate only exists for limits from
// MW_PW_CHILD_MIN_LIMIT on (the last MW_PW_WIPE_AT - MW_PW_CHILD_AT ones).
#define MW_PW_LIMIT_MIN          3
#define MW_PW_LIMIT_MAX          250
#define MW_PW_CHILD_MIN_LIMIT    15
#define MW_PW_FREE_TRIES         10
#define MW_PW_FIRST_DELAY_MS     (60u * 1000u)
#define MW_PW_MAX_DELAY_MS       (8u * 60u * 60u * 1000u)
#define MW_PW_DELAY_AFTER_LOGIN_MS (10u * 60u * 1000u)

// TZ 5.10: input buffers are wiped after this long without a keypress.
#define MW_INPUT_TIMEOUT_MS      (5 * 60 * 1000)
// TZ 4.2 settings screen: auto-lock timeout options (minutes).
#define MW_AUTOLOCK_DEFAULT_MIN  5

// 0.3.66 (owner, 2026-12-29): the login screens (the game, the password
// field) without a touch or a key for this many minutes switch the board off,
// where the hardware can (battery.h, mw_battery_can_power_off). 0 = never.
#ifndef MW_LOGIN_POWER_OFF_MIN
#define MW_LOGIN_POWER_OFF_MIN   5
#endif

// TZ 11.3
#define MW_MAX_KEYIMAGE_RECORDS  1000

// TZ 6.4: dice entropy. log2(6) = 2.585 bits per d6 throw, so 100 throws give
// ~258 bits - comfortably above the 256 bits a Monero seed needs.
#define MW_DICE_ROLLS_REQUIRED   100
#define MW_DICE_BITS_PER_ROLL_Q8 662     // 2.585 bits in Q8 fixed point
#define MW_DICE_PBKDF2_ROUNDS    2048    // PBKDF2-HMAC-SHA512 over the throws

// TZ 4.1: FreeRTOS task layout. Crypto runs on core 1, LVGL on core 0.
#define MW_UI_TASK_STACK         8192
#define MW_UI_TASK_PRIO          7
#define MW_UI_TASK_CORE          0
#define MW_CRYPTO_TASK_STACK     32768
#define MW_CRYPTO_TASK_PRIO      3
#define MW_CRYPTO_TASK_CORE      1

// TZ 4.1: minimum frame rate / input latency targets used by the self-test.
#define MW_TARGET_FPS            20
#define MW_MAX_INPUT_LATENCY_MS  100

// TZ 8.1: the eFuse key block of the wallet key is chosen at provisioning
// (the highest free one, BLOCK_KEY5 down) - see secure_storage.cpp.

// ---------------------------------------------------------------------------
// Exchange interfaces with the PC, chosen at compile time. 1 = built in,
// 0 = left out entirely (no code, nothing listens). Change them here or pass
// -DMW_USE_SERIAL=0 etc. as a build flag. At least one must stay on.
//
//   MW_USE_SERIAL  mwlink over a USB CDC port: with TinyUSB and "USB CDC On
//                  Boot: Disabled" (the profiles) the link's own port,
//                  started after the password (0.3.5); with CDC On Boot the
//                  core's `Serial`; without TinyUSB UART0. For tools/mwlink
//                  --serial.
//   MW_USE_HID     mwlink over USB HID (needs "USB Mode: USB-OTG").
//                  Used by MoneroPunkSigner.
//   MW_USE_SD      microSD file exchange, on boards whose header has
//                  HAS_SD 1 (ES3C28P, Touch-LCD-2). 0 also gives the
//                  display its own SPI bus back on shared-bus boards.
//
//   MW_USE_CAMERA  the camera: animated QR scanned from the wallet app
//                  (Feather), on boards whose header has HAS_CAMERA 1. The
//                  QR codes the device shows (address, view key) stay.
//   MW_USE_AUDIO   0.3.38: the sound link CPA1 (speaker + microphone,
//                  tools/docs/audio_link.md), on boards whose header has
//                  HAS_AUDIO 1 (ES3C28P). Started only from the wallet menu
//                  item "Обмен звуком".
//   MW_USE_BLE     0.3.39: the Bluetooth LE link CPB1 (tools/docs/ble_link.md),
//                  OFF by default (owner 2026-12-12: a radio is a new attack
//                  surface for a cold wallet). With 0 no NimBLE / controller
//                  code is linked. With 1 the radio is on only while the
//                  wallet menu item "Обмен по Bluetooth" is open, on boards
//                  whose header does not set HAS_BLE 0.
//
// With MW_USE_SERIAL 0 (the default) and "USB CDC On Boot: Disabled" no COM
// port appears at all; UART0 carries the text log.
//
// 2026-11-28: configure (LINKS= in coldpunk.conf) chooses them per build;
// the build scripts write src/config/links_config.h (not in git) when the
// choice is not the default (serial off, the rest on).
// ---------------------------------------------------------------------------
#if !defined(MW_HOST_BUILD) && defined(__has_include)
#  if __has_include("links_config.h")
#    include "links_config.h"
#  endif
#endif
#ifndef MW_USE_SERIAL
#define MW_USE_SERIAL 0
#endif
#ifndef MW_USE_HID
#define MW_USE_HID    1
#endif
#ifndef MW_USE_SD
#define MW_USE_SD     1
#endif
#ifndef MW_USE_CAMERA
#define MW_USE_CAMERA 1
#endif
#ifndef MW_USE_AUDIO
#define MW_USE_AUDIO  1
#endif
#ifndef MW_USE_BLE
#define MW_USE_BLE    0
#endif
// 0.3.44 (owner: "Ключи не должны попадать в psram"): where the LVGL pool
// (48 KB; seed words, typed passwords, PIN, view key text and QR live there
// while shown) and the LVGL draw buffer go. 1 = internal RAM, 0 = PSRAM.
// Internal RAM is too short for it next to Bluetooth (CONTEXT.md, 0.3.39),
// so BLE builds keep PSRAM; there every closed page has the pool's free
// blocks and the draw buffer wiped (mw_ui_secret_scrub, lvgl_port.cpp).
#ifndef MW_LVGL_POOL_INTERNAL
#  if MW_USE_BLE
#    define MW_LVGL_POOL_INTERNAL 0
#  else
#    define MW_LVGL_POOL_INTERNAL 1
#  endif
#endif
// 0.3.45 (owner: "Доделай отсутствие ключей в psram"): with the new
// lv_conf.h (LV_STDLIB_CUSTOM) LVGL has no pool any more; each of its
// blocks comes from internal RAM while this much internal RAM stays free
// after it, else from PSRAM, and is wiped when freed (src/hal/ui_heap.c).
// Bluetooth builds keep the radio's start threshold free, so LVGL uses only
// what is left above it and goes to PSRAM while the radio is on. The same
// rule decided the draw buffer too (0.3.45; 0.3.47: Bluetooth builds keep it in PSRAM). MW_LVGL_POOL_INTERNAL above is
// only for a 0.3.44 lv_conf.h (one pool).
// 0.3.48 (owner: "В обычной памяти хранить только ключи шифрования. Все
// остальное не представляет интереса. Буфер экрана затирать после каждой
// смены экрана. Вообще затирать память после того как она не нужна"):
// LVGL blocks go to PSRAM first (wiped at every free), the draw buffer is
// PSRAM (wiped after every change of screen). 1 / 1 bring back the 0.3.45
// internal-RAM placement.
#ifndef MW_LVGL_HEAP_PSRAM
#define MW_LVGL_HEAP_PSRAM 1
#endif
#ifndef MW_DRAW_BUF_INTERNAL
#define MW_DRAW_BUF_INTERNAL 0
#endif
#ifndef MW_LVGL_INTERNAL_RESERVE
#  if MW_USE_BLE
#    define MW_LVGL_INTERNAL_RESERVE (MW_BLE_MIN_FREE_INTERNAL + 8u * 1024u)
#  else
#    define MW_LVGL_INTERNAL_RESERVE (32u * 1024u)
#  endif
#endif
// Largest draw buffer taken from internal RAM (pixels, RGB565): 24 KB.
#ifndef MW_DRAW_BUF_INTERNAL_MAX_PX
#define MW_DRAW_BUF_INTERNAL_MAX_PX 12288u
#endif
// ble_link.md §4.4: visible for 120 s without a connection.
#ifndef MW_BLE_ADV_S
#define MW_BLE_ADV_S  120
#endif
// §2.2: the controller needs internal RAM; refuse to start below this.
// 0.3.39 estimate (sdkconfig of core 3.3.11): msys 12x256 + 24x320 = 11 KB,
// HCI events ~3 KB, ACL buffers ~6 KB, host task 5 KB, our worker 12 KB,
// controller dynamic part ~25-30 KB = ~60 KB, plus room for the UI after
// it. Was 96 KB (too cautious: refused on a real board), then 80 KB. The
// worker stack must stay internal (it touches flash, see ble_nimble.cpp) and
// is 12 KB now. 2026-12-13 board: with Bluetooth on only 16 KB of internal
// RAM (8 KB block) was left and sealing the key image cache failed, so the
// threshold keeps ~28 KB for the rest (LittleFS, AES DMA, UI): 100 KB.
// More buffers moved to PSRAM for it (HID ring, log ring, sign scratch,
// unsigned-tx parse records: ~25 KB).
#ifndef MW_BLE_WORKER_STACK
#define MW_BLE_WORKER_STACK 12288
#endif
#ifndef MW_BLE_MIN_FREE_INTERNAL
#define MW_BLE_MIN_FREE_INTERNAL (100u * 1024u)
#endif
// §8.3: upper limit of the device speaker, % of full scale (70 % = -9 dBFS RMS).
#ifndef MW_AUDIO_MAX_VOL_PCT
#define MW_AUDIO_MAX_VOL_PCT  70
#endif

// TZ 8.4: no networking is ever compiled in. (0.3.39: the BLE link of
// MW_USE_BLE is the owner's explicit, opt-in exception, built only with
// LINKS=...,ble; Wi-Fi and Classic Bluetooth stay out.)
#if defined(MW_ENABLE_WIFI) || defined(MW_ENABLE_BT)
#error "Air-gapped build: Wi-Fi/BT must not be enabled"
#endif

// Default network. Switch to MW_NET_STAGENET for the TZ 13.6 test campaign.
#ifndef MW_DEFAULT_NETWORK
#define MW_DEFAULT_NETWORK MW_NET_MAINNET
#endif

// Seed input mode selector (referenced by board_config.h). A board header
// sets DEFAULT_SEED_INPUT_MODE to one of these (KEYBOARD_FULL /
// KEYBOARD_SCROLL work too since 0.3.6; any other value stops the build).
// It is the keyboard of a device with no saved settings yet; Settings ->
// Keyboard changes it afterwards.
#define SEED_INPUT_AUTO      0
#define SEED_INPUT_FULL_KB   1
#define SEED_INPUT_SCROLL_KB 2

#endif
