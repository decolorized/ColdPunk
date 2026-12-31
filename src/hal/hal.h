// Hardware abstraction layer. Every board-specific detail is reached through
// this header; board_config.h only supplies pin numbers and feature flags
// (TZ 2.1 - no auto-detection).
#ifndef MW_HAL_H
#define MW_HAL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---------------- display --------------------------------------------------
#define DISPLAY_ILI9341 1
#define DISPLAY_ST7789  2
#define DISPLAY_ST7701S 3
#define DISPLAY_GC9A01  4
#define DISPLAY_ILI9488 5
#define DISPLAY_SSD1306 6
#define DISPLAY_SH1106  7
#define DISPLAY_AXS15231B 8   // QSPI, built-in touch (Waveshare ESP32-S3-Touch-LCD-3.5B)
// 0.3.54.  ST7735S used to have no number: "#if DISPLAY_DRIVER ==
// DISPLAY_ST7735S" only worked because an unknown name reads as 0.
#define DISPLAY_ST7735S   9
#define DISPLAY_ST7796    10  // SPI 320x480 (Waveshare ESP32-S3-Touch-LCD-3.5)
#define DISPLAY_RM67162   11  // AMOLED over QSPI (LILYGO T-Display-S3 AMOLED)
#define DISPLAY_ST7789_P8 12  // ST7789 on an 8-bit i80 bus (LILYGO T-Display-S3)
#define DISPLAY_CO5300    13  // 0.3.57: AMOLED over QSPI (Waveshare ESP32-S3-Touch-AMOLED-2.16)

// ---------------- touch ----------------------------------------------------
#define TOUCH_NONE    0
#define TOUCH_FT6336G 1
#define TOUCH_FT6236  2
#define TOUCH_CST816S 3
#define TOUCH_GT911   4
#define TOUCH_XPT2046 5
#define TOUCH_AXS15231B 6     // touch half of the AXS15231B, I2C 0x3B
#define TOUCH_CST328  7       // 0.3.54: I2C 0x1A, 16-bit registers (Waveshare 2.8)
#define TOUCH_CST9220 8       // 0.3.57: I2C 0x5A, CST92xx family (Waveshare AMOLED 2.16)
// CST816D / CST816T use the CST816S register map (0x15, regs 0x01..0x06).
#define TOUCH_CST816D TOUCH_CST816S
#define TOUCH_CST816T TOUCH_CST816S

typedef struct {
    uint16_t width, height;
    uint8_t  rotation;
    bool     monochrome;
    bool     has_touch;
    bool     has_buttons;
    bool     has_encoder;
    bool     has_sd;
    bool     has_camera;
    bool     has_usb;
    bool     has_psram;
    uint32_t psram_size_mb;
    const char* board_name;
    bool     has_audio;      // 0.3.38: codec + speaker + mic, sound link CPA1
} mw_hal_caps_t;

const mw_hal_caps_t* mw_hal_caps(void);

mw_err_t mw_hal_init(void);          // clocks, PSRAM, TRNG, display, inputs
void     mw_hal_deinit(void);

// ---------------- display --------------------------------------------------
mw_err_t mw_display_init(void);
void     mw_display_backlight(uint8_t percent);   // 0..100
// LVGL flush callback plumbing lives in ui/lvgl_port.cpp; the HAL only exposes
// the raw blit so the port stays driver-agnostic.
void     mw_display_blit(int16_t x, int16_t y, int16_t w, int16_t h,
                         const uint16_t* pixels);
void     mw_display_wait_dma(void);

// ---------------- input ----------------------------------------------------
typedef enum {
    MW_BTN_NONE = 0, MW_BTN_UP, MW_BTN_DOWN, MW_BTN_LEFT, MW_BTN_RIGHT,
    MW_BTN_SELECT, MW_BTN_BACK
} mw_button_t;

typedef struct {
    bool     pressed;
    uint16_t x, y;
} mw_touch_state_t;

mw_err_t mw_touch_init(void);
bool     mw_touch_read(mw_touch_state_t* out);
mw_err_t mw_touch_calibrate(int32_t coeffs[6]);   // persisted in NVS

mw_err_t mw_buttons_init(void);
// Bitmask of currently pressed buttons, bit index = mw_button_t value.
uint32_t mw_buttons_read(void);
// Bitmask of the buttons the board actually has wired (same bit layout).
// A board without LEFT/RIGHT (4-button boards) gets the linear keyboard
// navigation of src/ui/keyboard_nav.h.
uint32_t mw_buttons_present(void);
// Encoder delta since the last call (0 when no encoder).
int32_t  mw_encoder_read(void);

// ---------------- storage --------------------------------------------------
mw_err_t mw_sd_init(void);
bool     mw_sd_present(void);
mw_err_t mw_sd_read_file(const char* path, uint8_t* buf, size_t cap, size_t* len);
mw_err_t mw_sd_write_file(const char* path, const uint8_t* buf, size_t len);
mw_err_t mw_sd_list(const char* dir, char (*names)[64], int max, int* count);
// Format SD (0.3.31, owner's order): 1. the card's ERASE over the whole
// card; 2. the whole card read back, every sector must be all 0x00 or all
// 0xFF (cards give either after an erase); 3. the whole card written with
// random data (ChaCha20 DRBG seeded from the hardware TRNG, reseeded with
// fresh TRNG entropy every 64 MB); 4. a fresh FAT (f_mkfs) and mount.
// prog() returning false (Cancel) skips what is left of 2 and 3; the FAT is
// always made. A cut (power) before 4 leaves a card without a file system:
// mw_sd_init_formatting() handles that one.
enum { MW_SD_FMT_ERASE = 0, MW_SD_FMT_VERIFY, MW_SD_FMT_RANDOM, MW_SD_FMT_MKFS };
// stage MW_SD_FMT_*, permille 0..1000; false: skip the rest of 2 and 3.
typedef bool (*mw_sd_format_prog_fn)(int stage, int permille);
typedef struct {
    uint32_t sectors;          // card size (512-byte sectors)
    bool     erased;           // the card's ERASE ran over the whole card
    bool     verified;         // every sector was read back
    uint32_t checked;          // sectors read back
    uint32_t nonblank;         // of them, neither all 0x00 nor all 0xFF
    uint32_t first_nonblank;   // the first such sector (nonblank > 0)
    uint32_t read_errors;      // blocks that could not be read
    bool     random_full;      // every sector written with random data
    uint32_t random_written;   // sectors written with random data
    uint32_t write_errors;     // blocks that could not be written
    uint32_t reseed_fails;     // TRNG reseeds refused by the health tests
    // 0.3.32: details for the debug page shown after the format.
    uint8_t  bus;              // MW_SD_BUS_*
    uint8_t  card_type;        // MW_SD_CARD_*
    uint32_t bus_khz;          // bus clock of the mount
    char     card_name[8];     // CID product name (SDMMC), "" otherwise
    uint8_t  card_mfg;         // CID manufacturer id (SDMMC)
    uint32_t buf_sectors;      // sectors per read / write
    int32_t  erase_err;        // mw_err_t of the erase (0 = MW_OK)
    uint32_t erase_cmds;       // ERASE ranges sent (256 MB each)
    uint32_t erase_fail_at;    // first sector of the range that failed
    uint32_t zero_sectors;     // blank sectors read as all 0x00
    uint32_t ff_sectors;       // blank sectors read as all 0xFF
    uint32_t first_read_error; // sector (read_errors > 0)
    uint32_t first_write_error;// sector (write_errors > 0)
    uint32_t reseeds;          // TRNG reseeds done (incl. the first)
    int8_t   cancel_stage;     // MW_SD_FMT_* where Cancel was pressed, -1 none
    int16_t  cancel_permille;  // progress of that stage then
    int32_t  mkfs_fr;          // FatFS f_mkfs result (0 = FR_OK), -1 not run
    int32_t  mount_err;        // mount after f_mkfs (0 = MW_OK), -1 not run
    uint8_t  fs_type;          // FatFS FS_FAT12/16/32/EXFAT (1..4), 0 unknown
    uint32_t cluster_bytes;    // of the new volume
    uint64_t free_bytes;       // of the new volume after the mount
    uint32_t ms_erase, ms_verify, ms_random, ms_mkfs;   // time of each step
} mw_sd_format_report_t;
enum { MW_SD_BUS_UNKNOWN = 0, MW_SD_BUS_SDMMC4, MW_SD_BUS_SDMMC1, MW_SD_BUS_SPI };
enum { MW_SD_CARD_UNKNOWN = 0, MW_SD_CARD_MMC, MW_SD_CARD_SDSC, MW_SD_CARD_SDHC };
mw_err_t mw_sd_format(void);
mw_err_t mw_sd_format_ex(mw_sd_format_prog_fn prog, mw_sd_format_report_t* rep);
// Mounts a card that has no (or a broken) file system by letting the mount
// create a FAT; only for Settings > Format SD. MW_OK: mounted.
mw_err_t mw_sd_init_formatting(void);
// false only when the board's card-detect pin says the slot is empty (true
// on boards without one: a card may be there and just not mount).
bool     mw_sd_present_raw(void);
mw_err_t mw_sd_unlink(const char* path);
// (The block-level API that USB mass storage used to need is gone: the card
// is only ever a file courier now - task2 item 2.)

// ---------------- camera (TZ 3.7 QR scanning) ------------------------------
// Grayscale frames are enough for QR decoding and a quarter of the RAM of
// RGB565. The frame buffer is owned by the driver and stays valid until the
// next mw_camera_capture() call.
typedef struct {
    const uint8_t* data;     // 8-bit grayscale, row-major
    uint16_t       width;
    uint16_t       height;
} mw_camera_frame_t;

mw_err_t mw_camera_init(void);
void     mw_camera_deinit(void);
// Returns MW_ERR_NOT_SUPPORTED when HAS_CAMERA is 0.
mw_err_t mw_camera_capture(mw_camera_frame_t* out);
// Downscaled preview for the viewfinder, as RGB565 for direct blitting.
mw_err_t mw_camera_preview(uint16_t* out, uint16_t w, uint16_t h);

// ---------------- power ----------------------------------------------------
// 0.3.57: how the board measures its battery (BATTERY_DRIVER in boards/*.h).
#define BATTERY_NONE    0
#define BATTERY_ADC     1        // resistor divider on BATTERY_ADC_PIN
#define BATTERY_AXP2101 2        // X-Powers AXP2101 PMU on I2C (0x34)
int  mw_battery_percent(void);   // -1: no gauge, or no battery fitted
bool mw_usb_connected(void);

// ---------------- misc -----------------------------------------------------
uint32_t mw_millis(void);
void     mw_delay_ms(uint32_t ms);
void     mw_reboot(void);
// Factory reset: wipes NVS (including all wallets) and reboots (TZ 4.2).
void     mw_factory_reset(void);

// ---------------- crash diagnostics ----------------------------------------
// Why this boot happened (esp_reset_reason() folded into a small enum that
// the USB link reports in INFO byte 92 and mwlink.py names).
enum {
    MW_RESET_UNKNOWN   = 0,
    MW_RESET_POWERON   = 1,
    MW_RESET_EXTERNAL  = 2,    // reset pin
    MW_RESET_SOFTWARE  = 3,    // esp_restart(): reboot, factory reset, OTA
    MW_RESET_PANIC     = 4,    // exception / abort (stack overflow included)
    MW_RESET_INT_WDT   = 5,
    MW_RESET_TASK_WDT  = 6,
    MW_RESET_WDT       = 7,    // other watchdogs
    MW_RESET_DEEPSLEEP = 8,
    MW_RESET_BROWNOUT  = 9,
    MW_RESET_USB       = 10,   // USB peripheral / JTAG reset
    MW_RESET_OTHER     = 11
};
uint8_t  mw_hal_reset_reason(void);

// Breadcrumb: what the crypto task is doing right now. Kept in RTC memory
// that survives a panic or watchdog reset (not a power cycle). Only these
// enums and a stack figure are stored, never data.
enum {
    MW_CRUMB_OP_NONE       = 0,
    MW_CRUMB_OP_SIGN       = 1,    // unsigned tx -> signed tx
    MW_CRUMB_OP_KEYIMAGES  = 2,    // outputs -> key images
    MW_CRUMB_OP_WALLET     = 3,    // opening / creating a wallet
    MW_CRUMB_OP_EXPORT     = 4,    // address / view-only export
    MW_CRUMB_OP_BLE_OFF    = 5     // 0.3.78: switching Bluetooth off, MW_BLE_OFF_STEP_*
};
enum {
    MW_CRUMB_STAGE_NONE    = 0,
    MW_CRUMB_STAGE_LOAD    = 1,    // decrypting / parsing the input
    MW_CRUMB_STAGE_INSPECT = 2,    // review before the user confirms
    MW_CRUMB_STAGE_KEYS    = 3,    // key derivation / key images
    MW_CRUMB_STAGE_CLSAG   = 4,
    MW_CRUMB_STAGE_BPP     = 5,    // Bulletproofs+
    MW_CRUMB_STAGE_SEAL    = 6,    // encrypting the result
    MW_CRUMB_STAGE_OUTPUT  = 7     // handing the result to the PC / QR
};
// Stages of MW_CRUMB_OP_BLE_OFF.
enum {
    MW_BLE_OFF_STEP_CLOSE  = 1,    // telling the PC, dropping the connection
    MW_BLE_OFF_STEP_HOST   = 2,    // stopping the NimBLE host
    MW_BLE_OFF_STEP_TASK   = 3,    // waiting for the host task
    MW_BLE_OFF_STEP_DEINIT = 4,    // freeing the stack, controller off
    MW_BLE_OFF_STEP_FREE   = 5,    // our worker and buffers
    MW_BLE_OFF_STEP_AFTER  = 6     // Bluetooth is off, back in the menus
};
// Records op/stage and the calling task's minimum free stack.
void     mw_hal_crumb_set(uint8_t op, uint8_t stage);
void     mw_hal_crumb_clear(void);
// The crumb that was set when the previous run crashed (panic, watchdog or
// brownout), captured in mw_hal_init(). False when the last reset was not a
// crash or nothing was recorded.
bool     mw_hal_last_crash(uint8_t* op, uint8_t* stage);
// Minimum free stack of the crashed task at its last crumb, bytes (0 = not
// known). Valid only when mw_hal_last_crash() returns true.
uint32_t mw_hal_last_crash_stack_free(void);
// 0.3.78: reset reason, exception name and code addresses of that crash (no
// data, no register values): "r4 LoadProhibited 4200ABCD 4037...".
void     mw_hal_last_crash_detail(char* out, size_t cap);
// Forgets the last crash once it has been reported to the user.
void     mw_hal_last_crash_forget(void);
// Minimum free stack of the calling task so far, bytes (UINT32_MAX on host).
uint32_t mw_stack_free_min(void);
#ifdef MW_HOST_BUILD
// Host tests: acts like a boot after a reset of kind `reason` (MW_RESET_*).
void     mw_host_simulate_reset(uint8_t reason);
#endif

#ifdef __cplusplus
}
#endif
#endif
