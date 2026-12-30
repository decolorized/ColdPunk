// ============================================================================
// Firmware update from the SD card (2026-11-28, docs/sd_update.md).
//
// The file on the card is the firmware image signed for Secure Boot V2 -
// exactly what espsecure sign-data --version 2 writes (build-update.sh):
//
//   [0, L)        the app image (esptool elf2image --secure-pad-v2), L a
//                 multiple of 4096; somewhere in it one mw_fw_info_t
//   [L, L+4096)   the signature sector: 1 to 3 signature blocks of 1216
//                 bytes, the rest 0xFF
//
// Signature block (all little-endian):
//   0     1    magic 0xE7                 1  1    version 0x02
//   2     2    reserved                   4  32   SHA-256 of [0, L)
//   36    384  RSA-3072 modulus n         420 4   exponent e (65537)
//   424   384  R^2 mod n (R = 2^3072)     808 4   -n^-1 mod 2^32
//   812   384  RSA-PSS signature (SHA-256, MGF1, salt 32)
//   1196  4    CRC-32 of bytes 0..1195    1200 16 zeros
// The key digest (what Secure Boot keeps in eFuse) is SHA-256 of the 776
// bytes 36..811.
//
// This file is the part without hardware (host tests: test_fw_update.c):
// the check of a whole file fed in pieces, the RSA-PSS check (an own
// implementation: Montgomery multiplication with the block's R^2 and -n^-1)
// and the rules which image this device takes. fw_update_esp32.cpp writes it
// to the other firmware slot and switches over.
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_WALLET_FW_UPDATE_H
#define MW_WALLET_FW_UPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../crypto/hash.h"
#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MW_FW_SECTOR      4096u
#define MW_FW_SIG_BLOCK   1216u
#define MW_FW_SIG_MAX     3
#define MW_FW_KEY_LEN     776u
#define MW_FW_RSA_BYTES   384u

// ---- what every image says about itself --------------------------------------
// A const struct in the image (fw_update_esp32.cpp). The magic is found by a
// scan of the whole image; it must be there exactly once. The code that looks
// for it keeps the magic inverted, so the image holds no second copy.
#define MW_FW_INFO_VER    1u
typedef struct {
    uint8_t  magic[16];
    uint32_t info_ver;       // MW_FW_INFO_VER
    uint32_t epoch;          // MW_FW_SECURITY_EPOCH: never goes back
    uint8_t  flash_mb;       // MW_FLASH_MB of the build
    uint8_t  ab;             // MW_FLASH_AB
    uint8_t  flags;          // MW_FW_FLAG_* (0 in images before 0.3.19)
    uint8_t  users;          // MW_USERS_SLOTS (2026-11-28; 0 in older images)
    char     version[16];    // MW_FIRMWARE_VERSION, "a.b.c"
    char     board[32];      // BOARD_NAME
    uint32_t end;            // MW_FW_INFO_END
} mw_fw_info_t;
// A const initializer, so nothing computed: the end mark only.
#define MW_FW_INFO_END    0x444E4546u   // "FEND"
// flags (2026-12-01, tools/docs/rollback_once.md):
//   bit 0     the image understands the "start once" record and recovery
//             mode: started from the other slot it does not confirm itself,
//             so any restart returns to the firmware that started it;
//   bits 4-7  MW_DATA_FORMAT of the build (0: unknown, an older image).
#define MW_FW_FLAG_ONCE        0x01u
#define MW_FW_FLAG_FMT_SHIFT   4
#define MW_FW_INFO_FMT(i)      ((unsigned)((i)->flags >> MW_FW_FLAG_FMT_SHIFT) & 0x0Fu)

extern const uint8_t mw_fw_info_magic_inv[16];   // ~magic
void     mw_fw_info_seal(mw_fw_info_t* i);       // fills magic, version and end
bool     mw_fw_info_valid(const mw_fw_info_t* i);
// "a.b.c" -> a<<16 | b<<8 | c; 0 for anything else.
uint32_t mw_fw_version_num(const char* v);

// ---- the signature block -------------------------------------------------------
typedef struct {
    uint8_t image_digest[32];
    uint8_t key[MW_FW_KEY_LEN];      // n, e, R^2, -n^-1 as in the block
    uint8_t sig[MW_FW_RSA_BYTES];
    uint8_t key_digest[32];          // SHA-256 of key
} mw_sbv2_t;
// Magic, version and CRC. MW_ERR_MAGIC: not a signature block.
mw_err_t mw_sbv2_parse(const uint8_t blk[MW_FW_SIG_BLOCK], mw_sbv2_t* out);
// RSA-3072-PSS (SHA-256, MGF1, salt 32) of hash under the block's key.
// MW_OK or MW_ERR_SIGNATURE (MW_ERR_FORMAT: the key is not usable).
mw_err_t mw_sbv2_verify(const mw_sbv2_t* b, const uint8_t hash[32]);

// ---- the check of a whole file -------------------------------------------------
typedef enum {
    MW_FW_OK = 0,
    MW_FW_NOT_IMAGE,     // no ESP32-S3 app image / wrong size
    MW_FW_TOO_BIG,       // larger than the firmware slot
    MW_FW_NO_SIG,        // no signature sector
    MW_FW_BAD_SIG,       // signature or image hash wrong (damaged or altered)
    MW_FW_UNKNOWN_KEY,   // signed, but not with this device's key
    MW_FW_NO_INFO,       // signed with the right key but no (or two) info
    MW_FW_OTHER_BOARD,
    MW_FW_OTHER_LAYOUT,  // built for another flash layout
    MW_FW_OLDER,         // older than the running firmware
    MW_FW_SAME,          // the same version (only with "reinstall")
    MW_FW_EPOCH,         // security epoch below this device's
    MW_FW_NO_KEY,        // this device has no update key: updates are off
    MW_FW_OTHER_USERS,   // not returned since 2026-11-29 (the slots are not compared)
} mw_fw_why_t;

typedef struct {
    mw_fw_why_t  why;
    mw_fw_info_t info;              // valid from MW_FW_OTHER_BOARD on
    uint8_t      file_sha[32];      // SHA-256 of the whole file (SHA256SUMS)
    uint8_t      key_digest[32];    // of the block that verified
    size_t       len;               // file length
} mw_fw_result_t;

// What this device is.
typedef struct {
    const char* version;            // MW_FIRMWARE_VERSION
    const char* board;              // BOARD_NAME
    uint32_t    epoch;
    uint8_t     flash_mb;
    bool        ab;
    uint8_t     users;              // MW_USERS_SLOTS (shown, not compared)
    size_t      slot;               // size of the slot the file goes to (all of it)
    bool        inplace;            // one firmware slot: the update overwrites
                                    // the running firmware (2026-11-29, own risk)
    const uint8_t (*keys)[32];      // accepted key digests
    int         nkeys;
} mw_fw_self_t;

// Fed in any pieces, in order. The scan buffer is inside the struct (about
// 4.5 KB); keep it off small stacks.
typedef struct {
    size_t        total, pos;
    mw_sha256_ctx img, file;
    uint8_t       head[16];
    uint8_t       sig[MW_FW_SIG_MAX * MW_FW_SIG_BLOCK];
    uint8_t       win[sizeof(mw_fw_info_t) - 1 + 256];
    size_t        win_len;
    int           found;
    mw_fw_info_t  info;
} mw_fw_verify_t;

void mw_fw_verify_init(mw_fw_verify_t* v, size_t total);
void mw_fw_verify_feed(mw_fw_verify_t* v, const uint8_t* data, size_t len);
// After all `total` bytes: the verdict. `reinstall` allows MW_FW_SAME.
void mw_fw_verify_finish(mw_fw_verify_t* v, const mw_fw_self_t* self,
                         bool reinstall, mw_fw_result_t* out);
// A quick look at a file before it is read in full (the list on screen):
// the first bytes and the size. MW_FW_OK or NOT_IMAGE / TOO_BIG.
mw_fw_why_t mw_fw_precheck(const uint8_t* head, size_t head_len, size_t total,
                           size_t slot);
// The rules alone (info already checked): board, layout, account slots,
// epoch, version. The number of account slots changes only by cable (the
// flash scripts check what it does to the board), never from the card.
mw_fw_why_t mw_fw_admit(const mw_fw_info_t* img, const mw_fw_self_t* self,
                        bool reinstall);

// ---- reading the file and writing the slot ----------------------------------------
// The device (fw_update_esp32.cpp) reads the card and writes the other
// firmware slot through these; the host tests use RAM. Every function
// returns MW_OK or an error.
typedef struct {
    void* ctx;
    mw_err_t (*src_rewind)(void* ctx);                        // to the file start
    mw_err_t (*src_read)(void* ctx, uint8_t* buf, size_t cap, size_t* got);
    mw_err_t (*dst_begin)(void* ctx, size_t len);             // erase the slot
    mw_err_t (*dst_write)(void* ctx, const uint8_t* buf, size_t len);   // in order
    mw_err_t (*dst_finish)(void* ctx);                        // all written
    mw_err_t (*dst_read)(void* ctx, size_t off, uint8_t* buf, size_t len);
    void     (*dst_abort)(void* ctx);                         // slot left unusable
    void     (*progress)(void* ctx, int percent);             // may be NULL
} mw_fw_io_t;

// Step 1, nothing written: the whole file is read and checked.
// MW_OK with out->why the verdict (only MW_FW_OK may go on); an error when
// the file could not be read to its end.
mw_err_t mw_fw_check_file(const mw_fw_io_t* io, size_t len, const mw_fw_self_t* self,
                          bool reinstall, mw_fw_result_t* out);
// Step 2, after the confirmation: the file into the slot, then the slot read
// back and checked once more; it must be the very file of step 1 (`file_sha`).
// MW_OK: the slot holds it and can be made the boot slot. MW_ERR_CHECKSUM:
// what the slot holds is not that file (out->why says why); MW_ERR_IO: a
// read or write failed. On any error the slot has been given up (dst_abort).
mw_err_t mw_fw_install(const mw_fw_io_t* io, size_t len, const mw_fw_self_t* self,
                       bool reinstall, const uint8_t file_sha[32], mw_fw_result_t* out);

// ---- on the device only (fw_update_esp32.cpp) --------------------------------------
// Why an update from the card is not possible on this device (MW_FW_OK: it is):
// MW_FW_NO_KEY (no key: a build without keys/, or secure boot without a
// digest), MW_FW_OTHER_LAYOUT (no slot found at all).
// 2026-11-29 (owner): on a layout with ONE firmware slot it is possible at
// the user's own risk (mw_fw_inplace): the file is read into PSRAM and
// checked there, and only then written over the running firmware. A power
// cut during that write leaves nothing that starts (cable flash only).
mw_fw_why_t mw_fw_sd_possible(void);
bool        mw_fw_inplace(void);
// This firmware: its info (the one in the image) and the rules for the
// update (keys, slot size).
const mw_fw_info_t* mw_fw_self_info(void);
void     mw_fw_self(mw_fw_self_t* out);
// The update files on the card: *.bin in the root and in /update whose start
// passes mw_fw_precheck() for this slot. The card must be mounted
// (mw_sd_ensure); the caller releases it.
#define MW_FW_LIST_MAX 16
typedef struct {
    char     path[128];
    char     name[64];
    uint32_t size;
} mw_fw_file_t;
int      mw_fw_list(mw_fw_file_t* out, int max);
// The two steps above for a file on the card. progress: 0..100.
mw_err_t mw_fw_sd_check(const char* path, bool reinstall, void (*progress)(int),
                        mw_fw_result_t* out);
mw_err_t mw_fw_sd_install(const char* path, bool reinstall, const uint8_t file_sha[32],
                          void (*progress)(int), mw_fw_result_t* out);
// Makes the written slot the boot slot and remembers the old version for the
// next start. MW_OK: restart now. In place (mw_fw_inplace): writes the
// checked copy from PSRAM over the running firmware and restarts by itself;
// it returns only with an error found before the first byte is erased.
mw_err_t mw_fw_activate(const mw_fw_result_t* r);

// After the update: the new firmware is on trial until the first correct
// password (mw_fw_boot_confirm); a restart before that goes back to the old
// one. The notes for the screen: what happened at the last update.
typedef enum {
    MW_FW_NOTE_NONE = 0,
    MW_FW_NOTE_UPDATED,      // this firmware came from the card and runs
    MW_FW_NOTE_ROLLED_BACK,  // the new one did not start; this old one is back
} mw_fw_note_t;
void         mw_fw_boot_confirm(void);
// 0.3.66: this firmware is on trial (not confirmed yet): a power-off now
// would bring the old one back.
bool         mw_fw_on_trial(void);
// Once per update: the note and the two versions (from, to).
mw_fw_note_t mw_fw_boot_note(char from[16], char to[16]);

// ---- the two slots, start once, recovery mode (2026-12-01) -------------------------
// tools/docs/rollback_once.md. Settings -> Firmware check shows both slots
// and can start the other firmware once (it then runs in recovery mode; any
// restart brings this one back) or, when that firmware is older than the
// feature, switch over for good. Holding BOOT for a minute while the device
// is locked does the "once" without a password (or, when the other slot
// cannot, starts this firmware in recovery mode).
// Recovery mode: after the password only a small menu (firmware check, SD
// update, back / keep), no wallet files are read and nothing in the storage
// is changed beyond the password attempt counter.
typedef struct {
    bool         present;      // the slot is in the partition table
    bool         image_ok;     // a valid image (checksum and hash)
    bool         has_info;     // its mw_fw_info_t found exactly once
    bool         running;
    bool         next_boot;    // the bootloader takes it at the next start
    bool         trial;        // started but not confirmed yet (PENDING_VERIFY)
    char         label[17];
    uint32_t     address;
    mw_fw_info_t info;         // valid when has_info
} mw_fw_slot_t;
typedef struct {
    mw_fw_slot_t run, other;   // other.present false: one firmware slot
} mw_fw_slots_t;
// Reads both slots (the other one is verified and scanned: about a second).
mw_err_t mw_fw_slots(mw_fw_slots_t* out);

typedef enum {
    MW_FW_GO_ONCE = 0,         // start once (the other image has MW_FW_FLAG_ONCE)
    MW_FW_GO_FOREVER,          // only for good (an image older than the flag)
    MW_FW_GO_NO_SLOT,          // one firmware slot
    MW_FW_GO_EMPTY,            // no valid image there
    MW_FW_GO_NO_INFO,          // no ColdPunk info (0.3.6 or older, or foreign)
    MW_FW_GO_BOARD,            // built for another board
    MW_FW_GO_LAYOUT,           // built for another flash layout
    MW_FW_GO_EPOCH,            // lower security epoch
    MW_FW_GO_TRIAL,            // this firmware is on trial itself: a restart returns anyway
} mw_fw_go_t;
mw_fw_go_t mw_fw_other_go(const mw_fw_slots_t* s);
// Make the other slot the boot slot. once: with the record that starts it in
// recovery mode, once. MW_OK: restart now (mw_reboot).
mw_err_t mw_fw_start_other(bool once);
// This firmware in recovery mode at the next start. MW_OK: restart now.
mw_err_t mw_fw_start_recovery_here(void);

// This start runs in recovery mode (the record is read and erased at the
// first call; mw_shell_run calls it before anything else).
bool mw_fw_recovery(void);
// Recovery mode with the firmware that started it still there: a restart
// goes back to it (version in `to`, may be NULL).
bool mw_fw_recovery_way_back(char to[16]);
// Recovery mode: keep this firmware (confirms it). MW_OK: restart now.
mw_err_t mw_fw_recovery_keep(void);

// BOOT held for a minute: the "once" above without a password. The shell
// arms it while nobody is logged in; the UI task polls it.
void mw_fw_rescue_arm(bool on);
void mw_fw_rescue_poll(void);

// "AB12 CD34 ..." groups of 4 hex digits (out: at least 80 bytes for 32).
void mw_fw_hex_groups(const uint8_t* d, size_t n, char* out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
