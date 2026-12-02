// ============================================================================
// Device backup to the SD card (0.3.27, 2026-12-01, tools/docs/device_backup.md).
//
// The whole flash chip as it is - bootloader, partition table, both firmware
// slots, NVS, otadata, the wallet storage - read RAW (with flash encryption
// that is ciphertext) into one file of exactly the chip's size, plus a small
// description file next to it:
//
//   /cpbackup/XXXXXXXX-NN.bin   the flash, byte for byte from address 0
//   /cpbackup/XXXXXXXX-NN.cpb   what it is (mw_bk_meta_t, 1024 bytes)
//
// XXXXXXXX: the first 4 bytes of this device's backup tag, so the copies of
// one device are found by name. A raw copy works ONLY on the chip that made
// it: the storage is sealed with the eFuse key and, with flash encryption,
// every byte is encrypted with the chip's own flash key. It can be written
// back by cable without any tool of ours:
//     esptool --chip esp32s3 write_flash 0x0 XXXXXXXX-NN.bin   (no --encrypt)
//
// The device writes it back itself only in recovery mode, partition by
// partition, and only what differs. What it never writes: the bootloader,
// the partition table, the firmware slot it runs from. Before anything is
// written the copy must be this device's (keyed tag and HMAC of the
// description, MAC), the same flash size, the same secure boot / flash
// encryption state, the same partition table, undamaged (SHA-256 of every
// partition and of the whole file), and the firmware that will start after
// the restore must be valid (checked after it is written, before any data).
//
// This file is the part without hardware (host test: test_dev_backup.c);
// dev_backup_esp32.cpp is the flash, the card and the screens' glue.
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_WALLET_DEV_BACKUP_H
#define MW_WALLET_DEV_BACKUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MW_BK_DIR          "/cpbackup"
#define MW_BK_META_LEN     1024u
#define MW_BK_META_VER     1u
#define MW_BK_PARTS        8
#define MW_BK_BOOT_END     0x8000u     // [0, 0x8000): the bootloader region
#define MW_BK_PT_END       0x9000u     // [0x8000, 0x9000): the partition table
#define MW_BK_SECTOR       4096u
#define MW_BK_WIPE_PASSES  3           // random, zeros, random
#define MW_BK_MAX          20          // copies listed

// flags
#define MW_BK_F_KEY   0x01u   // tag and description keyed with the eFuse HMAC key
#define MW_BK_F_SB    0x02u   // secure boot on
#define MW_BK_F_FE    0x04u   // flash encryption on
#define MW_BK_F_AB    0x08u   // two firmware slots

typedef struct {
    char     label[17];
    uint8_t  type, subtype;     // app 0 (ota_0 0x10, ota_1 0x11); data 1 (ota 0, nvs 2)
    uint32_t offset, size;
    uint8_t  sha[32];           // SHA-256 of the raw bytes
} mw_bk_part_t;

typedef struct {
    uint32_t addr;
    uint32_t epoch;
    char     version[16];
    uint8_t  fmt;               // MW_DATA_FORMAT of that image (0: unknown)
    bool     has_info;
} mw_bk_slot_t;

// What the copy (or this device right now) is.
typedef struct {
    uint32_t     flash_bytes;
    uint8_t      tag[32];       // keyed: SHA-256(... HMAC(eFuse, ...)); else = mac_hash
    uint8_t      mac_hash[32];  // SHA-256("mw.bk.mac" || factory MAC)
    uint8_t      flags;         // MW_BK_F_*
    uint8_t      flash_mb;      // layout of the running build
    uint8_t      data_fmt;      // MW_DATA_FORMAT of the running firmware
    char         version[16];   // running firmware
    char         board[32];
    uint32_t     epoch;         // running firmware
    uint32_t     run_addr;      // slot it runs from
    uint32_t     boot_addr;     // slot the bootloader takes next
    uint8_t      nslots;
    mw_bk_slot_t slot[2];
    uint8_t      sha_boot[32], sha_pt[32], sha_all[32];
    uint8_t      nparts;
    mw_bk_part_t part[MW_BK_PARTS];
} mw_bk_meta_t;

// ---- the description file -------------------------------------------------------
// auth(ctx, msg, len, out): HMAC-SHA256 under this device's backup key;
// MW_ERR_NOT_SUPPORTED when the device has no eFuse key.
typedef mw_err_t (*mw_bk_auth_fn)(void* ctx, const uint8_t* msg, size_t len, uint8_t out[32]);
// MW_OK; MW_ERR_NOT_SUPPORTED: MW_BK_F_KEY set but no key.
mw_err_t mw_bk_meta_write(const mw_bk_meta_t* m, uint8_t out[MW_BK_META_LEN],
                          mw_bk_auth_fn auth, void* ctx);
// MW_ERR_MAGIC: not a description; MW_ERR_VERSION: a newer one;
// MW_ERR_SIGNATURE: the keyed check fails (another device, or altered);
// MW_ERR_CHECKSUM: an unkeyed one that is damaged; MW_ERR_NOT_SUPPORTED: a
// keyed one and this device has no key. `m` is filled from MW_ERR_SIGNATURE
// on (for the list: version, size), but trust nothing in it then.
mw_err_t mw_bk_meta_read(const uint8_t* in, size_t len, mw_bk_meta_t* m,
                         mw_bk_auth_fn auth, void* ctx);
// "XXXXXXXX" from the tag (out: 9 bytes).
void     mw_bk_tag_hex(const mw_bk_meta_t* m, char out[9]);
// "/cpbackup/XXXXXXXX-NN" + ".bin" / ".cpb" (cap >= 40).
void     mw_bk_paths(const mw_bk_meta_t* m, int nn, char* bin, char* meta, size_t cap);

// ---- the flash and the card, as the core sees them ----------------------------------
typedef struct {
    void* ctx;
    // the flash chip, raw (no decryption, no encryption)
    mw_err_t (*fl_read)(void* ctx, uint32_t addr, uint8_t* buf, size_t len);
    mw_err_t (*fl_erase)(void* ctx, uint32_t addr, size_t len);       // sector aligned
    mw_err_t (*fl_write)(void* ctx, uint32_t addr, const uint8_t* buf, size_t len);
    // the card: one file open at a time
    mw_err_t (*f_create)(void* ctx, const char* path);                // new, write
    mw_err_t (*f_wopen)(void* ctx, const char* path, uint32_t* size); // existing, overwrite from 0
    mw_err_t (*f_write)(void* ctx, const uint8_t* buf, size_t len);
    mw_err_t (*f_close)(void* ctx);                                   // flush + close
    mw_err_t (*f_open)(void* ctx, const char* path, uint32_t* size);  // read
    mw_err_t (*f_seek)(void* ctx, uint32_t pos);
    mw_err_t (*f_read)(void* ctx, uint8_t* buf, size_t len, size_t* got);
    void     (*f_rclose)(void* ctx);
    mw_err_t (*f_put)(void* ctx, const char* path, const uint8_t* buf, size_t len);
    mw_err_t (*f_get)(void* ctx, const char* path, uint8_t* buf, size_t cap, size_t* len);
    mw_err_t (*f_remove)(void* ctx, const char* path);
    // the card's own ERASE for the file's sectors, before the remove. NULL or
    // an error: the file is removed all the same.
    mw_err_t (*f_erase)(void* ctx, const char* path);
    mw_err_t (*f_remount)(void* ctx);                                 // unmount + mount
    // the firmware in slot `p` would start on this device (image, signature,
    // board, layout, epoch). NULL: not checked.
    mw_err_t (*slot_check)(void* ctx, const mw_bk_part_t* p);
    void     (*rng)(void* ctx, uint8_t* buf, size_t len);
    mw_bk_auth_fn auth;
    // stage MW_BK_ST_*, 0..1000
    void     (*progress)(void* ctx, int stage, int permille);
    // two work buffers of buf_len bytes (a multiple of MW_BK_SECTOR)
    uint8_t* buf;
    uint8_t* buf2;
    size_t   buf_len;
} mw_bk_io_t;

enum {
    MW_BK_ST_READ = 1,      // flash -> card
    MW_BK_ST_VERIFY,        // card (remounted) == flash
    MW_BK_ST_CHECK,         // the copy: SHA-256 of everything
    MW_BK_ST_SCAN,          // this device's partitions
    MW_BK_ST_WRITE,         // restore
    MW_BK_ST_WIPE           // overwriting a copy
};

// ---- make a copy -------------------------------------------------------------------
typedef struct {
    mw_err_t err;           // MW_OK, MW_ERR_IO (card / flash), MW_ERR_CHECKSUM (verify)
    uint32_t bad_addr;      // first address where card and flash differ
    bool     verified;      // remounted, read back, equal to the flash
} mw_bk_made_t;
// `self`: this device (mw_bk_self) without the SHA-256 values; they are
// computed here and returned in `out_meta`. Writes the two files, then
// unmounts and mounts the card, reads both back and compares the copy with
// the flash once more. On any error the files are removed again.
mw_err_t mw_bk_create(const mw_bk_io_t* io, const mw_bk_meta_t* self,
                      const char* bin, const char* meta, mw_bk_meta_t* out_meta,
                      mw_bk_made_t* made);

// ---- check a copy ----------------------------------------------------------------
typedef enum {
    MW_BK_OK = 0,
    MW_BK_NOT_BACKUP,    // no (or an unreadable) description
    MW_BK_OTHER_DEVICE,  // made by another device (or the description altered)
    MW_BK_NO_KEY,        // keyed copy, and this device has no eFuse key now
    MW_BK_DAMAGED,       // the file does not match its description
    MW_BK_FLASH_SIZE,    // another flash size
    MW_BK_SECURITY,      // secure boot / flash encryption changed since
    MW_BK_LAYOUT,        // another partition table
    MW_BK_EPOCH,         // the firmware it starts is below this device's epoch
    MW_BK_DATA_FMT,      // the running firmware stays and is older than the data
    MW_BK_SAME,          // nothing differs
    MW_BK_BOOT_BAD,      // the firmware it would start does not pass the check
} mw_bk_why_t;

// The description (keyed check, this device) and then the whole file
// (size, SHA-256 of every partition, of the boot region, the table and of
// everything). MW_OK with *why the verdict; an error when the card fails.
mw_err_t mw_bk_check(const mw_bk_io_t* io, const mw_bk_meta_t* self, const char* bin,
                     const char* meta, mw_bk_meta_t* out_meta, mw_bk_why_t* why);

// This device now: SHA-256 of the boot region, the table and every partition
// of `cur` (filled by mw_bk_self), read from the flash.
mw_err_t mw_bk_scan(const mw_bk_io_t* io, mw_bk_meta_t* cur);

// ---- what a restore would do ------------------------------------------------------
typedef enum {
    MW_BK_SKIP = 0,      // the same bytes already
    MW_BK_WRITE,
    MW_BK_KEEP_RUN,      // the running firmware slot: never written here
} mw_bk_act_t;

typedef struct {
    mw_bk_why_t why;
    mw_bk_act_t act[MW_BK_PARTS];
    int         order[MW_BK_PARTS];  // write order (indexes into part[])
    int         norder;
    int         boot_part;           // the slot that starts afterwards (-1: unknown)
    bool        boot_check;          // it must pass slot_check before any data
    bool        boot_differs;        // the bootloader region differs: kept
    bool        run_kept;            // the running slot differs: kept
    uint32_t    write_bytes;
} mw_bk_plan_t;

// bk: the copy (checked), cur: this device (scanned).
void mw_bk_plan(const mw_bk_meta_t* bk, const mw_bk_meta_t* cur, mw_bk_plan_t* out);

// Writes the plan: the slot that starts afterwards first (then slot_check;
// failing it erases that slot's first sector and stops: nothing else was
// touched), then the other slots, the data partitions, nvs and otadata last.
// Every partition is erased, written, read back and compared (raw).
// MW_OK: restart. MW_ERR_SIGNATURE: the firmware failed its check (plan.why
// = MW_BK_BOOT_BAD). MW_ERR_IO / MW_ERR_CHECKSUM: card or flash failed;
// *failed_part says where (-1: none). Interrupted data partitions are
// written again by the next restore of the same copy (only what differs).
mw_err_t mw_bk_restore(const mw_bk_io_t* io, const char* bin, const mw_bk_meta_t* bk,
                       mw_bk_plan_t* plan, int* failed_part);

// ---- remove a copy ------------------------------------------------------------------
// Overwrites the file MW_BK_WIPE_PASSES times (random, zeros, random), each
// pass flushed to the card, then sends the card's ERASE for its sectors
// (f_erase, best effort) and removes it. The card's own wear levelling
// may keep old blocks: see the doc.
mw_err_t mw_bk_wipe(const mw_bk_io_t* io, const char* path);

// ---- on the device only (dev_backup_esp32.cpp) ---------------------------------------
// The card must be mounted (mw_sd_ensure) for all of these; the caller
// releases it. progress(stage MW_BK_ST_*, 0..1000) may be NULL.
typedef void (*mw_bk_prog_fn)(int stage, int permille);

typedef struct {
    char     bin[48], meta[48];
    char     name[24];          // "XXXXXXXX-NN"
    char     version[16];       // firmware that made it (from the description)
    uint32_t size;              // of the .bin (0: missing)
    bool     ours;              // the description verifies with this device's key
    bool     readable;          // a description at all
} mw_bk_file_t;

// This device as a copy would describe it (no SHA-256 values).
mw_err_t mw_bk_self(mw_bk_meta_t* out);
// Size of the flash chip (and of a copy).
uint32_t mw_bk_flash_bytes(void);
// The copies on the card, this device's first. Number found.
int      mw_bk_list(mw_bk_file_t* out, int max);
// A new copy with the next free number. MW_ERR_RANGE: not enough room on the
// card (need: mw_bk_flash_bytes() + 64 KB); MW_ERR_TOO_MANY: 99 copies.
// `made` says whether the read-back after the remount matched. The card is
// left mounted.
mw_err_t mw_bk_dev_create(mw_bk_prog_fn progress, mw_bk_file_t* out, mw_bk_made_t* made);
mw_err_t mw_bk_dev_check(const mw_bk_file_t* f, mw_bk_prog_fn progress,
                         mw_bk_meta_t* m, mw_bk_why_t* why);
// After a check with MW_BK_OK: this device scanned, the plan made.
mw_err_t mw_bk_dev_plan(const mw_bk_meta_t* m, mw_bk_prog_fn progress, mw_bk_plan_t* plan);
// Recovery mode only (MW_ERR_NOT_SUPPORTED otherwise). Restart afterwards in
// any case once something was written (failed_part >= 0 or MW_OK).
mw_err_t mw_bk_dev_restore(const mw_bk_file_t* f, const mw_bk_meta_t* m, mw_bk_plan_t* plan,
                           mw_bk_prog_fn progress, int* failed_part);
// Both files overwritten MW_BK_WIPE_PASSES times and removed.
mw_err_t mw_bk_dev_wipe(const mw_bk_file_t* f, mw_bk_prog_fn progress);

#ifdef __cplusplus
}
#endif
#endif
