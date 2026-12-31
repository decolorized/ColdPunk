// Flash layouts (2026-11): the five builds of the firmware, what the board
// really has, a check of the firmware images on the flash, the update of an
// older partition table on the device, and the wallets of a smaller layout
// found and moved by a bigger one.
//
//   layout  flash  firmware slots         storage (wallets)       accounts
//   16      16 MB  app0 4 MB, app1 4 MB   0x410000, 0x7F0000      24
//                  (app1 at the end)      (0.3.x: 0x3E0000; grows)
//   8ab     8 MB   app0 2 MB, app1 2 MB   0x410000, 0x3E0000      24
//   8       8 MB   app0 4 MB              0x410000, 0x3E0000      24
//   4ab     4 MB   app0 1.75, app1 1.75   0x390000, 0x070000       2
//   4       4 MB   app0 2 MB              0x210000, 0x1F0000      12
// nvs (0x9000, 0x5000) and otadata (0xE000) are the same in all of them.
// "accounts" is the most slots of the layout (MW_USERS_SLOTS_MOST); the
// default of a build is MW_USERS_SLOTS (16 on 8 and 16 MB): every slot (an
// account or a decoy) takes about 84 KB of storage (a 16 KB directory and a
// key image container of at least 64 KB), see docs/flash_layouts.md.
//
// SPDX-License-Identifier: MIT
#ifndef MW_WALLET_FLASH_LAYOUT_H
#define MW_WALLET_FLASH_LAYOUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

// Set by the build profile (sketch.yaml): -DMW_FLASH_MB=8 -DMW_FLASH_AB=1 ...
// The Arduino IDE build (partitions.csv) is the 16 MB A/B one.
#ifndef MW_FLASH_MB
#define MW_FLASH_MB 16
#endif
#ifndef MW_FLASH_AB
#define MW_FLASH_AB 1
#endif

// Updating the table on a device whose firmware updates are locked: an
// interrupted write can never be repaired there. Off until the procedure has
// been tried on unlocked boards (where flash full by cable repairs it).
#ifndef MW_PT_UPDATE_ON_LOCKED
#define MW_PT_UPDATE_ON_LOCKED 0
#endif

// ---- the layout table (flash_layouts.c, host and device) ---------------------
#define MW_PT_ADDR      0x8000u
#define MW_PT_LEN       0xC00u       // ESP_PARTITION_TABLE_MAX_LEN
#define MW_PT_MAX       6

typedef struct {
    const char* label;
    uint8_t     type, subtype;       // app 0 / data 1; ota_0 0x10, ota_1 0x11,
    uint32_t    offset, size;        // nvs 2, ota 0, spiffs 0x82
} mw_pt_part_t;

typedef struct {
    const char*  name;               // "16", "8ab", "8", "4ab", "4"
    const char*  csv;                // its file in the project folder
    uint8_t      mb;
    bool         ab;
    uint8_t      n;
    mw_pt_part_t p[MW_PT_MAX];
} mw_layout_t;

extern const mw_layout_t mw_layouts[];
extern const size_t      mw_layouts_n;

const mw_layout_t*  mw_layout_self(void);                // this build's
const mw_layout_t*  mw_layout_find(uint8_t mb, bool ab);
const mw_pt_part_t* mw_layout_part(const mw_layout_t* l, const char* label);
// The table as gen_esp32part writes it: the entries, "EB EB" + 14 x FF + the
// MD5 of the entries, FF up to MW_PT_LEN. md5(data, len, out16).
typedef void (*mw_md5_fn)(const uint8_t* data, size_t len, uint8_t out[16]);
void mw_layout_table(const mw_layout_t* l, uint8_t out[MW_PT_LEN], mw_md5_fn md5);
// Parses a binary table (entries until the first non-0x50AA magic) into
// `out` (label pointers into `bin`'s copy in `labels`). Number of entries.
int  mw_layout_parse(const uint8_t* bin, mw_pt_part_t out[MW_PT_MAX],
                     char labels[MW_PT_MAX][17]);
// Which known layout the parsed table is (NULL: none).
const mw_layout_t* mw_layout_match(const mw_pt_part_t* p, int n);

// ---- the board ---------------------------------------------------------------
typedef struct {
    uint32_t board_bytes;    // real size from the chip's JEDEC ID; 0: unknown
    uint8_t  built_mb;       // MW_FLASH_MB
    bool     built_ab;       // MW_FLASH_AB
    bool     has_ota1;       // the table on the flash has the second app slot
    const mw_layout_t* table;// which known layout that table is (NULL: other)
    bool     smaller_build;  // built for less flash than the board has
    // 2026-11-28: the flash size written in the image header - Arduino IDE
    // Tools > Flash Size (esptool puts it there); 0: unknown. ESP-IDF uses
    // only that much of the chip, so a 16 MB table under an 8 MB header
    // leaves the storage and app1 out of reach.
    uint32_t header_bytes;
    bool     header_small;   // header_bytes below this build's MW_FLASH_MB
} mw_flash_info_t;
void mw_flash_info(mw_flash_info_t* out);

// ---- the firmware images --------------------------------------------------------
#define MW_FW_SLOT_NONE    (-1)   // no such slot in the table
#define MW_FW_SLOT_EMPTY     0    // no valid image (erased or damaged)
#define MW_FW_SLOT_OK        1
typedef struct {
    char running[17];        // label of the slot running now
    bool running_ok;         // its image passes the checksum and hash check
    char other[17];          // the other app slot ("" when there is none)
    int  other_state;        // MW_FW_SLOT_*
    char elf_sha[65];        // SHA-256 of the ELF this firmware was built from
} mw_fw_check_t;
mw_err_t mw_fw_check(mw_fw_check_t* out);
// Flash address just past the running firmware's image (0: unknown).
uint32_t mw_fw_running_end(void);

// ---- the partition table on the device -------------------------------------------
// The table on the flash can be turned into this build's own here: it is a
// known layout whose nvs, otadata and storage start are this build's (the
// wallets do not move; the storage may only grow), app0 is running and its
// image fits this build's app0, every partition lies within the chip.
// Typically 0.3.x (= layout 8) -> 16 or -> 8ab.
bool mw_pt_update_available(void);
// Rewrites the partition table (one flash sector at 0x8000). First a test
// write of the same kind on a sector outside every partition; then the
// table, read back and compared (up to three tries; when it still differs
// the old table is written back). Restart afterwards.
// MW_ERR_NOT_SUPPORTED: not available, or a locked device in a build without
// MW_PT_UPDATE_ON_LOCKED; MW_ERR_IO: the test write failed (nothing
// changed); MW_ERR_CHECKSUM: the new table did not read back right and the
// old one is back; MW_ERR_FORMAT: neither reads back right - do not switch
// the device off.
mw_err_t mw_pt_update(void);

#ifdef __cplusplus
}
#endif
#endif
