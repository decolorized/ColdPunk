// The Chrome extension (tools/chrome-extension) carried by the device.
//
// tools/build/pack_ext.py packs the extension's folder on the PC, two ways:
//
//   inside the firmware (MW_EXT_EMBED 1)   ext_data.c: an .xz of a zip whose
//                  files are not compressed (xz does that far better than
//                  zip). It comes with every flash and update of the
//                  firmware and takes nothing from the storage; the device
//                  unpacks it to an ordinary .zip on the SD card;
//   beside it (MW_EXT_EMBED 0)             a .zip with the strongest zip
//                  compression. 16 MB boards keep it as a file of the
//                  storage partition: from an SD card, or from the second
//                  firmware slot, where flash.sh / flash.bat put it on a
//                  device with an empty storage. Boards with less flash
//                  have no room and only check a zip on a card.
//
// config/ext_archive.h holds the size and SHA-256 of both zips; no other
// file is ever accepted or written. The archives are public and stored as
// they are, without sealing (the only such file of the storage).
//
// SPDX-License-Identifier: MIT
#ifndef MW_WALLET_EXT_PACK_H
#define MW_WALLET_EXT_PACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../config/ext_archive.h"
#include "../monero/monero_types.h"
#include "flash_layout.h"

// Whether the firmware holds the archive. The build scripts write
// src/config/ext_config.h (EXT= of coldpunk.conf: auto, on, off; auto: when
// the firmware then still fits its slot). Without that file (Arduino IDE):
// on layouts with a 4 MB slot. Never without PSRAM (the dictionary) and
// never in the emulator and the host tests.
#if defined(MW_HOST_BUILD)
#  undef  MW_EXT_EMBED
#  define MW_EXT_EMBED 0
#else
#  if defined(__has_include)
#    if __has_include("../config/ext_config.h")
#      include "../config/ext_config.h"
#    endif
#  endif
#  include "../hal/display_drivers.h"      // HAS_PSRAM
#  define MW_EXT_SLOT_4MB ((MW_FLASH_MB >= 16 && MW_FLASH_AB) || (MW_FLASH_MB == 8 && !MW_FLASH_AB))
#  ifndef MW_EXT_EMBED
#    define MW_EXT_EMBED 1
#  endif
#  if MW_EXT_EMBED && !(MW_EXT_SLOT_4MB && HAS_PSRAM)
#    undef  MW_EXT_EMBED
#    define MW_EXT_EMBED 0
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define MW_EXT_FILE_PFX   "ColdPunk-Wallet-"        // + version + MW_EXT_FILE_SFX
#define MW_EXT_FILE_SFX   ".zip"
// Free space of the storage that must be left after keeping the archive:
// all 24 account slots (84 KB each) and 1 MB for key images.
#define MW_EXT_KEEP_FREE  (3u * 1024u * 1024u)

typedef enum { MW_EXT_ST_CHECK = 0, MW_EXT_ST_STORE, MW_EXT_ST_CARD, MW_EXT_ST_VERIFY } mw_ext_stage_t;
typedef void (*mw_ext_prog_fn)(int stage, int permille);

// ---- the platform-independent part (host-tested, test_ext_pack.c) -----------
// Reads the next bytes of the archive: *got = 0 at its end.
typedef mw_err_t (*mw_ext_read_fn)(void* ctx, uint8_t* buf, size_t cap, size_t* got);

// Reads the whole archive and compares size and SHA-256. `copy` (may be
// NULL) gets every piece as it is read; what it was given counts only when
// this returns MW_OK. MW_ERR_CHECKSUM: not that archive.
typedef mw_err_t (*mw_ext_copy_fn)(void* ctx, const uint8_t* buf, size_t len);
mw_err_t mw_ext_check(mw_ext_read_fn rd, void* rctx, uint32_t size, const uint8_t sha[32],
                      mw_ext_copy_fn copy, void* cctx, int stage, mw_ext_prog_fn prog);

// An .xz in memory read as the bytes it holds (an mw_ext_read_fn).
// MW_ERR_CHECKSUM: damaged. close() also after an error.
#define MW_EXT_DICT_MAX   (2u * 1024u * 1024u)      // LZMA2 dictionary, PSRAM
struct xz_dec;
typedef struct {
    struct xz_dec* dec;
    const uint8_t* in;
    size_t         size, pos;
    bool           end;
} mw_ext_xz_t;
mw_err_t mw_ext_xz_open(mw_ext_xz_t* x, const uint8_t* in, size_t size);
mw_err_t mw_ext_xz_read(void* x, uint8_t* buf, size_t cap, size_t* got);
void     mw_ext_xz_close(mw_ext_xz_t* x);

// ---- the device (ext_pack_esp32.cpp; stubs on the host) -----------------------
typedef enum {
    MW_EXT_NONE = 0,       // nothing stored
    MW_EXT_STORED,         // this firmware's archive is stored
    MW_EXT_OLD             // the archive of another firmware version is stored
} mw_ext_state_t;

extern const uint64_t mw_ext_xz_data[];   // ext_data.c, MW_EXT_XZ_SIZE bytes

bool           mw_ext_known(void);        // this firmware knows an archive
bool           mw_ext_embedded(void);     // and holds it (MW_EXT_EMBED)
bool           mw_ext_can_store(void);    // a 16 MB build
mw_ext_state_t mw_ext_state(void);
// The archive in the root of the mounted card: a file of the right size (of
// either zip).
// MW_ERR_VERSION: only archives of another version; MW_ERR_IO: none.
mw_err_t mw_ext_find(char* name, size_t cap);
// Checks the archive `name` while copying it into the storage. An archive of
// another version is removed first. MW_ERR_RANGE: not enough room.
// MW_ERR_VERSION: the zip a device wrote from its firmware (four times the
// size) is genuine, but not the one to keep.
mw_err_t mw_ext_store(const char* name, mw_ext_prog_fn prog);
// The zip that flash.sh / flash.bat put into the second firmware slot: is
// there one, and take it into the storage. It is tried once: afterwards the
// slot no longer starts with it, whatever the result.
bool     mw_ext_staged(void);
mw_err_t mw_ext_store_staged(mw_ext_prog_fn prog);
// Checks the archive `name` on the card, changes nothing.
mw_err_t mw_ext_check_card(const char* name, mw_ext_prog_fn prog);
// Writes the embedded, else the stored archive as a .zip to the root of the mounted card, mounts the card
// again and compares what it holds. MW_ERR_RANGE: the card is full;
// MW_ERR_CHECKSUM: the archive stored or read back is not right.
mw_err_t mw_ext_write_card(mw_ext_prog_fn prog);
uint32_t mw_ext_write_size(void);         // bytes it writes
mw_err_t mw_ext_remove(void);

#ifdef __cplusplus
}
#endif
#endif
