// The device's own logo (0.3.21): one picture per device, loaded from a BMP
// file on the SD card in Settings > Logo and shown after a login, so the
// owner sees at once that this is their device. One per device, not per
// account: a file per account would cost storage in every slot (and decoys
// for each, security.md §4a).
//
// Stored in the file store as "logo", sealed with AES-256-GCM under a key
// derived from the chip's eFuse HMAC key (mw_secure_hw_hmac), not the user
// key: every account of the device opens it, and only this chip does, so a
// look-alike device cannot show it. The UI shows it only while someone is
// logged in.
//
//   file      = iv[12] || tag[16] || AES-GCM(plaintext), at most
//               MW_DEVLOGO_FILE_MAX bytes
//   plaintext = "MWLG" [4] version 1 [5] flags [6..7] w [8..9] h
//               [10..13] length of the data [14..15] 0, then the data:
//               the RGB565 plane (w*h*2, little-endian) and, with
//               MW_DEVLOGO_F_ALPHA, the alpha plane (w*h), LZ4-packed
//               (one block, lz4_block.h) with MW_DEVLOGO_F_LZ4.
//
// Plain C, no LVGL; the BMP decoder and the file format are host-tested
// (tools/test/test_devlogo.c).
#ifndef MW_DEV_LOGO_H
#define MW_DEV_LOGO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MW_DEVLOGO_NAME      "logo"
#define MW_DEVLOGO_FILE_MAX  (64u * 1024u)
// The smallest side worth keeping; the largest a BMP may have.
#define MW_DEVLOGO_MIN_SIDE  32
#define MW_BMP_MAX_SIDE      4096

#define MW_DEVLOGO_F_ALPHA   0x01
#define MW_DEVLOGO_F_LZ4     0x02

// ---- BMP -------------------------------------------------------------------
// Reads exactly `len` bytes of the BMP file, in order; anything but MW_OK
// stops the decoder (MW_ERR_IO: the file ended).
typedef mw_err_t (*mw_bmp_read_fn)(void* ctx, uint8_t* buf, size_t len);

// Decodes a BMP read front to back and fits it into a `side` x `side`
// square, keeping its proportions (never enlarged; reduced by averaging):
// *w x *h pixels as LVGL RGB565A8 into `out` (side*side*3 bytes: w*h*2
// colour, then w*h alpha). *alpha: some pixel is not fully opaque.
// Uncompressed BMPs of 1, 4, 8, 16, 24 and 32 bits per pixel (BI_RGB,
// BI_BITFIELDS; 32-bit ones with alpha, unless it is 0 in every pixel, as
// many writers leave it), up to MW_BMP_MAX_SIDE px a side.
//   MW_ERR_MAGIC          not a BMP
//   MW_ERR_NOT_SUPPORTED  RLE / JPEG / PNG inside, or another bit depth
//   MW_ERR_RANGE          too large (or empty)
//   MW_ERR_FORMAT         a damaged header
//   MW_ERR_MEMORY, MW_ERR_IO
mw_err_t mw_bmp_fit(mw_bmp_read_fn rd, void* ctx, int side,
                    uint8_t* out, int* w, int* h, bool* alpha);

// ---- the stored logo ---------------------------------------------------------
// Whether a logo file is there (it may still fail to open).
bool     mw_devlogo_present(void);
// How many bytes the file may take now: MW_DEVLOGO_FILE_MAX, or less so that
// the key image containers keep their reserve (mw_ki_store_reserve) with a
// temporary copy of the file; 0 when there is no room for even a small one.
size_t   mw_devlogo_room(void);
// Packs, seals and writes a w x h RGB565A8 picture (layout as mw_bmp_fit()
// writes it), replacing the old one. alpha == false drops the alpha plane.
// MW_ERR_RANGE when the file would be larger than `cap` (the caller tries a
// smaller picture); MW_ERR_NOT_SUPPORTED when the chip has no eFuse key.
mw_err_t mw_devlogo_save(const uint8_t* px, int w, int h, bool alpha, size_t cap);
// Opens the logo: *px = w*h*3 bytes of RGB565A8 from alloc(), which the
// caller frees (free() frees it on the device too). MW_ERR_IO when there is
// none, MW_ERR_DECRYPT when it does not open (another chip, damage),
// MW_ERR_MEMORY when alloc() said no.
typedef void* (*mw_devlogo_alloc_fn)(size_t n);
mw_err_t mw_devlogo_load(mw_devlogo_alloc_fn alloc, uint8_t** px, int* w, int* h);
// The same in two steps, so that a caller can keep the small packed form
// and unpack it only while the picture is shown (the UI: memory for the
// logo comes last). open() reads and opens the file: *blob = the plaintext
// (its *len bytes, from alloc(), freed by the caller). info() checks a
// plaintext and gives its size; unpack() writes its w*h*3 bytes of
// RGB565A8 into px.
mw_err_t mw_devlogo_open(mw_devlogo_alloc_fn alloc, uint8_t** blob, size_t* len);
mw_err_t mw_devlogo_info(const uint8_t* blob, size_t len, int* w, int* h);
mw_err_t mw_devlogo_unpack(const uint8_t* blob, size_t len, uint8_t* px);
// Removes the logo (MW_OK when there is none).
mw_err_t mw_devlogo_remove(void);

#ifdef __cplusplus
}
#endif
#endif
