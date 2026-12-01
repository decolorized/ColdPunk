// One raw LZ4 block (no frame, no size prefix), as tools/sticker2c.py
// writes with lz4.block.compress(store_size=False): the decoder (the LZ4
// sticker, the device logo) and, 0.3.21, a small greedy encoder (the device
// logo, wallet/dev_logo.c). No LVGL.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Unpacks src (n bytes) into dst (cap bytes). Returns the bytes written, or
// -1 on a malformed block or one that does not fit dst.
long mw_lz4_block_decode(const uint8_t* src, size_t n, uint8_t* dst, size_t cap);

// Packs src (n bytes) into dst (cap bytes). Returns the bytes written, or -1
// when the block does not fit dst or its 16 KiB hash table cannot be had.
long mw_lz4_block_encode(const uint8_t* src, size_t n, uint8_t* dst, size_t cap);

#ifdef __cplusplus
}
#endif
