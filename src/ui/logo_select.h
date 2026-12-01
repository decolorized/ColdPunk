// Which Monero logos the firmware carries (2026-11-30, 0.3.20).
//
// Three pictures, one chosen in Settings > Logo (mw_settings_t.logo):
//   sticker  res/sticker.webp as a bitmap (logo_sticker_<px>.c)
//   heart    res/sticker.svg drawn from its shapes (img_heart.c,
//            heart_raster.c, ~2.3 KB data + code), any size
//   coin     the round Monero symbol (img_monero.c, logo_raster.c, ~1 KB)
//   punk     res/CryptoPunks.svg without its background (img_punk.c by
//            tools/svgpunk2c.py, drawn by heart_raster.c, ~1.8 KB; 0.3.25)
// The vector ones are drawn into PSRAM when the page opens.
//
//   MW_LOGO_RAW   sticker uncompressed, drawn straight from flash (no RAM),
//                 + heart and coin (with PSRAM)
//   MW_LOGO_LZ4   sticker as one LZ4 block, unpacked into PSRAM while the
//                 progress page is open (w*h*3 bytes: 186 KB at 256 px),
//                 + heart and coin
//   MW_LOGO_SVG   heart and coin only (the firmware slot has no room for the
//                 sticker)
//   MW_LOGO_NONE  no logo
//
// The build scripts write src/config/logo_config.h from LOGO= of
// coldpunk.conf (auto|raw|lz4|svg|none, default auto: raw when it fits the
// firmware slot with room to spare, else lz4, else svg; tools/build/lib.sh
// cp_arduino_build). Without that file (Arduino IDE) the default is LZ4.
// Monochrome panels get none; boards without PSRAM get raw or none.
// The sticker's width follows the panel's short side: 96, 160 or 256 px; a
// page with less room shows it scaled down.
// 0.3.21: besides these, the owner's own picture (MW_LOGO_HAS_CUSTOM below).
#pragma once

#define MW_LOGO_NONE 0
#define MW_LOGO_RAW  1
#define MW_LOGO_LZ4  2
#define MW_LOGO_SVG  3

#if defined(MW_HOST_BUILD)
// Host tests: the vector logo and the LZ4 decoder, no board.
#  ifndef MW_LOGO_KIND
#    define MW_LOGO_KIND MW_LOGO_SVG
#  endif
#  ifndef MW_LOGO_PX
#    define MW_LOGO_PX 0
#  endif
#else
#  if defined(__has_include)
#    if __has_include("../config/logo_config.h")
#      include "../config/logo_config.h"
#    endif
#  endif
#  include "../hal/display_drivers.h"      // board_config.h, MW_DISPLAY_MONO
#  ifndef MW_LOGO_KIND
#    define MW_LOGO_KIND MW_LOGO_LZ4
#  endif
#  if MW_DISPLAY_MONO
#    undef  MW_LOGO_KIND
#    define MW_LOGO_KIND MW_LOGO_NONE
#  elif !defined(HAS_PSRAM) || !HAS_PSRAM
#    if MW_LOGO_KIND == MW_LOGO_LZ4 || MW_LOGO_KIND == MW_LOGO_SVG
#      warning "No PSRAM on this board: LOGO=lz4/svg need it, the firmware carries no logo (LOGO=raw works)"
#      undef  MW_LOGO_KIND
#      define MW_LOGO_KIND MW_LOGO_NONE
#    endif
#  endif
// The sticker's width from the panel's short side.
#  if (DISPLAY_WIDTH < DISPLAY_HEIGHT ? DISPLAY_WIDTH : DISPLAY_HEIGHT) >= 320
#    define MW_LOGO_PX 256
#  elif (DISPLAY_WIDTH < DISPLAY_HEIGHT ? DISPLAY_WIDTH : DISPLAY_HEIGHT) >= 240
#    define MW_LOGO_PX 160
#  else
#    define MW_LOGO_PX 96
#  endif
#endif

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// What the build carries (Settings offers only these).
#define MW_LOGO_HAS_STICKER (MW_LOGO_KIND == MW_LOGO_RAW || MW_LOGO_KIND == MW_LOGO_LZ4)
#if defined(MW_HOST_BUILD)
#  define MW_LOGO_HAS_VECTOR 1
#elif MW_LOGO_KIND == MW_LOGO_SVG || MW_LOGO_KIND == MW_LOGO_LZ4
#  define MW_LOGO_HAS_VECTOR 1
#elif MW_LOGO_KIND == MW_LOGO_RAW && defined(HAS_PSRAM) && HAS_PSRAM
#  define MW_LOGO_HAS_VECTOR 1
#else
#  define MW_LOGO_HAS_VECTOR 0
#endif

// 0.3.21: the device's own logo, a BMP from the SD card (wallet/dev_logo.h,
// Settings > Logo), shown in place of these after a login. Colour panels
// with PSRAM; kept at the panel's logo size (MW_LOGO_PX, 160 on the host).
#if defined(MW_HOST_BUILD)
#  define MW_LOGO_HAS_CUSTOM 1
#elif MW_DISPLAY_MONO || !defined(HAS_PSRAM) || !HAS_PSRAM
#  define MW_LOGO_HAS_CUSTOM 0
#else
#  define MW_LOGO_HAS_CUSTOM 1
#endif
#define MW_LOGO_CUSTOM_PX (MW_LOGO_PX ? MW_LOGO_PX : 160)

// The choice in Settings (mw_settings_t.logo, blob byte 42). DEFAULT: the
// sticker when the build has it, else the heart.
#define MW_LOGO_PICK_DEFAULT 0
#define MW_LOGO_PICK_STICKER 1
#define MW_LOGO_PICK_HEART   2
#define MW_LOGO_PICK_COIN    3
#define MW_LOGO_PICK_PUNK    4     // 0.3.25 (blob byte 42 keeps 3 bits)

#if MW_LOGO_KIND == MW_LOGO_RAW || MW_LOGO_KIND == MW_LOGO_LZ4
// logo_sticker_<px>.c: the sticker at MW_LOGO_PX wide (logo_sticker.h).
#  include "logo_sticker.h"
#  if MW_LOGO_PX == 256
#    define MW_LOGO_H MW_STICKER_256_H
#    define MW_LOGO_LZ4_BYTES MW_STICKER_256_LZ4
#  elif MW_LOGO_PX == 160
#    define MW_LOGO_H MW_STICKER_160_H
#    define MW_LOGO_LZ4_BYTES MW_STICKER_160_LZ4
#  else
#    define MW_LOGO_H MW_STICKER_96_H
#    define MW_LOGO_LZ4_BYTES MW_STICKER_96_LZ4
#  endif
#  define MW_LOGO_W MW_LOGO_PX
#  define MW_LOGO_RAW_BYTES (MW_LOGO_W * MW_LOGO_H * 3)
#  if MW_LOGO_KIND == MW_LOGO_RAW
extern const uint8_t mw_logo_sticker_map[MW_LOGO_RAW_BYTES];
#  else
extern const uint8_t mw_logo_sticker_lz4[MW_LOGO_LZ4_BYTES];
#  endif
#endif

#ifdef __cplusplus
}
#endif
