// Which Monero logo the firmware carries (2026-11-30).
//
//   MW_LOGO_RAW   the sticker (res/sticker.webp) uncompressed, drawn straight
//                 from flash: no RAM at all
//   MW_LOGO_LZ4   the sticker as one LZ4 block, unpacked into PSRAM while the
//                 progress page is open (w*h*3 bytes: 186 KB at 256 px)
//   MW_LOGO_SVG   the round Monero symbol drawn from its outline
//                 (res/monero-logo-svgrepo-com.svg) into PSRAM, any size, ~2 KB
//   MW_LOGO_NONE  no logo
//
// The build scripts write src/config/logo_config.h from LOGO= of
// coldpunk.conf (auto|raw|lz4|svg|none, default auto: raw when it fits the
// firmware slot with room to spare, else lz4, else svg; tools/build/lib.sh
// cp_arduino_build). Without that file (Arduino IDE) the default is LZ4.
// Monochrome panels get none; boards without PSRAM get raw or none.
// The sticker's width follows the panel's short side: 96, 160 or 256 px; a
// page with less room shows it scaled down.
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
