#!/usr/bin/env python3
"""Picture -> the raster logo of the progress page, every size and format.

    python tools/sticker2c.py [--no-theme] res/sticker.webp src/ui/logo_sticker

writes logo_sticker_96.c, logo_sticker_160.c, logo_sticker_256.c (and
logo_sticker.h with their sizes): each holds
the picture at that width (height kept in proportion) as LVGL RGB565A8,
both uncompressed and as one LZ4 block. src/ui/logo_select.h picks the size
for the board and the format for the build (LOGO= of coldpunk.conf, chosen
by the build scripts from the room in the firmware slot), so only one array
ever reaches the flash. Prints the sizes.

The colours are mapped into the app theme (dark palette of
src/ui/theme.cpp) before scaling, by brightness: orange areas go to an
accent ramp (their median brightness lands on the accent 0xFF7A1A itself),
everything else to the theme greys (bg .. surface .. border .. text_dim ..
text, the dark median on surface 0x2A2A32). Texture and alpha are kept.
--no-theme keeps the picture's own colours. Change THEME_* below together
with theme.cpp.

Needs Pillow with WebP support and the lz4 module:
    pip install pillow lz4
"""
import colorsys
import sys

from PIL import Image
import lz4.block

WIDTHS = (96, 160, 256)


def _hex(v):
    return ((v >> 16) & 255, (v >> 8) & 255, v & 255)


# Brightness -> colour ramps built from the theme.cpp palette.
THEME_GREY = [(0.00, _hex(0x16161B)),   # a step above bg 0x0A0A0C
              (0.25, _hex(0x2A2A32)),   # surface
              (0.50, _hex(0x40404A)),   # surface2
              (0.70, _hex(0x6A6A78)),   # border
              (0.88, _hex(0xC4C4CE)),   # text_dim
              (1.00, _hex(0xFFFFFF))]   # text
THEME_ACCENT = [(0.00, _hex(0x16161B)),
                (0.30, _hex(0x5A2A0C)),
                (0.65, _hex(0xC85A12)),
                (0.85, _hex(0xFF7A1A)),  # accent
                (1.00, _hex(0xFFB27A))]  # pressed accent
# Where the orange part of the picture lands on THEME_ACCENT: its median
# brightness on the accent itself (0.85), its darker/lighter 10 % on these.
# The picture's own orange is much darker (median ~#99450E) than the flat
# accent of buttons and focus, so it is re-levelled, not just recoloured.
ACCENT_AT_MEDIAN = 0.85
ACCENT_AT_P10 = 0.68
ACCENT_AT_P90 = 0.95
# Same for the dark part: its median brightness lands on surface (0.25 of
# THEME_GREY), like the buttons and cards, white stays white.
GREY_AT_MEDIAN = 0.25


def _lerp(a, b, t):
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def _ramp(stops, t):
    t = min(1.0, max(0.0, t))
    for (t0, c0), (t1, c1) in zip(stops, stops[1:]):
        if t <= t1:
            return _lerp(c0, c1, (t - t0) / (t1 - t0))
    return stops[-1][1]


def _orangeness(r, g, b):
    """0..1: how much a pixel belongs to the coloured (orange) part."""
    _, l, s = colorsys.rgb_to_hls(r / 255, g / 255, b / 255)
    return min(1.0, max(0.0, (s * min(1.0, 4 * min(l, 1 - l)) - 0.1) / 0.5))


def _lum(r, g, b):
    return (0.299 * r + 0.587 * g + 0.114 * b) / 255


def theme_mapper(im):
    """The colour map of themed(), levelled on the picture `im` (RGBA):
    returns f((r, g, b)) -> (r, g, b). tools/svgheart2c.py maps the colours
    of res/sticker.svg with the map of res/sticker.webp, so both hearts end
    up with the same colours."""
    px = im.load()
    pts = [(x, y) for y in range(im.height) for x in range(im.width) if px[x, y][3]]
    ls = sorted(_lum(*px[x, y][:3]) for x, y in pts if _orangeness(*px[x, y][:3]) > 0.5)
    if ls:
        p10, med, p90 = ls[len(ls) // 10], ls[len(ls) // 2], ls[len(ls) * 9 // 10]
    else:
        p10, med, p90 = 0.3, 0.5, 0.7
    gs = sorted(l for l in (_lum(*px[x, y][:3]) for x, y in pts
                            if _orangeness(*px[x, y][:3]) < 0.5) if l < 0.9)
    gmed = min(0.9, max(0.01, gs[len(gs) // 2])) if gs else GREY_AT_MEDIAN

    def grey_t(lum):
        if lum <= gmed:
            return GREY_AT_MEDIAN * lum / gmed
        return GREY_AT_MEDIAN + (1 - GREY_AT_MEDIAN) * (lum - gmed) / (1 - gmed)

    def accent_t(lum):
        if lum <= med:
            return ACCENT_AT_MEDIAN - (ACCENT_AT_MEDIAN - ACCENT_AT_P10) * (med - lum) / max(med - p10, 1e-3)
        return ACCENT_AT_MEDIAN + (ACCENT_AT_P90 - ACCENT_AT_MEDIAN) * (lum - med) / max(p90 - med, 1e-3)

    def colour(rgb):
        r, g, b = rgb
        lum = _lum(r, g, b)
        w = _orangeness(r, g, b)
        c = _lerp(_ramp(THEME_GREY, grey_t(lum)), _ramp(THEME_ACCENT, accent_t(lum)), w)
        return (int(c[0] + .5), int(c[1] + .5), int(c[2] + .5))

    return colour


def themed(im):
    """Gradient-map the picture into the theme colours, keeping alpha."""
    im = im.copy()
    colour = theme_mapper(im)
    px = im.load()
    for y in range(im.height):
        for x in range(im.width):
            r, g, b, a = px[x, y]
            if a:
                px[x, y] = colour((r, g, b)) + (a,)
    return im


def rgb565a8(im):
    raw = im.tobytes()
    colour = bytearray()
    alpha = bytearray()
    for i in range(0, len(raw), 4):
        r, g, b, a = raw[i], raw[i + 1], raw[i + 2], raw[i + 3]
        if a == 0:
            r = g = b = 0                       # tidy and compresses better
        v = ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)
        colour += bytes((v & 0xFF, v >> 8))      # little-endian, as LVGL's RGB565
        alpha.append(a)
    return bytes(colour + alpha)


def scaled(im, w):
    h = max(1, round(im.height * w / im.width))
    # Lanczos in premultiplied alpha: no dark fringe at the transparent edge.
    return im.convert("RGBa").resize((w, h), Image.LANCZOS).convert("RGBA")


def c_array(data):
    return "\n".join("    " + ",".join("0x%02x" % b for b in data[i:i + 24]) + ","
                     for i in range(0, len(data), 24))


def main():
    args = sys.argv[1:]
    theme = "--no-theme" not in args
    args = [a for a in args if a != "--no-theme"]
    if len(args) != 2:
        sys.exit(__doc__)
    src, out = args
    im = Image.open(src).convert("RGBA")
    box = im.getchannel("A").getbbox()
    if box:
        im = im.crop(box)
    if theme:
        im = themed(im)
    srcname = src.replace("\\", "/")
    srcname += "" if theme else " (--no-theme)"
    hdr = ["// Generated by tools/sticker2c.py from %s - do not edit." % srcname,
           "// Sizes of logo_sticker_<width>.c (see logo_select.h).", "#pragma once", ""]
    for w in WIDTHS:
        pic = scaled(im, w)
        data = rgb565a8(pic)
        z = lz4.block.compress(data, mode="high_compression", compression=12, store_size=False)
        c = ["// Generated by tools/sticker2c.py from %s - do not edit." % srcname,
             "// %d x %d RGB565A8: %d bytes raw, %d bytes LZ4." % (w, pic.height, len(data), len(z)),
             "// Only the array logo_select.h chooses is compiled.",
             '#include "logo_select.h"', "",
             "#if MW_LOGO_PX == %d && MW_LOGO_KIND == MW_LOGO_RAW" % w, "",
             "const uint8_t mw_logo_sticker_map[%d] = {" % len(data), c_array(data), "};", "",
             "#elif MW_LOGO_PX == %d && MW_LOGO_KIND == MW_LOGO_LZ4" % w, "",
             "const uint8_t mw_logo_sticker_lz4[%d] = {" % len(z), c_array(z), "};", "",
             "#endif", ""]
        hdr += ["#define MW_STICKER_%d_H %d" % (w, pic.height),
                "#define MW_STICKER_%d_LZ4 %d" % (w, len(z))]
        path = "%s_%d.c" % (out, w)
        with open(path, "w", newline="\n") as f:
            f.write("\n".join(c))
        print("%s: %dx%d raw %d, lz4 %d" % (path, w, pic.height, len(data), len(z)))
    with open(out + ".h", "w", newline="\n") as f:
        f.write("\n".join(hdr) + "\n")


if __name__ == "__main__":
    main()
