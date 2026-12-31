// ---------------------------------------------------------------------------
//  font_pixel.c - a 1-bit font for web addresses on 128x64 (fw 0.3.86)
//
//  Most letters are 3 pixels wide, 8 rows (2 below the base line), so an
//  address of 31 characters fits 128 pixels. The smoothed Montserrat 8 is
//  wider and loses its dots on a screen without grey.
//  Only '-' .. 'z', the characters of an address; the rest is blank.
// ---------------------------------------------------------------------------
#include "theme.h"

static const uint8_t s_bits[] = {
    0x00, 0x70, 0x00, 0x04, 0x25, 0x29, 0x00, 0xf6, 0xdb, 0xc0, 0x59, 0x25,
    0xc0, 0xc4, 0xa9, 0xc0, 0xc5, 0x13, 0x80, 0xb6, 0xf2, 0x40, 0xf3, 0x13,
    0x80, 0x73, 0xdb, 0xc0, 0xe4, 0xa4, 0x80, 0xf7, 0xdb, 0xc0, 0xf6, 0xf3,
    0x80, 0x24, 0x03, 0x8e, 0x00, 0xc5, 0x20, 0x80, 0x56, 0xfb, 0x40, 0xd7,
    0x5b, 0x80, 0x72, 0x48, 0xc0, 0xd6, 0xdb, 0x80, 0xf3, 0x49, 0xc0, 0xf3,
    0x49, 0x00, 0x72, 0x5a, 0xc0, 0xb7, 0xdb, 0x40, 0xe9, 0x25, 0xc0, 0x24,
    0x9a, 0x80, 0xb7, 0x6b, 0x40, 0x92, 0x49, 0xc0, 0x8e, 0xeb, 0x18, 0xc4,
    0x00, 0x9d, 0xdb, 0xb9, 0x00, 0x56, 0xda, 0x80, 0xd6, 0xe9, 0x00, 0x56,
    0xda, 0x88, 0xd6, 0xeb, 0x40, 0x71, 0x13, 0x80, 0xe9, 0x24, 0x80, 0xb6,
    0xdb, 0xc0, 0xb6, 0xda, 0x80, 0x8c, 0x63, 0x5d, 0xc4, 0x00, 0xb5, 0x2b,
    0x40, 0xb6, 0xa4, 0x80, 0xe5, 0x29, 0xc0, 0x00, 0x01, 0xc0, 0x03, 0x1f,
    0xc0, 0x93, 0x5b, 0x80, 0x01, 0xc8, 0xc0, 0x25, 0xda, 0xc0, 0x01, 0x78,
    0xc0, 0x6e, 0xa0, 0x01, 0xda, 0xce, 0x93, 0x5b, 0x40, 0xbc, 0x45, 0x56,
    0x92, 0xed, 0x40, 0xfc, 0x00, 0x3d, 0x5a, 0xd4, 0x00, 0x03, 0x5b, 0x40,
    0x01, 0x5a, 0x80, 0x03, 0x5b, 0xa4, 0x01, 0xda, 0xc9, 0x02, 0xe9, 0x00,
    0x01, 0xc3, 0x80, 0xae, 0x90, 0x02, 0xda, 0xc0, 0x02, 0xda, 0x80, 0x00,
    0x23, 0x5a, 0xa8, 0x00, 0x02, 0xa5, 0x40, 0x02, 0xda, 0xce, 0x03, 0xa9,
    0xc0,
};

static const lv_font_fmt_txt_glyph_dsc_t s_glyphs[] = {
    {.bitmap_index = 0, .adv_w = 0, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},
    {.bitmap_index = 0, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '-'
    {.bitmap_index = 3, .adv_w = 32, .box_w = 1, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '.'
    {.bitmap_index = 4, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '/'
    {.bitmap_index = 7, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '0'
    {.bitmap_index = 10, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '1'
    {.bitmap_index = 13, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '2'
    {.bitmap_index = 16, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '3'
    {.bitmap_index = 19, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '4'
    {.bitmap_index = 22, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '5'
    {.bitmap_index = 25, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '6'
    {.bitmap_index = 28, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '7'
    {.bitmap_index = 31, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '8'
    {.bitmap_index = 34, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '9'
    {.bitmap_index = 37, .adv_w = 32, .box_w = 1, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // ':'
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // ';'
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // '<'
    {.bitmap_index = 38, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '='
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // '>'
    {.bitmap_index = 41, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '?'
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // '@'
    {.bitmap_index = 44, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'A'
    {.bitmap_index = 47, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'B'
    {.bitmap_index = 50, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'C'
    {.bitmap_index = 53, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'D'
    {.bitmap_index = 56, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'E'
    {.bitmap_index = 59, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'F'
    {.bitmap_index = 62, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'G'
    {.bitmap_index = 65, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'H'
    {.bitmap_index = 68, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'I'
    {.bitmap_index = 71, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'J'
    {.bitmap_index = 74, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'K'
    {.bitmap_index = 77, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'L'
    {.bitmap_index = 80, .adv_w = 96, .box_w = 5, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'M'
    {.bitmap_index = 85, .adv_w = 80, .box_w = 4, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'N'
    {.bitmap_index = 89, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'O'
    {.bitmap_index = 92, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'P'
    {.bitmap_index = 95, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'Q'
    {.bitmap_index = 98, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'R'
    {.bitmap_index = 101, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'S'
    {.bitmap_index = 104, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'T'
    {.bitmap_index = 107, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'U'
    {.bitmap_index = 110, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'V'
    {.bitmap_index = 113, .adv_w = 96, .box_w = 5, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'W'
    {.bitmap_index = 118, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'X'
    {.bitmap_index = 121, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'Y'
    {.bitmap_index = 124, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'Z'
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // '['
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // 'backslash'
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // ']'
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // '^'
    {.bitmap_index = 127, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // '_'
    {.bitmap_index = 0, .adv_w = 64, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0},  // '`'
    {.bitmap_index = 130, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'a'
    {.bitmap_index = 133, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'b'
    {.bitmap_index = 136, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'c'
    {.bitmap_index = 139, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'd'
    {.bitmap_index = 142, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'e'
    {.bitmap_index = 145, .adv_w = 48, .box_w = 2, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'f'
    {.bitmap_index = 147, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'g'
    {.bitmap_index = 150, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'h'
    {.bitmap_index = 153, .adv_w = 32, .box_w = 1, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'i'
    {.bitmap_index = 154, .adv_w = 48, .box_w = 2, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'j'
    {.bitmap_index = 156, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'k'
    {.bitmap_index = 159, .adv_w = 32, .box_w = 1, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'l'
    {.bitmap_index = 160, .adv_w = 96, .box_w = 5, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'm'
    {.bitmap_index = 165, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'n'
    {.bitmap_index = 168, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'o'
    {.bitmap_index = 171, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'p'
    {.bitmap_index = 174, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'q'
    {.bitmap_index = 177, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'r'
    {.bitmap_index = 180, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 's'
    {.bitmap_index = 183, .adv_w = 48, .box_w = 2, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 't'
    {.bitmap_index = 185, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'u'
    {.bitmap_index = 188, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'v'
    {.bitmap_index = 191, .adv_w = 96, .box_w = 5, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'w'
    {.bitmap_index = 196, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'x'
    {.bitmap_index = 199, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'y'
    {.bitmap_index = 202, .adv_w = 64, .box_w = 3, .box_h = 8, .ofs_x = 0, .ofs_y = -2},  // 'z'
};

static const lv_font_fmt_txt_cmap_t s_cmaps[] = {
    {.range_start = 0x2D, .range_length = 0x7A - 0x2D + 1, .glyph_id_start = 1,
     .unicode_list = NULL, .glyph_id_ofs_list = NULL, .list_length = 0,
     .type = LV_FONT_FMT_TXT_CMAP_FORMAT0_TINY},
};

static const lv_font_fmt_txt_dsc_t s_dsc = {
    .glyph_bitmap = s_bits,
    .glyph_dsc = s_glyphs,
    .cmaps = s_cmaps,
    .kern_dsc = NULL,
    .kern_scale = 0,
    .cmap_num = 1,
    .bpp = 1,
    .kern_classes = 0,
    .bitmap_format = 0,
};

const lv_font_t mw_font_pixel = {
    .get_glyph_dsc = lv_font_get_glyph_dsc_fmt_txt,
    .get_glyph_bitmap = lv_font_get_bitmap_fmt_txt,
    .line_height = 8,
    .base_line = 2,
    .subpx = LV_FONT_SUBPX_NONE,
    .underline_position = -1,
    .underline_thickness = 1,
    .dsc = &s_dsc,
};
