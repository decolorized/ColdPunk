// The partition layouts of the five builds (flash_layout.h), shared by the
// device and the host tests. partitions*.csv in the project folder are the
// same tables for the Arduino build; tools/test/test_flash_layouts.c checks
// that they agree.
// SPDX-License-Identifier: MIT
#include "flash_layout.h"

#include <string.h>

#define NVS     { "nvs",     1, 0x02, 0x9000,   0x5000 }
#define OTADATA { "otadata", 1, 0x00, 0xE000,   0x2000 }

const mw_layout_t mw_layouts[] = {
    { "16",  "partitions.csv",        16, true,  5, { NVS, OTADATA,
        { "app0",    0, 0x10, 0x10000,  0x400000 },
        { "storage", 1, 0x82, 0x410000, 0x7F0000 },
        { "app1",    0, 0x11, 0xC00000, 0x400000 } } },
    { "8ab", "partitions-8mb-ab.csv",  8, true,  5, { NVS, OTADATA,
        { "app0",    0, 0x10, 0x10000,  0x200000 },
        { "app1",    0, 0x11, 0x210000, 0x200000 },
        { "storage", 1, 0x82, 0x410000, 0x3E0000 } } },
    { "8",   "partitions-8mb.csv",     8, false, 4, { NVS, OTADATA,
        { "app0",    0, 0x10, 0x10000,  0x400000 },
        { "storage", 1, 0x82, 0x410000, 0x3E0000 } } },
    { "4ab", "partitions-4mb-ab.csv",  4, true,  5, { NVS, OTADATA,
        { "app0",    0, 0x10, 0x10000,  0x1C0000 },
        { "app1",    0, 0x11, 0x1D0000, 0x1C0000 },
        { "storage", 1, 0x82, 0x390000, 0x070000 } } },
    { "4",   "partitions-4mb.csv",     4, false, 4, { NVS, OTADATA,
        { "app0",    0, 0x10, 0x10000,  0x200000 },
        { "storage", 1, 0x82, 0x210000, 0x1F0000 } } },
};
const size_t mw_layouts_n = sizeof mw_layouts / sizeof mw_layouts[0];

const mw_layout_t* mw_layout_find(uint8_t mb, bool ab)
{
    for (size_t i = 0; i < mw_layouts_n; i++)
        if (mw_layouts[i].mb == mb && mw_layouts[i].ab == ab) return &mw_layouts[i];
    return NULL;
}

const mw_layout_t* mw_layout_self(void)
{
    return mw_layout_find(MW_FLASH_MB, MW_FLASH_AB != 0);
}

const mw_pt_part_t* mw_layout_part(const mw_layout_t* l, const char* label)
{
    if (!l || !label) return NULL;
    for (uint8_t i = 0; i < l->n; i++)
        if (strcmp(l->p[i].label, label) == 0) return &l->p[i];
    return NULL;
}

static void put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t* p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

// Entry: AA 50, type, subtype, offset, size, label[16] (NUL padded), flags.
void mw_layout_table(const mw_layout_t* l, uint8_t out[MW_PT_LEN], mw_md5_fn md5)
{
    memset(out, 0xFF, MW_PT_LEN);
    size_t at = 0;
    for (uint8_t i = 0; i < l->n; i++, at += 32) {
        uint8_t* e = out + at;
        e[0] = 0xAA; e[1] = 0x50;
        e[2] = l->p[i].type;
        e[3] = l->p[i].subtype;
        put32(e + 4, l->p[i].offset);
        put32(e + 8, l->p[i].size);
        memset(e + 12, 0, 16);
        strncpy((char*)e + 12, l->p[i].label, 16);
        put32(e + 28, 0);
    }
    out[at] = 0xEB; out[at + 1] = 0xEB;        // then 14 x FF (already)
    if (md5) md5(out, at, out + at + 16);
}

int mw_layout_parse(const uint8_t* bin, mw_pt_part_t out[MW_PT_MAX], char labels[MW_PT_MAX][17])
{
    int n = 0;
    for (size_t at = 0; at + 32 <= MW_PT_LEN && n < MW_PT_MAX; at += 32) {
        const uint8_t* e = bin + at;
        if (e[0] != 0xAA || e[1] != 0x50) break;
        memcpy(labels[n], e + 12, 16);
        labels[n][16] = 0;
        out[n].label = labels[n];
        out[n].type = e[2];
        out[n].subtype = e[3];
        out[n].offset = get32(e + 4);
        out[n].size = get32(e + 8);
        if (get32(e + 28) != 0) return -1;     // flags: none of ours has any
        n++;
    }
    return n;
}

const mw_layout_t* mw_layout_match(const mw_pt_part_t* p, int n)
{
    for (size_t i = 0; i < mw_layouts_n; i++) {
        const mw_layout_t* l = &mw_layouts[i];
        if (n != (int)l->n) continue;
        bool same = true;
        for (int k = 0; k < n && same; k++)
            same = strcmp(p[k].label, l->p[k].label) == 0 && p[k].type == l->p[k].type &&
                   p[k].subtype == l->p[k].subtype && p[k].offset == l->p[k].offset &&
                   p[k].size == l->p[k].size;
        if (same) return l;
    }
    return NULL;
}
