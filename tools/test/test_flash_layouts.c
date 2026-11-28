// The flash layouts (src/wallet/flash_layouts.c, 2026-11): the tables in the
// code agree with partitions*.csv of the project folder and with
// tools/flash/layouts.txt of the flash scripts, the binary table builder and
// parser round-trip, and the layouts keep the rules the device and the
// scripts rely on (nvs / otadata in place, nothing overlaps, within flash).
// Run from tools/test (make): the project folder is ../..
#include "test_framework.h"

#include "wallet/flash_layout.h"

#ifndef MW_PROJECT_DIR
#define MW_PROJECT_DIR "../.."
#endif

static int read_csv(const char* name, mw_pt_part_t out[MW_PT_MAX], char labels[MW_PT_MAX][17])
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s", MW_PROJECT_DIR, name);
    FILE* f = fopen(path, "r");
    if (!f) { printf("    cannot open %s\n", path); return -1; }
    char line[256];
    int n = 0;
    while (fgets(line, sizeof line, f) && n < MW_PT_MAX) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char lbl[32], type[16], sub[16];
        unsigned long off = 0, size = 0;
        if (sscanf(line, " %31[^, ] , %15[^, ] , %15[^, ] , %lx , %lx", lbl, type, sub, &off, &size) != 5)
            continue;
        snprintf(labels[n], 17, "%.16s", lbl);
        out[n].label = labels[n];
        out[n].type = strcmp(type, "app") == 0 ? 0 : 1;
        out[n].subtype = strcmp(sub, "ota_0") == 0 ? 0x10 : strcmp(sub, "ota_1") == 0 ? 0x11
                       : strcmp(sub, "nvs") == 0 ? 0x02 : strcmp(sub, "ota") == 0 ? 0x00
                       : strcmp(sub, "spiffs") == 0 ? 0x82 : 0xFF;
        out[n].offset = (uint32_t)off;
        out[n].size = (uint32_t)size;
        n++;
    }
    fclose(f);
    return n;
}

MW_TEST(test_csv_files_match)
{
    for (size_t i = 0; i < mw_layouts_n; i++) {
        mw_pt_part_t p[MW_PT_MAX];
        char labels[MW_PT_MAX][17];
        const int n = read_csv(mw_layouts[i].csv, p, labels);
        CHECK_EQ_INT(n, mw_layouts[i].n);
        CHECK(mw_layout_match(p, n) == &mw_layouts[i]);
    }
}

static uint32_t hexcol(const char* s)
{
    return strcmp(s, "-") == 0 ? 0 : (uint32_t)strtoul(s, NULL, 16);
}

MW_TEST(test_layouts_txt_matches)
{
    FILE* f = fopen(MW_PROJECT_DIR "/tools/flash/layouts.txt", "r");
    CHECK(f != NULL);
    if (!f) return;
    char line[256];
    size_t rows = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char name[8], c[7][16];
        int mb = 0, ab = 0;
        if (sscanf(line, "%7s %d %d %15s %15s %15s %15s %15s %15s", name, &mb, &ab,
                   c[0], c[1], c[2], c[3], c[4], c[5]) != 9) continue;
        rows++;
        const mw_layout_t* l = mw_layout_find((uint8_t)mb, ab != 0);
        CHECK(l != NULL);
        if (!l) continue;
        CHECK(strcmp(l->name, name) == 0);
        const mw_pt_part_t* a0 = mw_layout_part(l, "app0");
        const mw_pt_part_t* a1 = mw_layout_part(l, "app1");
        const mw_pt_part_t* st = mw_layout_part(l, "storage");
        CHECK(a0 && st);
        if (!a0 || !st) continue;
        CHECK_EQ_INT(a0->offset, hexcol(c[0]));
        CHECK_EQ_INT(a0->size, hexcol(c[1]));
        CHECK_EQ_INT(a1 ? a1->offset : 0, hexcol(c[2]));
        CHECK_EQ_INT(a1 ? a1->size : 0, hexcol(c[3]));
        CHECK_EQ_INT(st->offset, hexcol(c[4]));
        CHECK_EQ_INT(st->size, hexcol(c[5]));
    }
    fclose(f);
    CHECK_EQ_INT(rows, mw_layouts_n);
}

static int overlap(const mw_pt_part_t* a, const mw_pt_part_t* b)
{
    return a->offset < b->offset + b->size && b->offset < a->offset + a->size;
}

MW_TEST(test_layout_rules)
{
    for (size_t i = 0; i < mw_layouts_n; i++) {
        const mw_layout_t* l = &mw_layouts[i];
        const mw_pt_part_t* nvs = mw_layout_part(l, "nvs");
        const mw_pt_part_t* ota = mw_layout_part(l, "otadata");
        const mw_pt_part_t* a0 = mw_layout_part(l, "app0");
        CHECK(nvs && nvs->offset == 0x9000 && nvs->size == 0x5000);
        CHECK(ota && ota->offset == 0xE000 && ota->size == 0x2000);
        CHECK(a0 && a0->offset == 0x10000);
        CHECK_EQ_INT(mw_layout_part(l, "app1") != NULL, l->ab);
        for (uint8_t a = 0; a < l->n; a++) {
            CHECK(l->p[a].offset + l->p[a].size <= ((uint32_t)l->mb << 20));
            CHECK(l->p[a].offset >= 0x9000);
            // apps on 64 KiB, data on 4 KiB boundaries
            CHECK((l->p[a].offset & (l->p[a].type == 0 ? 0xFFFFu : 0xFFFu)) == 0);
            for (uint8_t b = a + 1; b < l->n; b++) CHECK(!overlap(&l->p[a], &l->p[b]));
        }
        if (l->ab) {
            const mw_pt_part_t* a1 = mw_layout_part(l, "app1");
            CHECK(a1 && a1->size == a0->size);
        }
    }
    // The table of 0.3.x is layout 8: it must become 16 (and 8ab) on the
    // device without moving the storage.
    const mw_layout_t* old = mw_layout_find(8, false);
    const mw_layout_t* l16 = mw_layout_find(16, true);
    const mw_layout_t* l8ab = mw_layout_find(8, true);
    CHECK(old && l16 && l8ab);
    CHECK_EQ_INT(mw_layout_part(old, "storage")->offset, mw_layout_part(l16, "storage")->offset);
    CHECK(mw_layout_part(l16, "storage")->size >= mw_layout_part(old, "storage")->size);
    CHECK_EQ_INT(mw_layout_part(old, "storage")->offset, mw_layout_part(l8ab, "storage")->offset);
    // This build's own layout.
    CHECK(mw_layout_self() != NULL);
    CHECK_EQ_INT(mw_layout_self()->mb, MW_FLASH_MB);
}

static void fake_md5(const uint8_t* d, size_t n, uint8_t out[16])
{
    uint8_t x = 0;
    for (size_t i = 0; i < n; i++) x = (uint8_t)(x * 31u + d[i]);
    memset(out, x, 16);
}

MW_TEST(test_table_roundtrip)
{
    for (size_t i = 0; i < mw_layouts_n; i++) {
        uint8_t bin[MW_PT_LEN];
        mw_layout_table(&mw_layouts[i], bin, fake_md5);
        const size_t at = 32u * mw_layouts[i].n;
        CHECK(bin[at] == 0xEB && bin[at + 1] == 0xEB);
        for (size_t k = 2; k < 16; k++) CHECK(bin[at + k] == 0xFF);
        uint8_t m[16];
        fake_md5(bin, at, m);
        CHECK_EQ_MEM(bin + at + 16, m, 16);
        for (size_t k = at + 32; k < MW_PT_LEN; k++) CHECK(bin[k] == 0xFF);
        mw_pt_part_t p[MW_PT_MAX];
        char labels[MW_PT_MAX][17];
        CHECK_EQ_INT(mw_layout_parse(bin, p, labels), mw_layouts[i].n);
        CHECK(mw_layout_match(p, mw_layouts[i].n) == &mw_layouts[i]);
    }
    // An erased sector is no table; a changed size is no known layout.
    uint8_t blank[MW_PT_LEN];
    memset(blank, 0xFF, sizeof blank);
    mw_pt_part_t p[MW_PT_MAX];
    char labels[MW_PT_MAX][17];
    CHECK_EQ_INT(mw_layout_parse(blank, p, labels), 0);
    uint8_t bin[MW_PT_LEN];
    mw_layout_table(&mw_layouts[0], bin, fake_md5);
    bin[32 * 3 + 8] ^= 0x10;                  // storage (4th entry of "16") size
    const int n = mw_layout_parse(bin, p, labels);
    CHECK(mw_layout_match(p, n) == NULL);
}

int main(void)
{
    printf("== test_flash_layouts ==\n");
    RUN_TEST(test_csv_files_match);
    RUN_TEST(test_layouts_txt_matches);
    RUN_TEST(test_layout_rules);
    RUN_TEST(test_table_roundtrip);
    return mw_test_summary();
}
