// Pairing of a PC with the device (see pair.h).
//
// SPDX-License-Identifier: MIT
#include "pair.h"

#include <string.h>

#include "hash.h"
#include "memzero.h"
#include "random.h"
#include "x25519.h"

static bool all_zero(const uint8_t* p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

void mw_pair_pc_id(const uint8_t pc_pub[32], uint8_t id[MW_PAIR_ID_LEN]) {
    uint8_t h[32];
    mw_sha256_ctx c;
    mw_sha256_init(&c);
    mw_sha256_update(&c, (const uint8_t*)"ColdPunk pair id", 16);
    mw_sha256_update(&c, pc_pub, 32);
    mw_sha256_final(&c, h);
    memcpy(id, h, MW_PAIR_ID_LEN);
}

const mw_pair_pc_t* mw_pair_find(const mw_pair_table_t* t, const uint8_t id[MW_PAIR_ID_LEN]) {
    if (!t || !t->have_key) return NULL;
    for (int i = 0; i < t->n && i < MW_PAIR_MAX; ++i)
        if (memcmp(t->pc[i].pc_id, id, MW_PAIR_ID_LEN) == 0) return &t->pc[i];
    return NULL;
}

static bool isk_of(uint8_t isk[32], const uint8_t ee[32], const uint8_t es[32], const uint8_t se[32],
                   const uint8_t E_pc[32], const uint8_t E_dev[32], const uint8_t* sid, size_t sid_len) {
    if (all_zero(ee, 32) || all_zero(es, 32) || all_zero(se, 32)) {
        mw_memzero(isk, 32);
        return false;
    }
    uint8_t h[64], l = (uint8_t)sid_len;
    mw_sha512_ctx c;
    mw_sha512_init(&c);
    mw_sha512_update(&c, (const uint8_t*)"ColdPunk-pair-1 isk", 19);
    mw_sha512_update(&c, &l, 1);
    mw_sha512_update(&c, sid, sid_len);
    mw_sha512_update(&c, ee, 32);
    mw_sha512_update(&c, es, 32);
    mw_sha512_update(&c, se, 32);
    mw_sha512_update(&c, E_pc, 32);
    mw_sha512_update(&c, E_dev, 32);
    mw_sha512_final(&c, h);
    memcpy(isk, h, 32);
    mw_memzero(h, sizeof h);
    mw_memzero(&c, sizeof c);
    return true;
}

bool mw_pair_isk_dev(uint8_t isk[32], const uint8_t e_dev[32], const uint8_t dev_priv[32],
                     const uint8_t E_pc[32], const uint8_t S_pc[32], const uint8_t E_dev[32],
                     const uint8_t* sid, size_t sid_len) {
    uint8_t ee[32], es[32], se[32];
    mw_x25519(ee, e_dev, E_pc);
    mw_x25519(es, dev_priv, E_pc);
    mw_x25519(se, e_dev, S_pc);
    bool ok = isk_of(isk, ee, es, se, E_pc, E_dev, sid, sid_len);
    mw_memzero(ee, 32); mw_memzero(es, 32); mw_memzero(se, 32);
    return ok;
}

bool mw_pair_isk_pc(uint8_t isk[32], const uint8_t e_pc[32], const uint8_t pc_priv[32],
                    const uint8_t E_dev[32], const uint8_t S_dev[32], const uint8_t E_pc[32],
                    const uint8_t* sid, size_t sid_len) {
    uint8_t ee[32], es[32], se[32];
    mw_x25519(ee, e_pc, E_dev);
    mw_x25519(es, e_pc, S_dev);
    mw_x25519(se, pc_priv, E_dev);
    bool ok = isk_of(isk, ee, es, se, E_pc, E_dev, sid, sid_len);
    mw_memzero(ee, 32); mw_memzero(es, 32); mw_memzero(se, 32);
    return ok;
}

bool mw_pair_add(mw_pair_table_t* t, const uint8_t pc_pub[32], const uint8_t* name, size_t name_len) {
    uint8_t id[MW_PAIR_ID_LEN];
    mw_pair_pc_id(pc_pub, id);
    int slot = -1;
    for (int i = 0; i < t->n; ++i)
        if (memcmp(t->pc[i].pc_id, id, MW_PAIR_ID_LEN) == 0) slot = i;
    if (slot < 0) {
        if (t->n >= MW_PAIR_MAX) return false;
        slot = t->n++;
    }
    mw_pair_pc_t* p = &t->pc[slot];
    memset(p, 0, sizeof *p);
    memcpy(p->pc_pub, pc_pub, 32);
    memcpy(p->pc_id, id, MW_PAIR_ID_LEN);
    if (name_len > MW_PAIR_NAME_MAX) name_len = MW_PAIR_NAME_MAX;
    for (size_t i = 0; i < name_len; ++i)
        p->name[i] = (name[i] >= 0x20 && name[i] < 0x7F) ? (char)name[i] : '?';
    p->name[name_len] = 0;
    return true;
}

bool mw_pair_remove(mw_pair_table_t* t, const uint8_t id[MW_PAIR_ID_LEN]) {
    for (int i = 0; i < t->n; ++i) {
        if (memcmp(t->pc[i].pc_id, id, MW_PAIR_ID_LEN) != 0) continue;
        for (int j = i; j + 1 < t->n; ++j) t->pc[j] = t->pc[j + 1];
        t->n--;
        mw_memzero(&t->pc[t->n], sizeof t->pc[t->n]);
        return true;
    }
    return false;
}

void mw_pair_new_dev_key(mw_pair_table_t* t, void (*rnd)(void*, size_t)) {
    if (rnd) rnd(t->dev_priv, 32);
    else mw_random_bytes(t->dev_priv, 32);
    mw_x25519_base(t->dev_pub, t->dev_priv);
    t->have_key = true;
}
