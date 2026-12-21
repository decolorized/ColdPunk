// Fewer buttons: see button_modes.h.
// SPDX-License-Identifier: MIT
#include "button_modes.h"

#include <string.h>

#define BIT(b)  (1u << (unsigned)(b))
#define ARROWS  (BIT(MW_BTN_UP) | BIT(MW_BTN_DOWN) | BIT(MW_BTN_LEFT) | BIT(MW_BTN_RIGHT))
#define ALL6    (ARROWS | BIT(MW_BTN_SELECT) | BIT(MW_BTN_BACK))
// Roles without all four arrows (0.3.53).
#define PREV_ANY  (BIT(MW_BTN_UP) | BIT(MW_BTN_LEFT))
#define NEXT_ANY  (BIT(MW_BTN_DOWN) | BIT(MW_BTN_RIGHT))
// Two buttons: Esc plays "previous", Enter plays "next" (owner: "для 2
// кнопок еще enter=вправо, esc=влево").
#define PREV2_ANY (PREV_ANY | BIT(MW_BTN_BACK))
#define NEXT2_ANY (NEXT_ANY | BIT(MW_BTN_SELECT))

static int bits(uint32_t v) { int n = 0; while (v) { n += (int)(v & 1u); v >>= 1; } return n; }

bool mw_bmode_valid(uint32_t present, const char** why) {
    const char* r = NULL;
    present &= ALL6;
    const int n = bits(present);
    if (n == 0 || present == ALL6) {
        r = NULL;
    } else if (n == 1) {
        r = "one button is not enough: use 2, 3, 4 or 6 buttons";
    } else if (n == 5) {
        r = "5 buttons are not supported: use 2, 3, 4 or 6 buttons";
    } else if (n == 2) {
        if (bits(present & PREV2_ANY) != 1 || bits(present & NEXT2_ANY) != 1)
            r = "2 buttons: one 'previous' (UP, LEFT or BACK) and one 'next' (DOWN, RIGHT or SELECT)";
    } else if (bits(present & PREV_ANY) != 1 || bits(present & NEXT_ANY) != 1 ||
               !(present & BIT(MW_BTN_SELECT)) || (n == 4 && !(present & BIT(MW_BTN_BACK)))) {
        r = n == 3 ? "3 buttons: 'previous' (UP or LEFT), 'next' (DOWN or RIGHT) and SELECT"
                   : "4 buttons: 'previous' (UP or LEFT), 'next' (DOWN or RIGHT), SELECT and BACK";
    }
    if (why) *why = r;
    return r == NULL;
}

mw_bmode_t mw_bmode_for(uint32_t present) {
    present &= ALL6;
    // All four arrows: the full layout (also a legacy board without
    // SELECT/BACK, which the compile-time check refuses anyway).
    if ((present & ARROWS) == ARROWS) return MW_BMODE_FULL;
    const int n = bits(present);
    if (n <= 2) return MW_BMODE_TWO;
    if (!(present & BIT(MW_BTN_SELECT))) return MW_BMODE_TWO;      // best effort
    if (present & BIT(MW_BTN_BACK)) return MW_BMODE_FOUR;
    return MW_BMODE_THREE;
}

uint32_t mw_bmode_remap(uint32_t mask, uint32_t present) {
    present &= ALL6;
    if ((present & ARROWS) == ARROWS) return mask;
    const bool two = mw_bmode_for(present) == MW_BMODE_TWO;
    uint32_t out = mask & ~(BIT(MW_BTN_LEFT) | BIT(MW_BTN_RIGHT));
    if (mask & BIT(MW_BTN_LEFT))  out |= BIT(MW_BTN_UP);
    if (mask & BIT(MW_BTN_RIGHT)) out |= BIT(MW_BTN_DOWN);
    if (two) {
        out &= ~(BIT(MW_BTN_SELECT) | BIT(MW_BTN_BACK));
        if (mask & BIT(MW_BTN_BACK))   out |= BIT(MW_BTN_UP);
        if (mask & BIT(MW_BTN_SELECT)) out |= BIT(MW_BTN_DOWN);
    }
    return out;
}

uint32_t mw_bmode_logical(uint32_t present) {
    switch (mw_bmode_for(present)) {
    case MW_BMODE_FULL:  return present & ALL6;
    case MW_BMODE_FOUR:  return BIT(MW_BTN_UP) | BIT(MW_BTN_DOWN) | BIT(MW_BTN_SELECT) | BIT(MW_BTN_BACK);
    case MW_BMODE_THREE: return BIT(MW_BTN_UP) | BIT(MW_BTN_DOWN) | BIT(MW_BTN_SELECT);
    case MW_BMODE_TWO:   return BIT(MW_BTN_UP) | BIT(MW_BTN_DOWN) | BIT(MW_BTN_SELECT);
    }
    return present;
}

bool mw_bmode_has_back(uint32_t present) {
    const mw_bmode_t mode = mw_bmode_for(present);
    return (mode == MW_BMODE_FULL || mode == MW_BMODE_FOUR) && (present & BIT(MW_BTN_BACK));
}

void mw_bmap_init(mw_bmap_t* m, uint32_t present) {
    memset(m, 0, sizeof(*m));
    m->present = present & ALL6;
    m->mode = mw_bmode_for(m->present);
}

void mw_bmap_set_raw(mw_bmap_t* m, bool raw) {
    if (!m || m->raw == raw) return;
    m->raw = raw;
    // A button held across the switch reports nothing more until released.
    m->chord = false;
    for (unsigned i = 0; i < 8; i++) m->longed[i] = true;
}

static void put(mw_bev_t* out, int cap, int* n, mw_button_t b, uint32_t hold, bool rel) {
    if (*n >= cap) return;
    out[*n].b = b;
    out[*n].hold_ms = hold;
    out[*n].released = rel;
    (*n)++;
}

// A whole short press: edge, then release.
static void tap(mw_bev_t* out, int cap, int* n, mw_button_t b) {
    put(out, cap, n, b, 0, false);
    put(out, cap, n, b, MW_BMODE_TAP_MS, true);
}

// A whole long press: edge, held past the long mark, release.
static void tap_long(mw_bev_t* out, int cap, int* n, mw_button_t b) {
    put(out, cap, n, b, 0, false);
    put(out, cap, n, b, MW_BMODE_LONG_MS, false);
    put(out, cap, n, b, MW_BMODE_LONG_MS, true);
}

// Plain edges / held / release for logical button i.
static void pass(mw_bmap_t* m, unsigned i, uint32_t mask, uint32_t now,
                 mw_bev_t* out, int cap, int* n) {
    const bool was = (m->prev & (1u << i)) != 0;
    const bool is  = (mask & (1u << i)) != 0;
    if (is && !was) {
        m->down_ms[i] = now;
        put(out, cap, n, (mw_button_t)i, 0, false);
    } else if (is && was) {
        uint32_t h = now - m->down_ms[i];
        if (h == 0) h = 1;                       // 0 would read as a new press
        put(out, cap, n, (mw_button_t)i, h, false);
    } else if (!is && was) {
        put(out, cap, n, (mw_button_t)i, now - m->down_ms[i], true);
    }
}

int mw_bmap_poll(mw_bmap_t* m, uint32_t phys, uint32_t now, mw_bev_t* out, int cap) {
    int n = 0;
    if (!m || !out || cap <= 0) return 0;
    const uint32_t mask = mw_bmode_remap(phys & m->present, m->present);

    if (m->mode != MW_BMODE_TWO || m->raw) {
        for (unsigned i = MW_BTN_UP; i <= MW_BTN_BACK; i++) pass(m, i, mask, now, out, cap, &n);
        m->prev = mask;
        return n;
    }

    // ---- TWO: UP = previous, DOWN = next ------------------------------------
    const uint32_t ub = BIT(MW_BTN_UP), db = BIT(MW_BTN_DOWN);
    for (unsigned i = MW_BTN_UP; i <= MW_BTN_DOWN; i++) {
        const uint32_t b = 1u << i;
        if ((mask & b) && !(m->prev & b)) { m->down_ms[i] = now; m->longed[i] = false; }
    }
    // Both together = SELECT, unless one of them already did its long action.
    if (!m->chord && (mask & ub) && (mask & db) &&
        !m->longed[MW_BTN_UP] && !m->longed[MW_BTN_DOWN]) {
        m->chord = true;
        m->chord_ms = now;
        m->longed[MW_BTN_UP] = m->longed[MW_BTN_DOWN] = true;   // no taps on release
        put(out, cap, &n, MW_BTN_SELECT, 0, false);
    }
    if (m->chord) {
        if (!(mask & (ub | db))) {
            put(out, cap, &n, MW_BTN_SELECT, now - m->chord_ms, true);
            m->chord = false;
        } else {
            const uint32_t h = now - m->chord_ms;
            put(out, cap, &n, MW_BTN_SELECT, h ? h : 1, false);
        }
        m->prev = mask;
        return n;
    }
    for (unsigned i = MW_BTN_UP; i <= MW_BTN_DOWN; i++) {
        const uint32_t b = 1u << i;
        const bool was = (m->prev & b) != 0;
        const bool is  = (mask & b) != 0;
        if (is && was) {
            if (!m->longed[i] && now - m->down_ms[i] >= MW_BMODE_LONG_MS) {
                m->longed[i] = true;
                if (i == MW_BTN_DOWN) tap(out, cap, &n, MW_BTN_SELECT);      // choose
                else                  tap_long(out, cap, &n, MW_BTN_SELECT); // confirm
            }
        } else if (!is && was) {
            if (!m->longed[i]) tap(out, cap, &n, (mw_button_t)i);
            m->longed[i] = false;
        }
    }
    m->prev = mask;
    return n;
}
