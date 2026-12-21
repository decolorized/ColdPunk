// Fewer buttons: see button_modes.h.
// SPDX-License-Identifier: MIT
#include "button_modes.h"

#include <string.h>

#define BIT(b) (1u << (unsigned)(b))
#define LR     (BIT(MW_BTN_LEFT) | BIT(MW_BTN_RIGHT))

#define ARROWS (BIT(MW_BTN_UP) | BIT(MW_BTN_DOWN) | BIT(MW_BTN_LEFT) | BIT(MW_BTN_RIGHT))

// 0.3.49 (owner: "в сапере, когда нет кнопок вверх-вниз, не перейти на другую
// строку"): a missing UP is played by LEFT, a missing DOWN by RIGHT. The
// UI moves through lists with UP/DOWN only, so LEFT/RIGHT without UP/DOWN
// used to leave menus and the game stuck on one row.
uint32_t mw_bmode_remap(uint32_t mask, uint32_t present) {
    const bool full = (present & ARROWS) == ARROWS;
    if (full) return mask;
    uint32_t out = mask;
    if (!(present & BIT(MW_BTN_UP)) && (present & BIT(MW_BTN_LEFT))) {
        out &= ~BIT(MW_BTN_LEFT);
        if (mask & BIT(MW_BTN_LEFT)) out |= BIT(MW_BTN_UP);
    }
    if (!(present & BIT(MW_BTN_DOWN)) && (present & BIT(MW_BTN_RIGHT))) {
        out &= ~BIT(MW_BTN_RIGHT);
        if (mask & BIT(MW_BTN_RIGHT)) out |= BIT(MW_BTN_DOWN);
    }
    return out;
}

static int bits(uint32_t v) { int n = 0; while (v) { n += (int)(v & 1u); v >>= 1; } return n; }

mw_bmode_t mw_bmode_for(uint32_t present) {
    present = mw_bmode_remap(present, present);
    if ((present & ARROWS) == ARROWS) return MW_BMODE_FULL;
    // 0.3.52: no SELECT but two or more buttons - both together are SELECT,
    // the first of them is NAV with the two-button gestures.
    if (!(present & BIT(MW_BTN_SELECT)) && bits(present & (ARROWS | BIT(MW_BTN_BACK))) >= 2)
        return MW_BMODE_TWO;
    // SELECT and no BACK (or BACK but no arrow): one button has to do the
    // moving AND the going back - the gestures of the two-button mode.
    if ((present & BIT(MW_BTN_SELECT)) &&
        (!(present & BIT(MW_BTN_BACK)) || !(present & ARROWS)) &&
        (present & (ARROWS | BIT(MW_BTN_BACK))))
        return MW_BMODE_TWO;
    return MW_BMODE_FOUR;
}

uint32_t mw_bmode_logical(uint32_t present) {
    present = mw_bmode_remap(present, present);
    if (mw_bmode_for(present) == MW_BMODE_TWO)
        return (present & ARROWS) | BIT(MW_BTN_UP) | BIT(MW_BTN_DOWN) |
               BIT(MW_BTN_SELECT) | BIT(MW_BTN_BACK);
    return present;
}

void mw_bmap_init(mw_bmap_t* m, uint32_t present) {
    memset(m, 0, sizeof(*m));
    m->present = present;
    m->mode = mw_bmode_for(present);
    present = mw_bmode_remap(present, present);
    m->nav  = MW_BTN_NONE;
    m->chord_sel = m->mode == MW_BMODE_TWO && !(present & BIT(MW_BTN_SELECT));
    if (m->mode == MW_BMODE_TWO) {
        static const mw_button_t order[] = { MW_BTN_DOWN, MW_BTN_UP, MW_BTN_RIGHT,
                                             MW_BTN_LEFT, MW_BTN_BACK };
        for (unsigned i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
            if (present & BIT(order[i])) { m->nav = order[i]; break; }
        }
    }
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

// Plain edges / held / release for button i.
static void pass(mw_bmap_t* m, unsigned i, mw_button_t as, uint32_t phys, uint32_t now,
                 mw_bev_t* out, int cap, int* n) {
    const bool was = (m->prev & (1u << i)) != 0;
    const bool is  = (phys & (1u << i)) != 0;
    if (is && !was) {
        m->down_ms[i] = now;
        put(out, cap, n, as, 0, false);
    } else if (is && was) {
        uint32_t h = now - m->down_ms[i];
        if (h == 0) h = 1;                       // 0 would read as a new press
        put(out, cap, n, as, h, false);
    } else if (!is && was) {
        put(out, cap, n, as, now - m->down_ms[i], true);
    }
}

// No SELECT: like pass(), but the press edge waits MW_BMODE_CHORD_MS so a
// chord (both buttons) does not also report this button.
static void pass_late(mw_bmap_t* m, unsigned i, uint32_t phys, uint32_t now,
                      mw_bev_t* out, int cap, int* n) {
    const uint32_t bit = 1u << i;
    const bool was = (m->prev & bit) != 0;
    const bool is  = (phys & bit) != 0;
    if (is && !was) {
        m->down_ms[i] = now;
        m->pend |= bit;
    } else if (is && was) {
        const uint32_t h = now - m->down_ms[i];
        if (m->pend & bit) {
            if (h < MW_BMODE_CHORD_MS) return;
            m->pend &= ~bit;
            put(out, cap, n, (mw_button_t)i, 0, false);
        } else {
            put(out, cap, n, (mw_button_t)i, h ? h : 1, false);
        }
    } else if (!is && was) {
        if (m->pend & bit) {                    // shorter than the window
            m->pend &= ~bit;
            tap(out, cap, n, (mw_button_t)i);
        } else {
            put(out, cap, n, (mw_button_t)i, now - m->down_ms[i], true);
        }
    }
}

int mw_bmap_poll(mw_bmap_t* m, uint32_t phys, uint32_t now, mw_bev_t* out, int cap) {
    int n = 0;
    if (!m || !out || cap <= 0) return 0;
    phys = mw_bmode_remap(phys, m->present);

    if (m->mode != MW_BMODE_TWO || m->nav == MW_BTN_NONE) {
        for (unsigned i = MW_BTN_UP; i <= MW_BTN_BACK; i++)
            pass(m, i, (mw_button_t)i, phys, now, out, cap, &n);
        m->prev = phys;
        return n;
    }

    const uint32_t nb = BIT(m->nav);

    // ---- TWO without SELECT: two buttons together = SELECT --------------------
    if (m->chord_sel) {
        if (!m->chord && bits(phys) >= 2) {
            // Not once NAV has turned into BACK or the other button was
            // already reported: then it is not a chord.
            const bool nav_free = !(m->prev & nb) || !m->nav_back;
            const uint32_t told = m->prev & ~nb & ~m->pend;
            if (nav_free && !told) {
                // A finished single NAV press waiting for its window
                // belongs to the earlier press: report it first.
                if (m->taps == 1) tap(out, cap, &n, MW_BTN_DOWN);
                m->taps = 0;
                m->pend = 0;
                m->chord = true;
                m->chord_ms = now;
                put(out, cap, &n, MW_BTN_SELECT, 0, false);
            }
        }
        if (m->chord) {
            if (!phys) {                                   // all released
                put(out, cap, &n, MW_BTN_SELECT, now - m->chord_ms, true);
                m->chord = false;
            } else {
                const uint32_t h = now - m->chord_ms;
                put(out, cap, &n, MW_BTN_SELECT, h ? h : 1, false);
            }
            m->prev = phys;
            return n;
        }
    }

    // ---- TWO: SELECT (and any other wired button but NAV) as it is ----------
    for (unsigned i = MW_BTN_UP; i <= MW_BTN_BACK; i++) {
        if (i == (unsigned)m->nav) continue;
        if (m->chord_sel) pass_late(m, i, phys, now, out, cap, &n);
        else pass(m, i, (mw_button_t)i, phys, now, out, cap, &n);
    }

    // ---- TWO: NAV gestures ---------------------------------------------------
    const bool was = (m->prev & nb) != 0;
    const bool is  = (phys & nb) != 0;
    const uint32_t selb = BIT(MW_BTN_SELECT);

    // SELECT + NAV pressed together: only SELECT counts. NAV pressed while
    // SELECT is held, or SELECT pressed while NAV is held (before BACK).
    if (!m->chord_sel && is) {
        const bool sel_now = (phys & selb) != 0;
        const bool sel_new = sel_now && !(m->prev & selb);
        if ((!was && sel_now) || (was && sel_new && !m->nav_back)) {
            if (!m->nav_cancel && was && m->nav_second) m->taps = 0;   // half a double: dropped
            m->nav_cancel = true;
        }
    }
    if (m->nav_cancel) {
        if (!is) m->nav_cancel = false;                    // chord half released
        m->prev = phys;
        // A single press from before the chord still reports when due.
        if (m->taps == 1 && (int32_t)(now - m->tap_deadline) >= 0) {
            m->taps = 0;
            tap(out, cap, &n, MW_BTN_DOWN);
        }
        return n;
    }

    // A single press whose window ran out: report it now (unless the press
    // in progress is the second half of a double).
    if (m->taps == 1 && (int32_t)(now - m->tap_deadline) >= 0 && !(was && m->nav_second)) {
        m->taps = 0;
        tap(out, cap, &n, MW_BTN_DOWN);
    }

    if (is && !was) {                                   // press
        m->nav_down_ms   = now;
        m->nav_back      = false;
        m->nav_back_long = false;
        // The second press of a double counts when it STARTS in the window.
        m->nav_second    = (m->taps == 1 && (int32_t)(now - m->tap_deadline) < 0);
    } else if (is && was) {                             // held
        const uint32_t h = now - m->nav_down_ms;
        if (h >= MW_BMODE_BACK_MS && !m->nav_back) {
            m->nav_back = true;
            // A pending single tap belongs to the earlier press.
            if (m->taps == 1) tap(out, cap, &n, MW_BTN_DOWN);
            m->taps = 0;
        }
        if (h >= MW_BMODE_BACK_LONG_MS && !m->nav_back_long) {
            m->nav_back_long = true;
            put(out, cap, &n, MW_BTN_BACK, 0, false);
            put(out, cap, &n, MW_BTN_BACK, MW_BMODE_BACK_MS, false);
            put(out, cap, &n, MW_BTN_BACK, MW_BMODE_BACK_MS, true);
        }
    } else if (!is && was) {                            // release
        if (m->nav_back_long) {
            // sent while held
        } else if (m->nav_back) {
            tap(out, cap, &n, MW_BTN_BACK);
        } else if (m->taps == 1 && m->nav_second) {
            m->taps = 0;
            tap(out, cap, &n, MW_BTN_UP);               // double press
        } else {
            if (m->taps == 1) tap(out, cap, &n, MW_BTN_DOWN);   // late: two singles
            m->taps = 1;
            m->tap_deadline = now + MW_BMODE_DOUBLE_MS;
        }
    }
    m->prev = phys;
    return n;
}
