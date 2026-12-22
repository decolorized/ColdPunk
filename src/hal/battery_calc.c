// Pure part of the battery support: no hardware, linked into the host tests.
#include "battery.h"

uint32_t mw_batt_cell_mv(uint32_t pin_mv, uint32_t div_num, uint32_t div_den)
{
    return div_den ? pin_mv * div_num / div_den : 0;
}

// Linear voltage-to-percent.  Crude for a Li-ion discharge curve, but this is
// a status-bar icon (TZ 4.2), not a fuel gauge, and it never lies in the
// direction that matters: a nearly empty cell reads nearly empty.
int mw_batt_percent_from_mv(uint32_t mv, uint32_t mv_empty, uint32_t mv_full)
{
    if (mv < MW_BATT_ABSENT_MV) return -1;
    if (mv <= mv_empty || mv_full <= mv_empty) return 0;
    if (mv >= mv_full) return 100;
    return (int)((mv - mv_empty) * 100u / (mv_full - mv_empty));
}

mw_batt_state_t mw_axp2101_decode(uint8_t status1, uint8_t vbat_h, uint8_t vbat_l,
                                  uint8_t gauge, uint32_t mv_empty, uint32_t mv_full)
{
    mw_batt_state_t s;
    s.percent = -1;
    s.vbus    = (status1 & 0x20) != 0;
    if ((status1 & 0x08) == 0) return s;                 // no battery
    if (gauge >= 1 && gauge <= 100) {
        s.percent = gauge;
    } else {
        const uint32_t mv = ((uint32_t)(vbat_h & 0x1F) << 8) | vbat_l;
        s.percent = mw_batt_percent_from_mv(mv, mv_empty, mv_full);
    }
    return s;
}

bool mw_batt_key_step(mw_batt_key_t* k, bool down)
{
    if (!down) { k->armed = true; k->held = 0; return false; }
    if (!k->armed) return false;
    if (++k->held < MW_BATT_OFF_POLLS) return false;
    k->armed = false;
    k->held  = 0;
    return true;
}
