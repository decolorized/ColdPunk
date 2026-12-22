// Battery arithmetic of src/hal/battery_calc.c (0.3.57).
#include "test_framework.h"
#include "hal/battery.h"
#include "hal/battery_calc.c"   // pure code; included here so that the Makefile needs no entry for it

MW_TEST(test_adc)
{
    // ES3C28P: 200K/200K, x2.  Waveshare 1.28 / 2 / 2.8: 200K/100K, x3.
    CHECK(mw_batt_cell_mv(2090, 2, 1) == 4180);
    CHECK(mw_batt_cell_mv(1400, 3, 1) == 4200);
    CHECK(mw_batt_cell_mv(1000, 3, 0) == 0);           // broken header

    CHECK(mw_batt_percent_from_mv(4200, 3300, 4180) == 100);
    CHECK(mw_batt_percent_from_mv(4180, 3300, 4180) == 100);
    CHECK(mw_batt_percent_from_mv(3740, 3300, 4180) == 50);
    CHECK(mw_batt_percent_from_mv(3300, 3300, 4180) == 0);
    CHECK(mw_batt_percent_from_mv(2900, 3300, 4180) == 0);
    CHECK(mw_batt_percent_from_mv(3700, 4180, 3300) == 0);
    // No cell fitted: unknown, never "0 %" (that would block updates).
    CHECK(mw_batt_percent_from_mv(0, 3300, 4180) == -1);
    CHECK(mw_batt_percent_from_mv(2499, 3300, 4180) == -1);

    // The old 2:1 ratio of the 1.28" board made a full cell read as empty.
    CHECK(mw_batt_percent_from_mv(mw_batt_cell_mv(1400, 2, 1), 3300, 4180) == 0);
}

MW_TEST(test_axp2101)
{
    mw_batt_state_t s;
    // battery present, USB good, gauge 73 %
    s = mw_axp2101_decode(0x28, 0x0F, 0xA0, 73, 3300, 4180);
    CHECK(s.percent == 73 && s.vbus);
    // on battery
    s = mw_axp2101_decode(0x08, 0x0F, 0xA0, 100, 3300, 4180);
    CHECK(s.percent == 100 && !s.vbus);
    // USB only: whatever the gauge says, there is no battery
    s = mw_axp2101_decode(0x20, 0x0F, 0xA0, 55, 3300, 4180);
    CHECK(s.percent == -1 && s.vbus);
    // gauge not ready (0) or garbage (0xFF): from the voltage, 0x0E9C = 3740 mV
    s = mw_axp2101_decode(0x08, 0x0E, 0x9C, 0, 3300, 4180);
    CHECK(s.percent == 50);
    s = mw_axp2101_decode(0x08, 0xEE, 0x9C, 0xFF, 3300, 4180);  // reserved bits set
    CHECK(s.percent == 50);
    // empty cell with an honest 0
    s = mw_axp2101_decode(0x08, 0x0C, 0x80, 0, 3300, 4180);     // 3200 mV
    CHECK(s.percent == 0);
}

MW_TEST(test_power_key)
{
    mw_batt_key_t k = { false, 0 };
    // The press that switched the board on does not switch it off.
    for (int i = 0; i < 20; ++i) CHECK(!mw_batt_key_step(&k, true));
    CHECK(!mw_batt_key_step(&k, false));
    // A short press does nothing, a long one fires exactly once.
    CHECK(!mw_batt_key_step(&k, true));
    CHECK(!mw_batt_key_step(&k, true));
    CHECK(!mw_batt_key_step(&k, false));
    CHECK(!mw_batt_key_step(&k, true));
    CHECK(!mw_batt_key_step(&k, true));
    CHECK(mw_batt_key_step(&k, true));
    CHECK(!mw_batt_key_step(&k, true));
}

int main(void) {
    RUN_TEST(test_adc);
    RUN_TEST(test_axp2101);
    RUN_TEST(test_power_key);
    return mw_test_summary();
}
