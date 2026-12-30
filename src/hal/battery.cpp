// Battery measurement on the device.  See battery.h.
//
// Threads: mw_battery_percent() is called from the UI task and from the
// crypto task (power checks before an update or an eFuse burn).  The I2C bus
// is shared with the touch panel, which the UI task polls, and Arduino's Wire
// keeps one receive buffer: so the PMU is read only by mw_battery_poll() in
// the UI task and everyone else gets the last value.  The ADC path may run in
// any task, it is serialised by the RNG lock.
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include <Arduino.h>
#include "display_drivers.h"
#include "battery.h"
#include "log.h"
#include "../crypto/random.h"

#if BATTERY_DRIVER == BATTERY_AXP2101
#include <Wire.h>

#if BATTERY_I2C_SDA < 0 || BATTERY_I2C_SCL < 0
#error "BATTERY_AXP2101 needs BATTERY_I2C_SDA / BATTERY_I2C_SCL"
#endif
// One Wire bus: the PMU has to sit on the touch bus when there is one.
#if HAS_TOUCH && (TOUCH_DRIVER != TOUCH_XPT2046) && \
    (BATTERY_I2C_SDA != TOUCH_SDA || BATTERY_I2C_SCL != TOUCH_SCL)
#error "BATTERY_AXP2101 must share the I2C pins of the touch panel"
#endif

static volatile int  s_percent = -1;
static volatile bool s_vbus    = false;
static bool          s_pmu     = false;
static uint8_t       s_fails   = 0;

static bool rd(uint8_t reg, uint8_t* buf, size_t len)
{
    Wire.beginTransmission((uint8_t)MW_AXP2101_ADDR);
    Wire.write(reg);
    if (Wire.endTransmission(false) != 0) return false;
    if ((size_t)Wire.requestFrom((int)MW_AXP2101_ADDR, (int)len) != len) return false;
    for (size_t i = 0; i < len; ++i) buf[i] = (uint8_t)Wire.read();
    return true;
}

static bool update_bits(uint8_t reg, uint8_t clear, uint8_t set)
{
    uint8_t v;
    if (!rd(reg, &v, 1)) return false;
    const uint8_t w = (uint8_t)((v & (uint8_t)~clear) | set);
    if (w == v) return true;
    Wire.beginTransmission((uint8_t)MW_AXP2101_ADDR);
    Wire.write(reg);
    Wire.write(w);
    return Wire.endTransmission() == 0;
}

static void pmu_read(void)
{
    uint8_t st, v[2], g;
    if (!rd(MW_AXP2101_REG_STATUS1, &st, 1) || !rd(MW_AXP2101_REG_VBAT_H, v, 2) ||
        !rd(MW_AXP2101_REG_PERCENT, &g, 1)) {
        // One lost transfer keeps the old value; a dead PMU must not leave a
        // stale "80 %" that lets an update start.
        if (s_fails < 5 && ++s_fails == 5) { s_percent = -1; s_vbus = false; }
        return;
    }
    s_fails = 0;
    const mw_batt_state_t b = mw_axp2101_decode(st, v[0], v[1], g,
                                                BATTERY_MV_EMPTY, BATTERY_MV_FULL);
    s_percent = b.percent;
    s_vbus    = b.vbus;
}

void mw_battery_init(void)
{
#if !(HAS_TOUCH && (TOUCH_DRIVER != TOUCH_XPT2046))
    if (!Wire.begin(BATTERY_I2C_SDA, BATTERY_I2C_SCL, 400000UL)) return;
#endif
    uint8_t id = 0;
    if (!rd(MW_AXP2101_REG_CHIP_ID, &id, 1) || id != MW_AXP2101_CHIP_ID) {
        MW_LOGE("batt", "AXP2101 not found (id 0x%02x)", (unsigned)id);
        return;
    }
    // Measuring only: supply rails and charge settings stay as the chip was
    // programmed at the factory.  These boards have no battery thermistor, so
    // the TS input is taken out of the charger's decisions, as in Waveshare's
    // own examples; with it on, charging may never start.
    const bool ok = update_bits(MW_AXP2101_REG_TS_CTRL, 0x0F, 0x10) &&
                    update_bits(MW_AXP2101_REG_ADC_EN, 0x02, 0x01) &&
                    update_bits(MW_AXP2101_REG_BAT_DET, 0x00, 0x01);
    s_pmu = true;
    pmu_read();
    MW_LOGI("batt", "AXP2101 %s, battery %d%%, usb power %d",
            ok ? "ready" : "setup failed", s_percent, (int)s_vbus);
}

int  mw_battery_percent(void)      { return s_percent; }
bool mw_battery_vbus_present(void) { return s_vbus; }
static void measure(void)          { if (s_pmu) pmu_read(); }

bool mw_battery_can_power_off(void) { return s_pmu; }
static void supply_off(void)
{
    if (!update_bits(MW_AXP2101_REG_COMMON, 0x00, 0x01))
        MW_LOGE("batt", "AXP2101 did not take the power-off");
}
static void supply_back(void)      {}

#else   // ---- divider on an ADC pin, or nothing ----------------------------

void mw_battery_init(void)         {}
bool mw_battery_vbus_present(void) { return false; }
static void measure(void)          {}

#if BATTERY_PWR_HOLD_PIN >= 0
bool mw_battery_can_power_off(void) { return true; }
static void supply_off(void)       { digitalWrite(BATTERY_PWR_HOLD_PIN, LOW); }
static void supply_back(void)      { digitalWrite(BATTERY_PWR_HOLD_PIN, HIGH); }
#else
bool mw_battery_can_power_off(void) { return false; }
static void supply_off(void)       {}
static void supply_back(void)      {}
#endif

int mw_battery_percent(void)
{
#if BATTERY_DRIVER == BATTERY_ADC
    // Eight samples through the calibrated ADC path; the divider is on the
    // board, so the header supplies its ratio.
    // The SAR ADC is also the TRNG's noise source: switch the entropy source
    // off for the reads and back on after them (random.h), under the RNG lock.
    uint32_t acc = 0;
    mw_random_adc_begin();
    for (int i = 0; i < 8; ++i) acc += analogReadMilliVolts(BATTERY_ADC_PIN);
    mw_random_adc_end();
    return mw_batt_percent_from_mv(
        mw_batt_cell_mv(acc / 8u, BATTERY_DIV_NUM, BATTERY_DIV_DEN),
        BATTERY_MV_EMPTY, BATTERY_MV_FULL);
#else
    return -1;                          // no fuel gauge on this board
#endif
}
#endif  // BATTERY_DRIVER

// ---------------------------------------------------------------------------
// Supply latch (Waveshare 2.8: IO7 holds the battery switch, IO6 = PWR key)
// ---------------------------------------------------------------------------
void mw_battery_power_hold(void)
{
#if BATTERY_PWR_HOLD_PIN >= 0
    pinMode(BATTERY_PWR_HOLD_PIN, OUTPUT);
    digitalWrite(BATTERY_PWR_HOLD_PIN, HIGH);
#endif
#if BATTERY_PWR_KEY_PIN >= 0
    pinMode(BATTERY_PWR_KEY_PIN, INPUT_PULLUP);
#endif
}

bool mw_battery_power_off(void)
{
    if (!mw_battery_can_power_off()) return false;
    supply_off();
    delay(500);                         // the rails are gone long before this
    // Still here: a latch board runs from USB. The latch goes back, so that
    // pulling the cable does not cut a session that started meanwhile.
    supply_back();
    return false;
}

void mw_battery_poll(void)
{
#if BATTERY_PWR_HOLD_PIN >= 0 && BATTERY_PWR_KEY_PIN >= 0
    static mw_batt_key_t key = { false, 0 };
    if (mw_batt_key_step(&key, digitalRead(BATTERY_PWR_KEY_PIN) == LOW)) {
        // The key itself still feeds the board: dark screen now, power gone
        // when it is released.  With USB plugged in the board stays alive and
        // restarts instead, which locks it as well.
        MW_LOGI("batt", "power key held: switching off");
        mw_display_backlight(0);
        digitalWrite(BATTERY_PWR_HOLD_PIN, LOW);
        while (digitalRead(BATTERY_PWR_KEY_PIN) == LOW) delay(20);
        delay(500);
        mw_reboot();
    }
#endif
    measure();
}

#endif  // ARDUINO && !MW_HOST_BUILD
