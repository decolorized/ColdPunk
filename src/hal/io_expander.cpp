// TCA9554 / PCA9554 8-bit I2C IO expander.  See io_expander.h.
//
// Registers: 0x00 input, 0x01 output latch, 0x02 polarity, 0x03 config
// (bit = 1 -> input, 0 -> output).  The output latch is written before the
// config register so a pin never glitches to the wrong level when it turns
// into an output.
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include <Arduino.h>
#include "display_drivers.h"
#include "io_expander.h"
#include "log.h"

#if !HAS_IO_EXPANDER

bool mw_ioexp_init(void)                { return false; }
bool mw_ioexp_write(int pin, bool high) { (void)pin; (void)high; return false; }
void mw_ioexp_lcd_reset(void)           {}

#else

#include <Wire.h>

#define TCA_REG_OUT 0x01
#define TCA_REG_CFG 0x03

#ifndef IOEXP_I2C_HZ
#define IOEXP_I2C_HZ 400000UL
#endif

static bool    s_ready = false;
static uint8_t s_addr  = (uint8_t)IOEXP_I2C_ADDR;
static uint8_t s_out   = 0xFF;          // output latch shadow
static uint8_t s_cfg   = 0xFF;          // all inputs after power-on

static bool reg_wr(uint8_t reg, uint8_t val)
{
    Wire.beginTransmission(s_addr);
    Wire.write(reg);
    Wire.write(val);
    return Wire.endTransmission() == 0;
}

static bool probe(uint8_t addr)
{
    Wire.beginTransmission(addr);
    return Wire.endTransmission() == 0;
}

static void set_bit(uint8_t* v, int pin, bool on)
{
    if (pin < 0 || pin > 7) return;
    if (on) *v |= (uint8_t)(1u << pin);
    else    *v &= (uint8_t)~(1u << pin);
}

bool mw_ioexp_init(void)
{
    if (s_ready) return true;
    if (!Wire.begin(IOEXP_SDA, IOEXP_SCL, IOEXP_I2C_HZ)) return false;

    // The board header gives the strapped address; the TCA9554 can sit
    // anywhere in 0x20..0x27, so fall back to a scan of that range (no other
    // device on these boards uses it) and log what answered.
    if (!probe(s_addr)) {
        bool found = false;
        for (uint8_t a = 0x20; a <= 0x27 && !found; ++a) {
            if (probe(a)) { s_addr = a; found = true; }
        }
        if (!found) {
            MW_LOGE("ioexp", "TCA9554 not found at 0x%02X..0x27",
                    (unsigned)IOEXP_I2C_ADDR);
            return false;
        }
        MW_LOGI("ioexp", "TCA9554 at 0x%02X (board says 0x%02X)",
                (unsigned)s_addr, (unsigned)IOEXP_I2C_ADDR);
    }

    // Safe levels first, then make those pins outputs.  Pins the board does
    // not name stay inputs (TP_INT, RTC_INT, AXP_IRQ, ...).
    s_out = 0xFF;
    set_bit(&s_out, IOEXP_LCD_RST, true);    // reset released
    set_bit(&s_out, IOEXP_SD_CS, true);      // DAT3 high: SD mode, deselected
    set_bit(&s_out, IOEXP_CAM_PWDN, true);   // camera powered down
    set_bit(&s_out, IOEXP_PA_EN, false);     // speaker amplifier off
    set_bit(&s_out, IOEXP_BL_EN, true);      // 0.3.54: backlight enable
    set_bit(&s_out, IOEXP_TP_RST, true);     // touch reset released
    set_bit(&s_out, IOEXP_LCD_CS, false);    // panel always selected
    s_cfg = 0xFF;
    set_bit(&s_cfg, IOEXP_LCD_RST, false);
    set_bit(&s_cfg, IOEXP_SD_CS, false);
    set_bit(&s_cfg, IOEXP_CAM_PWDN, false);
    set_bit(&s_cfg, IOEXP_PA_EN, false);
    set_bit(&s_cfg, IOEXP_BL_EN, false);
    set_bit(&s_cfg, IOEXP_TP_RST, false);
    set_bit(&s_cfg, IOEXP_LCD_CS, false);
    if (!reg_wr(TCA_REG_OUT, s_out) || !reg_wr(TCA_REG_CFG, s_cfg)) {
        MW_LOGE("ioexp", "TCA9554 register write failed");
        return false;
    }
    s_ready = true;
    return true;
}

bool mw_ioexp_write(int pin, bool high)
{
    if (pin < 0 || pin > 7) return false;
    if (!s_ready && !mw_ioexp_init()) return false;
    set_bit(&s_out, pin, high);
    if ((s_cfg >> pin) & 1u) {           // first use as an output
        set_bit(&s_cfg, pin, false);
        if (!reg_wr(TCA_REG_OUT, s_out)) return false;
        return reg_wr(TCA_REG_CFG, s_cfg);
    }
    return reg_wr(TCA_REG_OUT, s_out);
}

void mw_ioexp_lcd_reset(void)
{
    // 0.3.54: the touch reset (if it is on the expander) goes with the panel
    // reset, so the touch controller starts after the panel is powered.
    if (IOEXP_LCD_RST < 0 && IOEXP_TP_RST < 0) return;
    if (IOEXP_LCD_RST >= 0 && !mw_ioexp_write(IOEXP_LCD_RST, false)) return;
    if (IOEXP_TP_RST >= 0) mw_ioexp_write(IOEXP_TP_RST, false);
    delay(20);
    if (IOEXP_LCD_RST >= 0) mw_ioexp_write(IOEXP_LCD_RST, true);
    if (IOEXP_TP_RST >= 0) mw_ioexp_write(IOEXP_TP_RST, true);
    delay(120);
}

#endif  // HAS_IO_EXPANDER
#endif  // ARDUINO && !MW_HOST_BUILD
