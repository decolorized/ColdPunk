// Battery measurement (0.3.57).  Which circuit a board has is BATTERY_DRIVER
// in its header; the public answer stays mw_battery_percent() of hal.h.
//
//   BATTERY_ADC      divider on BATTERY_ADC_PIN (chargers TP4054, TP4065,
//                    ETA6098 give no data: only the cell voltage is known)
//   BATTERY_AXP2101  PMU with its own fuel gauge, I2C 0x34
#ifndef MW_BATTERY_H
#define MW_BATTERY_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- pure helpers (battery_calc.c, host test test_battery.c) --------------

// Below this no cell can be running the board: the pin floats, the battery is
// not fitted, or the divider is switched off while USB powers the board.
#define MW_BATT_ABSENT_MV 2500u

// Millivolts at the ADC pin -> millivolts of the cell.
uint32_t mw_batt_cell_mv(uint32_t pin_mv, uint32_t div_num, uint32_t div_den);
// Linear percent between empty and full; -1 when mv < MW_BATT_ABSENT_MV.
int      mw_batt_percent_from_mv(uint32_t mv, uint32_t mv_empty, uint32_t mv_full);

// AXP2101 registers (names as in X-Powers' XPowersLib).
#define MW_AXP2101_ADDR         0x34
#define MW_AXP2101_REG_STATUS1  0x00   // bit5 VBUS good, bit3 battery present
#define MW_AXP2101_REG_CHIP_ID  0x03   // 0x4A
#define MW_AXP2101_REG_COMMON   0x10   // bit0 soft power-off
#define MW_AXP2101_REG_ADC_EN   0x30   // bit0 battery voltage, bit1 TS
#define MW_AXP2101_REG_VBAT_H   0x34   // 13-bit battery voltage, 1 mV
#define MW_AXP2101_REG_TS_CTRL  0x50
#define MW_AXP2101_REG_BAT_DET  0x68   // bit0 battery detection
#define MW_AXP2101_REG_PERCENT  0xA4   // fuel gauge, 0..100
#define MW_AXP2101_CHIP_ID      0x4A

typedef struct {
    int  percent;        // -1: no battery
    bool vbus;           // USB power present
} mw_batt_state_t;

// Registers -> state.  The gauge is used when its value is plausible, the
// cell voltage otherwise (the gauge reads 0 until it has learnt the cell).
mw_batt_state_t mw_axp2101_decode(uint8_t status1, uint8_t vbat_h, uint8_t vbat_l,
                                  uint8_t gauge, uint32_t mv_empty, uint32_t mv_full);

// Power key of a board that latches its own supply: called about once a
// second with "key is down".  True once when the key has been held for
// MW_BATT_OFF_POLLS calls; the press that switched the board on is ignored.
#define MW_BATT_OFF_POLLS 3
typedef struct { bool armed; uint8_t held; } mw_batt_key_t;
bool mw_batt_key_step(mw_batt_key_t* k, bool down);

// ---- device (battery.cpp) -------------------------------------------------
void mw_battery_power_hold(void);     // latch the supply, first thing at boot
void mw_battery_init(void);           // after the touch panel (shared I2C)
void mw_battery_poll(void);           // UI task only, about once a second
bool mw_battery_vbus_present(void);   // false when the board cannot tell

// 0.3.66: switching the board off from software. Possible with an AXP2101
// (its REG10 bit0 drops every rail, on USB power too; the PWR key starts it
// again) and with a supply latch (BATTERY_PWR_HOLD_PIN, battery only). A
// charger without a switch (TP4054, TP4065, ETA6098 alone, SW6106) cannot.
bool mw_battery_can_power_off(void);
// UI task only (shared I2C). Does not return when the power goes. false: the
// board is still running (USB feeds a latch board, or the PMU did not answer)
// and everything is as before.
bool mw_battery_power_off(void);

#ifdef __cplusplus
}
#endif

#endif  // MW_BATTERY_H
