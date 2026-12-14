// Bluetooth LE link CPB1 on the device (0.3.39): NimBLE peripheral, the
// GATT service of tools/docs/ble_link.md §5 and the task that runs the
// endpoint of src/transfer/cpb1_link.c.
//
// The radio is on only while the "Обмен по Bluetooth" screen is open
// (§4.1, §11.3): mw_ble_start() powers the controller, takes a new random
// static address and advertises for T_ADV; mw_ble_stop() drops the
// connection, turns the controller off, returns its memory and wipes the
// session keys. No pairing, no bonding, nothing written to NVS (§5.4).
//
// SPDX-License-Identifier: MIT
#ifndef MW_HAL_BLE_H
#define MW_HAL_BLE_H

#include <stdbool.h>
#include <stdint.h>

#include "../config/app_config.h"
#include "../transfer/cpb1.h"
#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

// Settings byte ble_opts (§14.4): bits 0-1 power, bit 2 name without ID.
#define MW_BLE_PWR_NORMAL  0      // 0 dBm (also the value 3)
#define MW_BLE_PWR_LOW     1      // -12 dBm
#define MW_BLE_PWR_HIGH    2      // +9 dBm
#define MW_BLE_OPT_NO_ID   0x04u
static inline unsigned mw_ble_power_of(uint8_t opts) {
    const unsigned p = opts & 3u;
    return p == 3u ? (unsigned)MW_BLE_PWR_NORMAL : p;
}
static inline bool mw_ble_no_id(uint8_t opts) { return (opts & MW_BLE_OPT_NO_ID) != 0; }

// Radio state for the screen.
enum {
    MW_BLE_RADIO_OFF = 0,
    MW_BLE_RADIO_STARTING,       // controller on, waiting for the host to sync
    MW_BLE_RADIO_ADV,            // visible (advertising)
    MW_BLE_RADIO_CONN            // a PC is connected
};
// Why the device stopped being visible by itself.
enum {
    MW_BLE_OFF_NONE = 0,
    MW_BLE_OFF_TIMEOUT,          // T_ADV passed without a connection
    MW_BLE_OFF_FAILS,            // N_FAIL failed attempts in a row
    MW_BLE_OFF_ERROR             // the stack failed
};

typedef struct {
    uint8_t       radio;         // MW_BLE_RADIO_*
    uint8_t       off_why;       // MW_BLE_OFF_*
    uint32_t      adv_left_ms;   // while advertising
    unsigned      fails;         // failed attempts in a row (§4.1)
    cpb1_status_t link;          // the session of the current / last connection
    uint32_t      seq;           // bumped on every change worth redrawing
} mw_ble_status_t;

// true when the build includes the BLE link and the board allows it.
bool     mw_ble_available(void);
// name: "ColdPunk XXXX-XXXX" etc. (§4.2), id: "XXXX-XXXX" or "" (CONFIRMED),
// power: MW_BLE_PWR_*. MW_ERR_MEMORY when the internal heap has less than
// MW_BLE_MIN_FREE_INTERNAL or the record buffers do not fit.
mw_err_t mw_ble_start(const char* name, const char* id, unsigned power);
void     mw_ble_stop(void);
bool     mw_ble_running(void);
void     mw_ble_status(mw_ble_status_t* st);
// "Отключить": SEALED{CLOSE(4)} / ABORT(4), drop the link, visible again
// for a new T_ADV. Not counted as a failed attempt.
void     mw_ble_disconnect(void);
// Called from the BLE task whenever the screen should be rebuilt (radio or
// session state changed). The UI passes mw_ui_wake.
void     mw_ble_set_notify(void (*fn)(void));
// Milliseconds since the last whole record from the PC (UINT32_MAX: none).
uint32_t mw_ble_idle_ms(void);
// Internal RAM now (free, largest block) and what mw_ble_start() needs, bytes;
// shown with "not enough memory". Zeros when BLE is not built.
void     mw_ble_mem(uint32_t* free_b, uint32_t* largest_b, uint32_t* need_b);
// 0.3.41 pairing (ble_link.md §8.8): the paired PCs for the endpoint (UI task,
// after mw_ble_start and after every change of the store), and "Запомнить
// этот ПК" ticked: PAIRED(dev_pub) to the PC of the current session.
void     mw_ble_set_pairs(const mw_pair_table_t* t);
bool     mw_ble_pair_accept(const uint8_t dev_pub[32]);

#ifdef __cplusplus
}
#endif
#endif
