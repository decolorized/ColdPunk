// Bluetooth LE link CPB1 on the device (0.3.39): NimBLE host of the
// esp32 Arduino core 3.3.x (its sdkconfig for the S3 has
// CONFIG_BT_NIMBLE_ENABLED), used through the plain NimBLE C API - no
// Arduino BLE library. See ble.h and tools/docs/ble_link.md.
//
// Tasks:
//   NimBLE host (core 0, the stack's own): GAP events and GATT access. It
//     only copies RX writes and connection events into a ring buffer.
//   "cpb1" worker (core 1): takes them out in order, runs the endpoint
//     (cpb1_link.c: session crypto, protocol 3 via mw_link_handle_ble),
//     sends the TX notifications, timeouts, advertising.
//
// NOT YET RUN ON A BOARD. To check first on ES3C28P: free internal heap
// before / after (MW_BLE_MIN_FREE_INTERNAL), the .bin size, 20 start/stop
// cycles of the screen, Windows 11 and Android, MTU 23.
//
// SPDX-License-Identifier: MIT
#include "ble.h"

#include <string.h>

#include "display_drivers.h"   // board_config.h + HAS_BLE

#if HAS_BLE

#include <Arduino.h>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/ringbuf.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

#include <esp_bt.h>
#include <host/ble_hs.h>
#include <host/ble_gap.h>
#include <host/ble_hs_id.h>
#include <host/util/util.h>
#include <nimble/nimble_port.h>
#include <nimble/nimble_port_freertos.h>
#include <services/gap/ble_svc_gap.h>
#include <services/gatt/ble_svc_gatt.h>

#include "hal.h"
#include "log.h"
#include "../transfer/link.h"
#include "../crypto/aes_gcm.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"

#define TAG          "ble"
#define RING_BYTES   (96 * 1024)       // > window 32 KiB in frames of 17 bytes at MTU 23
#define FRAME_MAX    256
#define STOP_WAIT_MS 3000              // for the link, the worker, the host task
#define DROP_WAIT_MS 300               // let the last notifications go out
#define N_FAIL       3

// The core releases the BLE controller memory at boot unless a BLE library
// is linked (esp32-hal-misc.c initArduino -> btMemRelease). This build uses
// the controller only from the BLE screen, so keep it.
extern "C" bool bleInUse(void) { return true; }

namespace {

enum : uint8_t { EV_FRAME = 0, EV_CONNECT, EV_DISCONNECT, EV_SUBSCRIBE, EV_MTU, EV_ADV_DONE, EV_SYNC };

struct ble_t {
    bool               running;
    volatile bool      stop;
    volatile bool      worker_done;   // the worker left its loop; stop() deletes it
    TaskHandle_t       worker;
    bool               stuck;         // the stack did not stop: off until a restart
    volatile bool      host_done;     // the host task is past nimble_port_run()
    SemaphoreHandle_t  mu;              // guards dev and the status fields
    RingbufHandle_t    ring;
    volatile bool      ring_overflow;
    cpb1_dev_t*        dev;
    char               name[CPB1_NAME_MAX + 1];
    char               id[17];
    unsigned           power;
    uint8_t            own_addr_type;
    // radio state (worker)
    uint8_t            radio, off_why;
    bool               synced, connected, adv_on, adv_timed_out, user_drop;
    uint16_t           conn;
    uint32_t           adv_start_ms;
    unsigned           fails;
    uint32_t           drop_since;
    uint32_t           seq;
    uint8_t            pend[FRAME_MAX];  // a notification the stack did not take
    size_t             pend_n;
};
ble_t g_b;
void (*volatile s_notify)(void);
uint8_t s_last_state;

uint16_t s_tx_handle;
ble_uuid128_t s_uuid_svc, s_uuid_rx, s_uuid_tx, s_uuid_info;
ble_gatt_chr_def s_chrs[4];
ble_gatt_svc_def s_svcs[2];

void* ps_alloc(size_t n) {
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p ? p : malloc(n);
}
void ps_free(void* p) { free(p); }

// ------------------------------------------------------------------ port
size_t port_handle(const uint8_t* msg, size_t len, uint8_t* out, size_t cap) {
    return mw_link_handle_ble(msg, len, out, cap);
}

bool port_log_pop(uint8_t* level, char* line, size_t cap) {
    static const char* const k_private[] = {"[auth]", "[pin]", "[unlock]", "[pass", "[devauth]", "[secure"};
    mw_log_level_t lv;
    char buf[MW_LOG_LINE_MAX];
    for (int k = 0; k < 8; ++k) {
        if (!mw_log_pop(&lv, buf, sizeof buf)) return false;
        bool priv = false;
        for (const char* t : k_private) if (strncmp(buf, t, strlen(t)) == 0) priv = true;
        if (priv || (lv != MW_LOG_PROGRESS && lv != MW_LOG_ERROR)) continue;
        *level = (uint8_t)lv;
        strncpy(line, buf, cap - 1);
        line[cap - 1] = '\0';
        return true;
    }
    return false;
}

// ------------------------------------------------------------------ host side
void push_event(uint8_t type, const uint8_t* data, size_t n) {
    uint8_t item[1 + FRAME_MAX];
    if (n > FRAME_MAX) { g_b.ring_overflow = true; return; }
    item[0] = type;
    if (n) memcpy(item + 1, data, n);
    if (!g_b.ring || xRingbufferSend(g_b.ring, item, 1 + n, 0) != pdTRUE) g_b.ring_overflow = true;
    if (g_b.worker) xTaskNotifyGive(g_b.worker);
}

void push_u16(uint8_t type, uint16_t v) {
    const uint8_t b[2] = { (uint8_t)v, (uint8_t)(v >> 8) };
    push_event(type, b, 2);
}

int chr_access(uint16_t conn, uint16_t attr, ble_gatt_access_ctxt* ctxt, void* arg) {
    (void)attr;
    const uintptr_t which = (uintptr_t)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR && which == 1) {
        const uint16_t n = OS_MBUF_PKTLEN(ctxt->om);
        uint8_t buf[FRAME_MAX];
        uint16_t got = 0;
        if (n > FRAME_MAX || ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof buf, &got) != 0) {
            g_b.ring_overflow = true;               // longer than any MTU we offer
            return 0;
        }
        push_event(EV_FRAME, buf, got);
        return 0;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR && which == 3) {
        uint8_t v[CPB1_INFO_MAX];
        const size_t n = cpb1_info_value(g_b.name, false, v, sizeof v);
        return os_mbuf_append(ctxt->om, v, n) == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    (void)conn;
    return BLE_ATT_ERR_UNLIKELY;
}

int gap_event(ble_gap_event* ev, void* arg);

int adv_start(void) {
    uint8_t adv[31], rsp[31];
    const size_t an = cpb1_adv_data(g_b.name, adv);
    const size_t rn = cpb1_scan_rsp(rsp);
    int rc = ble_gap_adv_set_data(adv, (int)an);
    if (rc == 0) rc = ble_gap_adv_rsp_set_data(rsp, (int)rn);
    if (rc != 0) return rc;
    ble_gap_adv_params p;
    memset(&p, 0, sizeof p);
    p.conn_mode = BLE_GAP_CONN_MODE_UND;
    p.disc_mode = BLE_GAP_DISC_MODE_GEN;
    p.itvl_min = 160;                                 // 100 ms (§4.4)
    p.itvl_max = 160;
    p.channel_map = 0;                                // all three
    return ble_gap_adv_start(g_b.own_addr_type, NULL, (int32_t)MW_BLE_ADV_S * 1000, &p, gap_event, NULL);
}

void set_power(void) {
    esp_power_level_t lvl = ESP_PWR_LVL_N0;
    if (g_b.power == MW_BLE_PWR_LOW) lvl = ESP_PWR_LVL_N12;
    if (g_b.power == MW_BLE_PWR_HIGH) lvl = ESP_PWR_LVL_P9;
    esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_ADV, lvl);
    esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_DEFAULT, lvl);
}

void on_sync(void) {
    // §4.5: a new random static address for every opening of the screen;
    // the public MAC of the chip never goes on air.
    ble_addr_t a;
    if (ble_hs_id_gen_rnd(0, &a) == 0 && ble_hs_id_set_rnd(a.val) == 0) {
        g_b.own_addr_type = BLE_OWN_ADDR_RANDOM;
        push_event(EV_SYNC, NULL, 0);
    } else {
        push_event(EV_ADV_DONE, NULL, 0);             // worker: error
    }
}

void on_reset(int reason) { MW_LOGE(TAG, "host reset %d", reason); }

int gap_event(ble_gap_event* ev, void* arg) {
    (void)arg;
    switch (ev->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (ev->connect.status == 0) {
            const uint16_t h = ev->connect.conn_handle;
            push_u16(EV_CONNECT, h);
            // §5.2: 2M PHY, DLE 251, 15-30 ms, supervision 4 s; the PC decides.
            ble_gap_set_prefered_le_phy(h, BLE_GAP_LE_PHY_2M_MASK, BLE_GAP_LE_PHY_2M_MASK, 0);
            ble_gap_set_data_len(h, 251, 2120);
            ble_gap_upd_params up;
            memset(&up, 0, sizeof up);
            up.itvl_min = 12; up.itvl_max = 24; up.latency = 0; up.supervision_timeout = 400;
            ble_gap_update_params(h, &up);
        } else {
            push_event(EV_DISCONNECT, NULL, 0);
        }
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        push_event(EV_DISCONNECT, NULL, 0);
        return 0;
    case BLE_GAP_EVENT_ADV_COMPLETE: {
        const uint8_t r = ev->adv_complete.reason == BLE_HS_ETIMEOUT ? 1 : 0;
        push_event(EV_ADV_DONE, &r, 1);
        return 0;
    }
    case BLE_GAP_EVENT_SUBSCRIBE:
        if (ev->subscribe.attr_handle == s_tx_handle) {
            const uint8_t on = ev->subscribe.cur_notify ? 1 : 0;
            push_event(EV_SUBSCRIBE, &on, 1);
        }
        return 0;
    case BLE_GAP_EVENT_MTU:
        push_u16(EV_MTU, ev->mtu.value);
        return 0;
    case BLE_GAP_EVENT_NOTIFY_TX:
        if (g_b.worker) xTaskNotifyGive(g_b.worker);
        return 0;
    // §5.4: no pairing, no bonding. NimBLE has no "refuse the request" hook,
    // so any attempt ends the connection.
    case BLE_GAP_EVENT_ENC_CHANGE:
    case BLE_GAP_EVENT_PASSKEY_ACTION:
        MW_LOGE(TAG, "pairing attempt refused");
        ble_gap_terminate(ev->type == BLE_GAP_EVENT_ENC_CHANGE ? ev->enc_change.conn_handle
                                                               : ev->passkey.conn_handle,
                          BLE_ERR_AUTH_FAIL);
        return 0;
    case BLE_GAP_EVENT_REPEAT_PAIRING:
        return BLE_GAP_REPEAT_PAIRING_IGNORE;
    default:
        return 0;
    }
}

void host_task(void* param) {
    (void)param;
    nimble_port_run();
    // 0.3.78: nimble_port_stop() returns while nimble_port_run() still reads the
    // context that nimble_port_deinit() frees, so mw_ble_stop() waits for this.
    g_b.host_done = true;
    nimble_port_freertos_deinit();
}

// ------------------------------------------------------------------ worker
void bump(void) {
    g_b.seq++;
    if (s_notify) s_notify();
}

void handle_item(const uint8_t* it, size_t n, uint32_t now) {
    const uint8_t t = it[0];
    const uint8_t* p = it + 1;
    n -= 1;
    switch (t) {
    case EV_FRAME:
        cpb1_dev_on_frame(g_b.dev, p, n, now);
        break;
    case EV_CONNECT: {
        g_b.conn = (uint16_t)(p[0] | (p[1] << 8));
        g_b.connected = true;
        g_b.adv_on = false;
        g_b.radio = MW_BLE_RADIO_CONN;
        g_b.user_drop = false;
        g_b.drop_since = 0;
        g_b.pend_n = 0;
        cpb1_dev_connect(g_b.dev, ble_att_mtu(g_b.conn), now);
        MW_LOGP("ble: connected");
        bump();
        break;
    }
    case EV_DISCONNECT: {
        if (g_b.connected) {
            cpb1_status_t st;
            cpb1_dev_status(g_b.dev, &st);
            // a paired HELLO of an unknown PC (ABORT 10) guesses nothing; a
            // failed pairing proof counts like a wrong code
            const bool fail = !st.confirmed && !g_b.user_drop &&
                              (st.end_reason != CPB1_E_PAIR || st.paired);
            cpb1_dev_disconnect(g_b.dev);
            if (st.confirmed) g_b.fails = 0;
            else if (fail) g_b.fails++;
            MW_LOGP("ble: closed (reason %u)", (unsigned)st.end_reason);
        }
        g_b.connected = false;
        g_b.pend_n = 0;
        g_b.radio = MW_BLE_RADIO_ADV;                 // the worker re-advertises
        bump();
        break;
    }
    case EV_SUBSCRIBE:
        cpb1_dev_subscribe(g_b.dev, n && p[0]);
        bump();
        break;
    case EV_MTU:
        cpb1_dev_set_mtu(g_b.dev, (uint16_t)(p[0] | (p[1] << 8)));
        break;
    case EV_ADV_DONE:
        g_b.adv_on = false;
        if (n && p[0]) g_b.adv_timed_out = true;      // T_ADV passed
        else if (!n && !g_b.connected) { g_b.off_why = MW_BLE_OFF_ERROR; }
        bump();
        break;
    case EV_SYNC:
        g_b.synced = true;
        set_power();
        g_b.radio = MW_BLE_RADIO_ADV;
        bump();
        break;
    default:
        break;
    }
}

// Hands frames to the stack while it takes them.
void pump_tx(void) {
    if (!g_b.connected) return;
    for (int budget = 0; budget < 64; ++budget) {
        if (!g_b.pend_n) {
            g_b.pend_n = cpb1_dev_next_frame(g_b.dev, g_b.pend, sizeof g_b.pend);
            if (!g_b.pend_n) return;
        }
        os_mbuf* om = ble_hs_mbuf_from_flat(g_b.pend, (uint16_t)g_b.pend_n);
        if (!om) return;                              // no buffers: retry later
        const int rc = ble_gatts_notify_custom(g_b.conn, s_tx_handle, om);   // consumes om
        if (rc == BLE_HS_ENOMEM || rc == BLE_HS_EBUSY) return;
        if (rc != 0) { g_b.pend_n = 0; return; }      // link going away
        g_b.pend_n = 0;
    }
}

void worker(void* param) {
    (void)param;
    uint8_t* item;
    size_t n;
    while (!g_b.stop) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(20));
        const uint32_t now = millis();
        xSemaphoreTake(g_b.mu, portMAX_DELAY);
        while ((item = (uint8_t*)xRingbufferReceive(g_b.ring, &n, 0)) != NULL) {
            if (n) handle_item(item, n, now);
            mw_memzero(item, n);
            vRingbufferReturnItem(g_b.ring, item);
        }
        if (g_b.ring_overflow && g_b.connected) {
            // A frame was lost (the PC ignored our credit): the stream is broken.
            g_b.ring_overflow = false;
            cpb1_dev_close(g_b.dev, CPB1_E_FORMAT);
        }
        cpb1_dev_tick(g_b.dev, now);
        pump_tx();

        cpb1_status_t st;
        cpb1_dev_status(g_b.dev, &st);
        if ((uint8_t)st.state != s_last_state) {
            s_last_state = (uint8_t)st.state;
            if (st.state == CPB1_S_READY) MW_LOGP("ble: code confirmed");
            bump();
        }
        mw_link_set_ble(true, g_b.connected && st.state == CPB1_S_READY);
        if (g_b.connected && cpb1_dev_drop_wanted(g_b.dev) && !g_b.pend_n) {
            if (!g_b.drop_since) g_b.drop_since = now ? now : 1;
            if (now - g_b.drop_since >= DROP_WAIT_MS) {
                ble_gap_terminate(g_b.conn, BLE_ERR_REM_USER_CONN_TERM);
                g_b.drop_since = now + 5000;          // once; DISCONNECT event follows
            }
        }
        // Visibility (§4.1): advertise while nobody is connected, for T_ADV,
        // stop after N_FAIL failures or when T_ADV ran out.
        if (g_b.synced && !g_b.connected && !g_b.adv_on && g_b.off_why == MW_BLE_OFF_NONE) {
            if (g_b.adv_timed_out) {
                g_b.off_why = MW_BLE_OFF_TIMEOUT;
                g_b.radio = MW_BLE_RADIO_OFF;
                bump();
            } else if (g_b.fails >= N_FAIL) {
                g_b.off_why = MW_BLE_OFF_FAILS;
                g_b.radio = MW_BLE_RADIO_OFF;
                bump();
            } else if (adv_start() == 0) {
                g_b.adv_on = true;
                g_b.adv_start_ms = now;
                g_b.radio = MW_BLE_RADIO_ADV;
                bump();
            } else {
                g_b.off_why = MW_BLE_OFF_ERROR;
                g_b.radio = MW_BLE_RADIO_OFF;
                bump();
            }
        }
        xSemaphoreGive(g_b.mu);
    }
    // mw_ble_stop() deletes the task once it sees worker_done.
    g_b.worker_done = true;
    for (;;) vTaskSuspend(NULL);
}

void free_all(void) {
    if (g_b.dev) { cpb1_dev_destroy(g_b.dev); g_b.dev = NULL; }
    if (g_b.ring) {
        uint8_t* it;
        size_t n;
        while ((it = (uint8_t*)xRingbufferReceive(g_b.ring, &n, 0)) != NULL) {
            mw_memzero(it, n);
            vRingbufferReturnItem(g_b.ring, it);
        }
        vRingbufferDeleteWithCaps(g_b.ring);
        g_b.ring = NULL;
    }
    mw_memzero(g_b.pend, sizeof g_b.pend);
    g_b.pend_n = 0;
}

void build_gatt(void) {
    s_uuid_svc.u.type = BLE_UUID_TYPE_128;  memcpy(s_uuid_svc.value, cpb1_uuid_svc, 16);
    s_uuid_rx.u.type = BLE_UUID_TYPE_128;   memcpy(s_uuid_rx.value, cpb1_uuid_rx, 16);
    s_uuid_tx.u.type = BLE_UUID_TYPE_128;   memcpy(s_uuid_tx.value, cpb1_uuid_tx, 16);
    s_uuid_info.u.type = BLE_UUID_TYPE_128; memcpy(s_uuid_info.value, cpb1_uuid_info, 16);
    memset(s_chrs, 0, sizeof s_chrs);
    memset(s_svcs, 0, sizeof s_svcs);
    // No security flags anywhere (§5.1): the OS must not start pairing.
    s_chrs[0].uuid = &s_uuid_rx.u;
    s_chrs[0].access_cb = chr_access;
    s_chrs[0].arg = (void*)(uintptr_t)1;
    s_chrs[0].flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP;
    s_chrs[1].uuid = &s_uuid_tx.u;
    s_chrs[1].access_cb = chr_access;
    s_chrs[1].arg = (void*)(uintptr_t)2;
    s_chrs[1].flags = BLE_GATT_CHR_F_NOTIFY;
    s_chrs[1].val_handle = &s_tx_handle;
    s_chrs[2].uuid = &s_uuid_info.u;
    s_chrs[2].access_cb = chr_access;
    s_chrs[2].arg = (void*)(uintptr_t)3;
    s_chrs[2].flags = BLE_GATT_CHR_F_READ;
    s_svcs[0].type = BLE_GATT_SVC_TYPE_PRIMARY;
    s_svcs[0].uuid = &s_uuid_svc.u;
    s_svcs[0].characteristics = s_chrs;
}

}  // namespace

extern "C" {

bool mw_ble_available(void) { return true; }
void mw_ble_set_notify(void (*fn)(void)) { s_notify = fn; }
bool mw_ble_running(void) { return g_b.running; }

void mw_ble_mem(uint32_t* free_b, uint32_t* largest_b, uint32_t* need_b) {
    if (free_b) *free_b = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    if (largest_b) *largest_b = (uint32_t)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (need_b) *need_b = (uint32_t)MW_BLE_MIN_FREE_INTERNAL;
}

mw_err_t mw_ble_start(const char* name, const char* id, unsigned power) {
    if (g_b.running) return MW_OK;
    if (!name || !cpb1_name_valid(name)) return MW_ERR_INVALID_ARG;
    if (g_b.stuck) return MW_ERR_IO;
    if (heap_caps_get_free_size(MALLOC_CAP_INTERNAL) < (size_t)MW_BLE_MIN_FREE_INTERNAL) {
        MW_LOGE(TAG, "not enough internal RAM for Bluetooth (%u bytes free)",
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
        return MW_ERR_MEMORY;
    }
    if (!g_b.mu) g_b.mu = xSemaphoreCreateMutex();
    if (!g_b.mu) return MW_ERR_MEMORY;
    if (!mw_link_inited()) mw_link_init();

    snprintf(g_b.name, sizeof g_b.name, "%s", name);
    snprintf(g_b.id, sizeof g_b.id, "%s", id ? id : "");
    g_b.power = power;
    g_b.radio = MW_BLE_RADIO_STARTING;
    g_b.off_why = MW_BLE_OFF_NONE;
    g_b.synced = g_b.connected = g_b.adv_on = g_b.adv_timed_out = g_b.user_drop = false;
    g_b.fails = 0;
    g_b.ring_overflow = false;
    g_b.pend_n = 0;
    s_last_state = CPB1_S_IDLE;

    cpb1_port_t port = {};
    port.handle = port_handle;
    port.log_pop = port_log_pop;
    port.alloc = ps_alloc;
    port.free = ps_free;
    g_b.dev = cpb1_dev_create(&port, CPB1_RX_WINDOW);
    g_b.ring = xRingbufferCreateWithCaps(RING_BYTES, RINGBUF_TYPE_NOSPLIT,
                                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!g_b.dev || !g_b.ring || !cpb1_dev_set_identity(g_b.dev, g_b.name, g_b.id)) {
        free_all();
        MW_LOGE(TAG, "no memory for the Bluetooth link");
        return MW_ERR_MEMORY;
    }

    // 0.3.76: no AES peripheral while the controller runs (aes_gcm.c): saving
    // the paired PCs hung and the key image cache read back wrong.
    // 0.3.78: it stays off until the next restart, also after Bluetooth.
    mw_aes_gcm_hw_pause(1);
    mw_random_radio(1);                 // the SAR ADC belongs to the radio now
    if (nimble_port_init() != ESP_OK) {
        mw_random_radio(0);
        free_all();
        MW_LOGE(TAG, "nimble_port_init failed");
        return MW_ERR_IO;
    }
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.gatts_register_cb = NULL;
    ble_hs_cfg.store_status_cb = NULL;
    ble_hs_cfg.store_read_cb = NULL;              // §5.4: no key store at all
    ble_hs_cfg.store_write_cb = NULL;
    ble_hs_cfg.store_delete_cb = NULL;
    ble_hs_cfg.sm_io_cap = BLE_HS_IO_NO_INPUT_OUTPUT;
    ble_hs_cfg.sm_bonding = 0;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 0;
    ble_hs_cfg.sm_our_key_dist = 0;
    ble_hs_cfg.sm_their_key_dist = 0;

    build_gatt();
    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(s_svcs);
    if (rc == 0) rc = ble_gatts_add_svcs(s_svcs);
    if (rc == 0) rc = ble_svc_gap_device_name_set(g_b.name);
    if (rc == 0) rc = ble_att_set_preferred_mtu(CPB1_MTU_PREF);
    if (rc != 0) {
        MW_LOGE(TAG, "GATT setup failed (%d)", rc);
        nimble_port_deinit();
        mw_random_radio(0);
        free_all();
        return MW_ERR_IO;
    }

    g_b.stop = false;
    g_b.running = true;
    g_b.seq++;
    mw_link_set_ble(true, false);
    // The worker stack MUST be in internal RAM: the worker runs mw_link_handle(),
    // which reads and writes LittleFS in the SPI flash, and esp_flash asserts
    // that the stack of a task touching flash is internal
    // (esp_task_stack_is_sane_cache_disabled). A PSRAM stack rebooted the
    // board right after the code was typed. 12 KB: the same handler as the
    // USB task plus CPB1 crypto on top.
    g_b.worker_done = false;
    g_b.host_done = false;
    if (xTaskCreatePinnedToCore(worker, "cpb1", MW_BLE_WORKER_STACK, nullptr, 3,
                                &g_b.worker, 1) != pdPASS) {
        // The host task never ran: nothing to stop, only to free.
        g_b.worker = NULL;
        g_b.running = false;
        mw_link_set_ble(false, false);
        nimble_port_deinit();
        mw_random_radio(0);
        free_all();
        g_b.radio = MW_BLE_RADIO_OFF;
        return MW_ERR_MEMORY;
    }
    nimble_port_freertos_init(host_task);
    MW_LOGP("ble: on, visible as %s", g_b.name);
    return MW_OK;
}

// Order (0.3.78, a board rebooted after leaving the screen): first the link,
// then the host, then its task, then the controller, and only then the worker
// and the buffers. The host's callbacks use the worker's handle and the ring,
// so both must outlive the host. If the stack does not stop, everything stays
// allocated: a leak until the restart is better than freed memory in use.
void mw_ble_stop(void) {
    if (!g_b.running) return;
    mw_hal_crumb_set(MW_CRUMB_OP_BLE_OFF, MW_BLE_OFF_STEP_CLOSE);
    // §4.1 "Выключить Bluetooth": CLOSE(4) / ABORT(4) without waiting long.
    xSemaphoreTake(g_b.mu, portMAX_DELAY);
    const bool was_conn = g_b.connected;
    if (was_conn) {
        g_b.user_drop = true;
        if (g_b.dev) cpb1_dev_close(g_b.dev, CPB1_E_SCREEN);
        pump_tx();
    }
    xSemaphoreGive(g_b.mu);
    if (was_conn) delay(150);
    // The worker leaves its loop (no more advertising or notifications) but
    // stays a valid task until the end.
    g_b.stop = true;
    if (g_b.worker) xTaskNotifyGive(g_b.worker);
    for (int i = 0; i < STOP_WAIT_MS / 10 && g_b.worker && !g_b.worker_done; ++i) delay(10);
    const bool worker_ok = !g_b.worker || g_b.worker_done;
    if (!worker_ok) MW_LOGE(TAG, "worker did not stop");

    // This NimBLE reports success even when a connection outlived its own 2 s
    // timeout and would then be freed under the controller: drop it here first.
    ble_gap_conn_desc d;
    if (was_conn && ble_gap_conn_find(g_b.conn, &d) == 0) {
        ble_gap_terminate(g_b.conn, BLE_ERR_REM_USER_CONN_TERM);
        for (int i = 0; i < STOP_WAIT_MS / 10 && ble_gap_conn_find(g_b.conn, &d) == 0; ++i) delay(10);
    }
    if (ble_gap_adv_active()) ble_gap_adv_stop();

    mw_hal_crumb_set(MW_CRUMB_OP_BLE_OFF, MW_BLE_OFF_STEP_HOST);
    bool off = false;
    const int rc = nimble_port_stop();
    if (rc == 0) {
        mw_hal_crumb_set(MW_CRUMB_OP_BLE_OFF, MW_BLE_OFF_STEP_TASK);
        for (int i = 0; i < STOP_WAIT_MS / 10 && !g_b.host_done; ++i) delay(10);
        if (g_b.host_done) {
            delay(20);                                   // its last lines on core 0
            mw_hal_crumb_set(MW_CRUMB_OP_BLE_OFF, MW_BLE_OFF_STEP_DEINIT);
            const esp_err_t e = nimble_port_deinit();    // controller off, memory back
            off = (e == ESP_OK);
            if (!off) MW_LOGE(TAG, "deinit failed (%d)", (int)e);
        } else MW_LOGE(TAG, "host task did not end");
    } else MW_LOGE(TAG, "host did not stop (%d)", rc);

    mw_hal_crumb_set(MW_CRUMB_OP_BLE_OFF, MW_BLE_OFF_STEP_FREE);
    mw_link_set_ble(false, false);
    // The AES peripheral stays off until the restart (aes_gcm.c).
    if (off) mw_random_radio(0);
    if (off && worker_ok) {
        if (g_b.worker) vTaskDelete(g_b.worker);
        g_b.worker = NULL;
        xSemaphoreTake(g_b.mu, portMAX_DELAY);
        free_all();                                      // wipes keys and buffers
        g_b.connected = g_b.adv_on = g_b.synced = false;
        g_b.radio = MW_BLE_RADIO_OFF;
        g_b.seq++;
        xSemaphoreGive(g_b.mu);
        g_b.running = false;
    } else {
        g_b.stuck = true;                                // no second start
        g_b.radio = MW_BLE_RADIO_OFF;
        g_b.running = false;
    }
    mw_hal_crumb_set(MW_CRUMB_OP_BLE_OFF, MW_BLE_OFF_STEP_AFTER);
    MW_LOGP("ble: off%s", g_b.stuck ? " (the stack did not stop cleanly; restart the device)" : "");
}

void mw_ble_status(mw_ble_status_t* st) {
    memset(st, 0, sizeof *st);
    if (!g_b.mu) return;
    xSemaphoreTake(g_b.mu, portMAX_DELAY);
    st->radio = g_b.radio;
    st->off_why = g_b.off_why;
    st->fails = g_b.fails;
    st->seq = g_b.seq;
    if (g_b.adv_on) {
        const uint32_t el = millis() - g_b.adv_start_ms;
        const uint32_t tot = (uint32_t)MW_BLE_ADV_S * 1000u;
        st->adv_left_ms = el < tot ? tot - el : 0;
    }
    if (g_b.dev) cpb1_dev_status(g_b.dev, &st->link);
    xSemaphoreGive(g_b.mu);
}

void mw_ble_disconnect(void) {
    if (!g_b.dev) return;
    xSemaphoreTake(g_b.mu, portMAX_DELAY);
    if (g_b.connected) {
        g_b.user_drop = true;
        cpb1_dev_close(g_b.dev, CPB1_E_SCREEN);
    }
    g_b.adv_timed_out = false;                       // visible again for a new T_ADV
    xSemaphoreGive(g_b.mu);
    if (g_b.worker) xTaskNotifyGive(g_b.worker);
}

void mw_ble_set_pairs(const mw_pair_table_t* t) {
    if (!g_b.dev || !g_b.mu) return;
    xSemaphoreTake(g_b.mu, portMAX_DELAY);
    cpb1_dev_set_pairs(g_b.dev, t);
    xSemaphoreGive(g_b.mu);
}

bool mw_ble_pair_accept(const uint8_t dev_pub[32]) {
    if (!g_b.dev || !g_b.mu) return false;
    xSemaphoreTake(g_b.mu, portMAX_DELAY);
    const bool ok = cpb1_dev_pair_accept(g_b.dev, dev_pub);
    xSemaphoreGive(g_b.mu);
    if (ok && g_b.worker) xTaskNotifyGive(g_b.worker);
    return ok;
}

uint32_t mw_ble_idle_ms(void) {
    if (!g_b.dev || !g_b.connected) return UINT32_MAX;
    mw_ble_status_t st;
    mw_ble_status(&st);
    if (st.link.state != CPB1_S_READY) return UINT32_MAX;
    return millis() - st.link.last_rx_ms;
}

}  // extern "C"

#else  // !HAS_BLE

extern "C" {
bool     mw_ble_available(void) { return false; }
void     mw_ble_set_notify(void (*)(void)) {}
mw_err_t mw_ble_start(const char*, const char*, unsigned) { return MW_ERR_NOT_SUPPORTED; }
void     mw_ble_stop(void) {}
bool     mw_ble_running(void) { return false; }
void     mw_ble_status(mw_ble_status_t* st) { memset(st, 0, sizeof *st); }
void     mw_ble_disconnect(void) {}
uint32_t mw_ble_idle_ms(void) { return UINT32_MAX; }
void     mw_ble_set_pairs(const mw_pair_table_t*) {}
bool     mw_ble_pair_accept(const uint8_t*) { return false; }
void     mw_ble_mem(uint32_t* f, uint32_t* l, uint32_t* n) {
    if (f) *f = 0;
    if (l) *l = 0;
    if (n) *n = 0;
}
}

#endif
