// ============================================================================
// CPB1 - the Bluetooth LE link, device side (0.3.39).
//
// Normative description: tools/docs/ble_link.md (v2.0). Python reference and
// tests: tools/ble_link/. This part has no platform code and is compiled
// into the host tests (tools/test/test_ble.c):
//
//   frames   DATA / CREDIT / CLOSE (§6), seq check, credits counted per
//            frame (§6.3), W0 before the first CREDIT
//   records  type u8 | len u32 | body (§7.1), type and length checked from
//            the header before a byte of the body is stored (§12.3)
//   session  0.3.40, handshake v2: the device shows a random 6-digit code,
//            the user types it on the PC, HELLO / HELLO_R / CONFIRM run a
//            PAKE with it (crypto/pake.h) and the DEVICE checks the PC's
//            confirmation - no button on the device; HKDF-SHA256,
//            ChaCha20-Poly1305 with strict counters (§8)
//   protocol 3 inside SEALED{LINK}, LOG events levels 0/1 (§9.6)
//   progress "X KB of Y KB" (§7.2), timeouts T_CODE / T_CONFIRM / T_IDLE
//            (§11.3)
//
// The radio (NimBLE: advertising, GATT, address, power) lives in
// hal/ble_nimble.cpp and calls this endpoint from its own task.
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_CPB1_H
#define MW_CPB1_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "../crypto/pair.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------- constants
#define CPB1_W0              4096u        // credit before the first CREDIT
#define CPB1_MAX_BODY        600000u      // 0.3.89: files up to 512 KB (was 300000)
#define CPB1_BASE_BODY       300000u      // the record buffers that stay allocated
#define CPB1_MTU_PREF        247u
#define CPB1_RX_WINDOW       32768u       // what the device grants the PC (PSRAM)
#define CPB1_HS_VERSION      2            // handshake version (INFO, HELLO, HELLO_R)
#define CPB1_T_CODE_MS       120000u      // connected, code on screen, waiting for HELLO
#define CPB1_T_CONFIRM_MS    10000u       // HELLO_R sent, waiting for CONFIRM
#define CPB1_T_IDLE_MS       600000u
#define CPB1_PROGRESS_MIN    1024u
#define CPB1_NAME_MAX        24           // device name in HELLO_R / ADV
#define CPB1_PROG_MAX        32           // program name bytes in HELLO
#define CPB1_PEER_SHOWN      (CPB1_PROG_MAX * 2 + 1)
#define CPB1_INFO_MAX        (12 + CPB1_NAME_MAX)

// GATT UUIDs, 128 bit, little-endian byte order as NimBLE wants them.
// Service ac44b99c-f74b-4a07-8bda-81662550edd8; RX ..edd9, TX ..edda, INFO ..eddb.
#define CPB1_UUID128_BASE \
    0xd8, 0xed, 0x50, 0x25, 0x66, 0x81, 0xda, 0x8b, 0x07, 0x4a, 0x4b, 0xf7, 0x9c, 0xb9, 0x44, 0xac
extern const uint8_t cpb1_uuid_svc[16];
extern const uint8_t cpb1_uuid_rx[16];
extern const uint8_t cpb1_uuid_tx[16];
extern const uint8_t cpb1_uuid_info[16];

// frame types
#define CPB1_F_DATA    0x01
#define CPB1_F_CREDIT  0x02
#define CPB1_F_CLOSE   0x03

// record types
#define CPB1_R_HELLO   0x01
#define CPB1_R_HELLO_R 0x02
#define CPB1_R_CONFIRM 0x03           // v2 (was REVEAL in v1)
#define CPB1_R_ABORT   0x04
#define CPB1_R_SEALED  0x10

// ABORT / CLOSE reasons (§8.2)
#define CPB1_E_COMMIT   1            // v1 only
#define CPB1_E_USER     2
#define CPB1_E_VERSION  3
#define CPB1_E_SCREEN   4
#define CPB1_E_TIMEOUT  5
#define CPB1_E_CRYPTO   6
#define CPB1_E_FORMAT   7
#define CPB1_E_NAME     8
#define CPB1_E_CODE     9            // v2: the PC's confirmation does not match the code
#define CPB1_E_PAIR     10           // 0.3.41: paired HELLO of a PC this device does not
                                     // know, or its proof is wrong (§8.8)

// HELLO / HELLO_R flags (byte 1), 0.3.41
#define CPB1_HF_PAIRED  0x01         // paired handshake: static keys instead of the code
// INFO flags (byte 5)
#define CPB1_INFO_BUSY  0x01
#define CPB1_INFO_PAIR  0x02         // 0.3.41: the device can pair / take paired HELLOs
// SEALED inner types
#define CPB1_IN_CONFIRMED  0x01
#define CPB1_IN_LINK       0x02
#define CPB1_IN_CLOSE      0x03
#define CPB1_IN_PAIR_OFFER 0x04      // PC -> device: S_pc | n | PC name (code sessions only)
#define CPB1_IN_PAIRED     0x05      // device -> PC: S_dev (the user ticked "Запомнить")
// CONFIRMED features byte (after the ID), 0.3.41
#define CPB1_FEAT_PAIR     0x01      // the device takes PAIR_OFFER
#define CPB1_FEAT_PAIRED   0x02      // this session was opened with the pairing keys

// ---------------------------------------------------------------- helpers
// "ColdPunk XXXX-XXXX" / "ColdPunk XXXX" / "ColdPunk ?XXXX" (§4.2).
bool   cpb1_name_valid(const char* name);
// Advertising data (flags + Complete Local Name) and scan response (128-bit
// service UUID), §4.3. Return the length, 0 when the name does not fit.
size_t cpb1_adv_data(const char* name, uint8_t out[31]);
size_t cpb1_scan_rsp(uint8_t out[31]);
// Value of the INFO characteristic (§5.3); flags: busy, and pairing (0.3.41).
size_t cpb1_info_value(const char* name, bool busy, uint8_t* out, size_t cap);
// The program name of HELLO (§8.2): valid UTF-8, none of the forbidden
// control / invisible code points. `shown` (may be NULL) gets the name for
// the screen: ASCII and Cyrillic kept, every other character as '?'.
bool   cpb1_prog_name_check(const uint8_t* s, size_t n, char* shown, size_t cap);

// ---------------------------------------------------------------- device endpoint
typedef struct {
    // Protocol-3 dispatcher (mw_link_handle): one message in, the reply out.
    size_t (*handle)(const uint8_t* msg, size_t len, uint8_t* out, size_t cap);
    // Next log line for the PC (levels 0/1 only go out, §9.6).
    bool   (*log_pop)(uint8_t* level, char* line, size_t cap);
    // Random bytes for the code, y_dev, nonce_dev (NULL: mw_random_bytes).
    void   (*random)(void* out, size_t n);
    void*  (*alloc)(size_t n);            // NULL: malloc
    void   (*free)(void* p);
} cpb1_port_t;

typedef enum {
    CPB1_S_IDLE = 0,      // no connection
    CPB1_S_CONNECTED,     // the code is on screen, waiting for HELLO (T_CODE)
    CPB1_S_HELLO,         // HELLO_R queued, waiting for CONFIRM (T_CONFIRM)
    CPB1_S_READY,         // the PC proved the code, protocol 3 runs
    CPB1_S_ENDED          // session over: the link must be dropped
} cpb1_state_t;

typedef struct {
    cpb1_state_t state;
    bool     subscribed;
    bool     confirmed;          // this connection reached READY
    uint8_t  end_reason;         // CPB1_E_* (0 = closed normally)
    bool     end_by_peer;        // the PC sent ABORT / CLOSE
    char     code[8];            // "123456" while CONNECTED / HELLO (to show)
    char     peer_name[CPB1_PEER_SHOWN];
    bool     rx_prog;  uint32_t rx_done, rx_total;    // §7.2, bytes
    bool     tx_prog;  uint32_t tx_done, tx_total;
    uint32_t last_rx_ms;         // last whole record from the PC
    // 0.3.41 pairing (§8.8)
    bool     paired;             // this session: a paired PC, no code
    char     pair_name[MW_PAIR_NAME_MAX + 1];   // its name as stored
    bool     pair_offer;         // a code session whose PC offers to be remembered
    uint8_t  pair_offer_pub[32];
    char     pair_offer_name[MW_PAIR_NAME_MAX + 1];
    bool     pair_sent;          // PAIRED went out in this session
} cpb1_status_t;

typedef struct cpb1_dev cpb1_dev_t;

// Allocates the endpoint with its record buffers (about 610 KB, PSRAM on the
// device). rx_window: the credit window granted to the PC (>= W0).
cpb1_dev_t* cpb1_dev_create(const cpb1_port_t* port, uint32_t rx_window);
void        cpb1_dev_destroy(cpb1_dev_t* d);     // wipes keys and buffers
// The name of HELLO_R (as advertised) and the ID of CONFIRMED ("XXXX-XXXX",
// or "" without an eFuse key). Only between connections.
bool        cpb1_dev_set_identity(cpb1_dev_t* d, const char* name, const char* id);
// A PC connected / the link is gone. Every connection is a new session.
void        cpb1_dev_connect(cpb1_dev_t* d, uint16_t mtu, uint32_t now_ms);
void        cpb1_dev_disconnect(cpb1_dev_t* d);
void        cpb1_dev_set_mtu(cpb1_dev_t* d, uint16_t mtu);
void        cpb1_dev_subscribe(cpb1_dev_t* d, bool on);
// One write to RX = one frame.
void        cpb1_dev_on_frame(cpb1_dev_t* d, const uint8_t* f, size_t n, uint32_t now_ms);
// The next notification for TX (CREDIT, DATA or CLOSE), 0 = nothing now.
// `cap` >= MTU - 3.
size_t      cpb1_dev_next_frame(cpb1_dev_t* d, uint8_t* out, size_t cap);
// The session is over and everything that could be sent was handed out:
// terminate the connection now.
bool        cpb1_dev_drop_wanted(const cpb1_dev_t* d);
void        cpb1_dev_tick(cpb1_dev_t* d, uint32_t now_ms);
// "Отключить" / the screen closes / lock: SEALED{CLOSE(reason)} when
// confirmed, ABORT(reason) before, then drop.
void        cpb1_dev_close(cpb1_dev_t* d, uint8_t reason);
void        cpb1_dev_status(const cpb1_dev_t* d, cpb1_status_t* st);
// 0.3.41 pairing (§8.8). The table of paired PCs (a copy is kept; NULL or
// no key: paired HELLOs get ABORT 10, but PAIR_OFFER is still taken).
// A session that ended before READY: does it count as a wrong code (§4.1)?
// Only the device's own "this PC is not paired" does not: nothing was guessed.
// The same reason sent by the PC counts (0.3.83), or a guesser would use it to
// get past the limit.
bool        cpb1_try_failed(const cpb1_status_t* st);
void        cpb1_dev_set_pairs(cpb1_dev_t* d, const mw_pair_table_t* t);
// The user ticked "Запомнить этот ПК" and the store took the offered key:
// SEALED{PAIRED(dev_pub)} to the PC. false when there is no pending offer.
bool        cpb1_dev_pair_accept(cpb1_dev_t* d, const uint8_t dev_pub[32]);

#ifdef __cplusplus
}
#endif
#endif
