// ============================================================================
// Optional pairing of a PC with the device for the wireless links (0.3.41,
// ble_link.md §8.8, audio_link.md §10.8). Once, in a session opened with the
// code (PAKE, pake.h), the user ticks "Запомнить этот ПК" on the device: the
// device keeps the PC's static X25519 public key, the PC keeps the device's.
// Later connections of that PC need no code: both sides prove their static
// keys in a Noise-KK-like handshake with fresh ephemeral keys:
//
//   ee = X25519(e_pc, E_dev)   es = X25519(e_pc, S_dev)   se = X25519(s_pc, E_dev)
//   ISK = SHA-512("ColdPunk-pair-1 isk" | lv(sid) | ee | es | se | E_pc | E_dev)[0..31]
//
// (the device computes the same with its secrets: ee = X(e_dev, E_pc),
// es = X(s_dev, E_pc), se = X(e_dev, S_pc)). Nobody without s_pc or s_dev can
// compute ISK, so neither side can be replaced; ee gives forward secrecy.
// pc_id = SHA-256("ColdPunk pair id" | S_pc)[0..7] names the PC in HELLO.
// The keys and the confirmation tags of each link come from ISK exactly as
// with the PAKE (own transcript label). Python twin: tools/ble_link/pair.py.
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_PAIR_H
#define MW_PAIR_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define MW_PAIR_MAX       8       // PCs one device remembers
#define MW_PAIR_NAME_MAX  32      // bytes of the PC name kept with it
#define MW_PAIR_ID_LEN    8

typedef struct {
    uint8_t pc_pub[32];
    uint8_t pc_id[MW_PAIR_ID_LEN];
    char    name[MW_PAIR_NAME_MAX + 1];   // printable ASCII ('?' for the rest)
} mw_pair_pc_t;

// What the link endpoints get (RAM copy of the sealed store, wallet/pairs.h).
typedef struct {
    bool         have_key;                // the device's static key exists
    uint8_t      dev_priv[32];
    uint8_t      dev_pub[32];
    int          n;
    mw_pair_pc_t pc[MW_PAIR_MAX];
} mw_pair_table_t;

void mw_pair_pc_id(const uint8_t pc_pub[32], uint8_t id[MW_PAIR_ID_LEN]);
// The entry of that PC, or NULL.
const mw_pair_pc_t* mw_pair_find(const mw_pair_table_t* t, const uint8_t id[MW_PAIR_ID_LEN]);
// Device side. e_dev: fresh secret, E_pc: the PC's ephemeral share, S_pc: its
// static key. false when a shared point is all zero (abort).
bool mw_pair_isk_dev(uint8_t isk[32], const uint8_t e_dev[32], const uint8_t dev_priv[32],
                     const uint8_t E_pc[32], const uint8_t S_pc[32], const uint8_t E_dev[32],
                     const uint8_t* sid, size_t sid_len);
// PC side (used by the host tests).
bool mw_pair_isk_pc(uint8_t isk[32], const uint8_t e_pc[32], const uint8_t pc_priv[32],
                    const uint8_t E_dev[32], const uint8_t S_dev[32], const uint8_t E_pc[32],
                    const uint8_t* sid, size_t sid_len);
// Table edits (RAM only; wallet/pairs.h stores). add: replaces an entry with
// the same key; false when the table is full. name: bytes, kept printable.
bool mw_pair_add(mw_pair_table_t* t, const uint8_t pc_pub[32], const uint8_t* name, size_t name_len);
bool mw_pair_remove(mw_pair_table_t* t, const uint8_t id[MW_PAIR_ID_LEN]);
// New static key of the device (first pairing). rnd: NULL = mw_random_bytes.
void mw_pair_new_dev_key(mw_pair_table_t* t, void (*rnd)(void*, size_t));

#ifdef __cplusplus
}
#endif
#endif
