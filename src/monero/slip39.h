// SLIP-39 Shamir backup (Trezor Model T / Safe "single share" 20 words and
// multi-share backups, 20 or 33 words per share), recovery side only.
//
// Follows satoshilabs/slips slip-0039.md and its reference implementation
// trezor/python-shamir-mnemonic (checked against its vectors.json in
// tools/test/test_foreign_seed.c), including extendable backups (ext bit,
// "shamir_extendable" checksum, empty salt).
//
// Shares are collected one at a time like the Trezor does: each group takes
// exactly its member threshold, and once group_threshold groups are complete
// the set is complete; extra shares are refused instead of being guessed at.
#ifndef MW_SLIP39_H
#define MW_SLIP39_H

#include "monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MW_SLIP39_WORDS_128  20     // 128-bit master secret
#define MW_SLIP39_WORDS_256  33     // 256-bit master secret
#define MW_SLIP39_MAX_WORDS  33
#define MW_SLIP39_MAX_SECRET 32
#define MW_SLIP39_MAX_GROUPS 16
#define MW_SLIP39_MAX_SHARES 32     // what one set can hold (16 x 16 never)

typedef struct {
    uint16_t id;                // 15-bit identifier
    uint8_t  ext;               // extendable backup flag
    uint8_t  iter_exp;          // iteration exponent e
    uint8_t  group_index;
    uint8_t  group_threshold;   // 1..16
    uint8_t  group_count;       // 1..16
    uint8_t  member_index;
    uint8_t  member_threshold;  // 1..16
    uint8_t  value_len;         // 16 or 32
    uint8_t  value[MW_SLIP39_MAX_SECRET];
} mw_slip39_share_t;

// Word indices into the SLIP-39 list (MW_WL_SLIP39_EN). n = 20 or 33.
// MW_ERR_NUM_WORDS, MW_ERR_CHECKSUM (RS1024), MW_ERR_FORMAT (padding,
// group threshold > group count).
mw_err_t mw_slip39_decode(const uint16_t* idx, int n, mw_slip39_share_t* out);

typedef struct {
    mw_slip39_share_t share[MW_SLIP39_MAX_SHARES];
    int               count;
} mw_slip39_set_t;

typedef enum {
    MW_SLIP39_ADDED = 0,
    MW_SLIP39_DUPLICATE,        // this very share was already entered
    MW_SLIP39_OTHER_BACKUP,     // id / ext / exponent / groups / length differ
    MW_SLIP39_MISMATCH,         // same group, different member threshold
    MW_SLIP39_GROUP_FULL,       // that group already has its threshold
    MW_SLIP39_ENOUGH,           // the set is already complete
    MW_SLIP39_FULL              // no room
} mw_slip39_add_t;

void            mw_slip39_set_init(mw_slip39_set_t* s);
void            mw_slip39_set_wipe(mw_slip39_set_t* s);
mw_slip39_add_t mw_slip39_set_add(mw_slip39_set_t* s, const mw_slip39_share_t* sh);

typedef struct {
    int group_threshold;        // groups needed
    int group_count;
    int groups_done;            // groups with their member threshold reached
    // per group: shares entered / needed (needed 0 = no share of it yet)
    uint8_t have[MW_SLIP39_MAX_GROUPS];
    uint8_t need[MW_SLIP39_MAX_GROUPS];
} mw_slip39_status_t;

// 1 when complete. st may be NULL.
int mw_slip39_status(const mw_slip39_set_t* s, mw_slip39_status_t* st);

// Combines a complete set and decrypts with the passphrase ("" or NULL for
// none). MW_ERR_NUM_WORDS when incomplete, MW_ERR_CHECKSUM when the shares do
// not fit together (digest mismatch). out gets value_len bytes.
mw_err_t mw_slip39_combine(const mw_slip39_set_t* s, const char* passphrase,
                           uint8_t out[MW_SLIP39_MAX_SECRET], size_t* out_len);

#ifdef __cplusplus
}
#endif
#endif
