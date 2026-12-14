// Paired PCs of the wireless links (0.3.41, crypto/pair.h): the sealed file
// "pairs" in the file store, AES-256-GCM with a key derived from the chip's
// eFuse HMAC key (as the device logo), so it is useless off this chip. Holds
// the device's static pairing key and up to MW_PAIR_MAX PCs. A factory reset
// or a wipe (mw_fstore_wipe_all) removes it with everything else.
//
// SPDX-License-Identifier: MIT
#ifndef MW_PAIRS_H
#define MW_PAIRS_H
#include "../crypto/pair.h"
#include "../monero/monero_types.h"
#ifdef __cplusplus
extern "C" {
#endif
#define MW_PAIRS_NAME "pairs"
// No file: MW_OK and an empty table (have_key false). A damaged file or a
// foreign chip: MW_ERR_DECRYPT / MW_ERR_FORMAT and an empty table.
mw_err_t mw_pairs_load(mw_pair_table_t* t);
// n == 0 removes the file (and so the device key: the next pairing makes a
// new one).
mw_err_t mw_pairs_save(const mw_pair_table_t* t);
#ifdef __cplusplus
}
#endif
#endif
