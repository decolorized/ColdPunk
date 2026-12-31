// Block heights of the Monero main chain the firmware knows by itself
// (0.3.74). The device has no clock and no network: the tables in heights.c
// are measured points of the chain, made by tools/build/gen_heights.py.
//
// Everything here errs on the EARLY side: a scan that starts too early only
// takes longer, one that starts too late hides payments.
#ifndef MW_HEIGHTS_H
#define MW_HEIGHTS_H

#include "monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

// What a wallet program gets is this much below the creation block. It is
// taken off once, by mw_height_export().
#define MW_HEIGHT_LAG   1000u
#define MW_HEIGHT_SHIFT 1000u
// How far past the table a block may be to be believed (~10 years).
#define MW_HEIGHT_AHEAD 2630000u

// The newest block in the table: the chain is at least this high.
uint32_t mw_height_top(void);

// The block of a moment (unix time), not later than the real one. 0 before
// the chain began. Test networks: the wallet2 estimate.
uint32_t mw_height_at(uint64_t unix_time, mw_network_t net);

// About when a block was made (unix time), for the screen and for the
// birthday of a new polyseed.
uint64_t mw_height_time(uint32_t height, mw_network_t net);

// The block of a RingCT output by its global index, main network only: not
// later than the real one. *upper (optional): the block it is certainly not
// above, UINT32_MAX when the index is past the table.
uint32_t mw_height_of_output(uint64_t global_index, uint32_t* upper);

// `birth` as the device shows it (0.3.77) and counts from (0.3.75): less a
// shift of 1..MW_HEIGHT_SHIFT blocks (the owner: no round numbers), which
// depends on `key` and `birth` only: the same answer every time, so asking
// again tells nothing about the block itself. NULL: no shift. 0 stays 0.
uint32_t mw_height_shown(uint32_t birth, const uint8_t key[32]);

// The height for a wallet program: that less MW_HEIGHT_LAG; 0 stays 0
// ("not known: scan everything").
uint32_t mw_height_export(uint32_t birth, const uint8_t key[32]);

// "YYYY-MM" of a block.
void mw_height_month(uint32_t height, mw_network_t net, char out[8]);

#ifdef __cplusplus
}
#endif
#endif
