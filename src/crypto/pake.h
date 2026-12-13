// ============================================================================
// PAKE for the wireless links (0.3.40): the device shows a random 6-digit
// code, the user types it on the PC, and the DEVICE checks it. A CPace-style
// balanced PAKE on X25519 (draft-irtf-cfrg-cpace): the code is the password,
// so neither the code nor anything an eavesdropper or a man in the middle
// could test guesses against offline crosses the channel. A wrong guess costs
// the attacker one whole session.
//
//   g   = Elligator2(SHA-512("ColdPunk-PAKE-1" | lv(code) | lv(ci) | lv(sid))[0..31])
//   Y   = X25519(y, g)              y: 32 random bytes, each side its own
//   K   = X25519(y, Y_peer)         Y and K must not be all zero
//   ISK = SHA-512("ColdPunk-PAKE-1 isk" | lv(sid) | K | Y_pc | Y_dev)[0..31]
//
// lv(x) = one length byte, then x. ci = channel ("cpb2" / "cpa2" plus the
// device name), sid = the PC's fresh nonce and link id. The keys and the
// confirmation tags of each link come from ISK (ble_link.md, audio_link.md).
// Python twin: tools/ble_link/pake.py (same file in tools/audio_link).
//
// SPDX-License-Identifier: MIT
// ============================================================================
#ifndef MW_PAKE_H
#define MW_PAKE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MW_PAKE_CODE_LEN 6      // decimal digits

// The generator. code: MW_PAKE_CODE_LEN ASCII digits.
void mw_pake_generator(uint8_t g[32], const char* code, const char* ci,
                       const uint8_t* sid, size_t sid_len);
// Y = X25519(y, g); false when Y comes out all zero (never with a real g).
bool mw_pake_share(uint8_t Y[32], const uint8_t y[32], const uint8_t g[32]);
// The intermediate session key. y: own secret, y_peer: the peer's share.
// false when the shared point is all zero (a low-order share: abort).
bool mw_pake_isk(uint8_t isk[32], const uint8_t y[32], const uint8_t Y_peer[32],
                 const uint8_t Y_pc[32], const uint8_t Y_dev[32],
                 const uint8_t* sid, size_t sid_len);
// A uniformly random code, "000000".."999999" plus NUL. rnd(buf, n): random
// bytes (NULL: mw_random_bytes).
void mw_pake_random_code(char out[MW_PAKE_CODE_LEN + 1], void (*rnd)(void*, size_t));

#ifdef __cplusplus
}
#endif
#endif
