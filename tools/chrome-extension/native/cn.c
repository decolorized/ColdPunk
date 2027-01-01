// generate_chacha_key + chacha20 of the firmware, for reading the device's
// "Monero key image export" file in the extension.
#include <string.h>
#include "crypto/chacha.h"
#include "crypto/memzero.h"
#define X(n) __attribute__((export_name(#n)))
static unsigned char io[(4 << 20) + 64];      // a wallet of some 40 thousand outputs
void mw_random_bytes(void* p, size_t n) { memset(p, 0, n); }   // only for the scratchpad mask, which is off
X(buf) unsigned char* buf(void) { return io; }
// in: io[0..32) secret view key; out: io[0..32) chacha key
X(kdf) int kdf(void) { unsigned char h[32]; int r = mw_cn_slow_hash(io, 32, h); memcpy(io, h, 32); mw_memzero(h, 32); return r; }
// io[0..32) key, io[32..40) iv, io[40..40+n) data, in place
X(xor20) void xor20(int n) { mw_chacha20(io + 40, n, (mw_chacha_key*)io, (mw_chacha_iv*)(io + 32), io + 40); }
X(wipe) void wipe(void) { mw_memzero(io, sizeof io); }
