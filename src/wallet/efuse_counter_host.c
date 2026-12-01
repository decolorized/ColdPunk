// Host emulation of the eFuse SECURE_VERSION field for efuse_counter.c
// (tests only). Starts as a chip without Secure Boot / flash encryption, so
// the counter is unavailable unless a test says otherwise.
// SPDX-License-Identifier: MIT
#ifdef MW_HOST_BUILD
#include "efuse_counter.h"

static unsigned g_bits;          // SECURE_VERSION
static unsigned g_flags;
static bool     g_power = true;
static int      g_fail;
static int      g_burns;

static int popcount16(unsigned v) {
    int n = 0;
    for (int i = 0; i < MW_EFC_BITS; ++i) n += (v >> i) & 1u;
    return n;
}

int mw_efc_hw_count(void) { return popcount16(g_bits); }

mw_err_t mw_efc_hw_burn(int n) {
    g_burns++;
    if (g_flags & MW_EFC_HW_WRDIS) return MW_ERR_IO;
    if (g_fail > 0) { g_fail--; return MW_ERR_IO; }
    for (int i = 0; i < MW_EFC_BITS && n > 0; ++i) {
        if (!(g_bits & (1u << i))) { g_bits |= 1u << i; n--; }
    }
    return n == 0 ? MW_OK : MW_ERR_RANGE;
}

unsigned mw_efc_hw_flags(void) { return g_flags; }
bool     mw_efc_hw_power_ok(void) { return g_power; }

void mw_efc_host_set(int count, unsigned flags) {
    g_bits = 0;
    for (int i = 0; i < count && i < MW_EFC_BITS; ++i) g_bits |= 1u << i;
    g_flags = flags;
    g_fail  = 0;
    g_burns = 0;
    g_power = true;
    mw_efc_host_reboot();
}
void mw_efc_host_power(bool ok)      { g_power = ok; }
void mw_efc_host_fail_burns(int n)   { g_fail = n; }
int  mw_efc_host_burns(void)         { return g_burns; }
void mw_efc_host_reboot(void)        { mw_efc_attempt_ok(); }
#endif  // MW_HOST_BUILD
