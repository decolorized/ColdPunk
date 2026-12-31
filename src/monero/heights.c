// Heights of the Monero chain without a clock or a network - see heights.h.
#include "heights.h"
#include "heights_table.h"
#include "../crypto/hash.h"

#include <stdio.h>

#define N_TIME ((uint32_t)(sizeof k_time / sizeof k_time[0]))
#define N_OUT  ((uint32_t)(sizeof k_out / sizeof k_out[0]))
// Past the table a block is taken to need a little more than its 120 s (the
// real average is 120.15), so the answer stays on the early side.
#define SLOW_BLOCK 121u

uint32_t mw_height_top(void) { return MW_HT_TOP_HEIGHT; }

static void fork_point(mw_network_t net, uint64_t* time, uint32_t* block)
{
    // wallet2::get_approximate_blockchain_height(): the v2 fork.
    if (net == MW_NET_TESTNET) { *time = 1448285909ULL; *block = 624634u; }
    else                       { *time = 1520937818ULL; *block = 32000u; }
}

uint32_t mw_height_at(uint64_t t, mw_network_t net)
{
    if (net != MW_NET_MAINNET) {
        uint64_t ft; uint32_t fb;
        fork_point(net, &ft, &fb);
        const uint64_t h = fb + (t > ft ? (t - ft) / 120u : 0);
        return h > UINT32_MAX ? UINT32_MAX : (uint32_t)h;
    }
    if (t <= k_time[0]) return 0;
    if (t >= MW_HT_TOP_TIME) {
        const uint64_t h = MW_HT_TOP_HEIGHT + (t - MW_HT_TOP_TIME) / SLOW_BLOCK;
        return h > UINT32_MAX ? UINT32_MAX : (uint32_t)h;
    }
    uint32_t lo = 0, hi = N_TIME;                 // k_time[lo] <= t < k_time[hi]
    while (hi - lo > 1) {
        const uint32_t mid = (lo + hi) / 2;
        if (k_time[mid] <= t) lo = mid; else hi = mid;
    }
    // Between two points the pace is not known exactly: a day early.
    const uint32_t t1 = hi < N_TIME ? k_time[hi] : MW_HT_TOP_TIME;
    const uint32_t h0 = lo * MW_HT_TIME_STEP;
    const uint32_t h1 = hi < N_TIME ? hi * MW_HT_TIME_STEP : MW_HT_TOP_HEIGHT;
    const uint32_t h = h0 + (uint32_t)((t - k_time[lo]) * (h1 - h0) / (t1 - k_time[lo]));
    return h > h0 + 720u ? h - 720u : h0;
}

uint64_t mw_height_time(uint32_t h, mw_network_t net)
{
    if (net != MW_NET_MAINNET) {
        uint64_t ft; uint32_t fb;
        fork_point(net, &ft, &fb);
        return ft + (h > fb ? (uint64_t)(h - fb) * 120u : 0);
    }
    if (h >= MW_HT_TOP_HEIGHT) return MW_HT_TOP_TIME + (uint64_t)(h - MW_HT_TOP_HEIGHT) * 120u;
    const uint32_t i = h / MW_HT_TIME_STEP;
    const uint32_t h0 = i * MW_HT_TIME_STEP;
    const uint32_t h1 = i + 1 < N_TIME ? h0 + MW_HT_TIME_STEP : MW_HT_TOP_HEIGHT;
    const uint32_t t1 = i + 1 < N_TIME ? k_time[i + 1] : MW_HT_TOP_TIME;
    return k_time[i] + (uint64_t)(h - h0) * (t1 - k_time[i]) / (h1 - h0);
}

uint32_t mw_height_of_output(uint64_t gidx, uint32_t* upper)
{
    const uint64_t i = gidx / MW_HT_OUT_STEP;
    if (upper) {
        // The next known block: where only few points are known, several rows
        // carry the same one.
        uint64_t j = i;
        while (j < N_OUT && k_out[j] == k_out[i]) j++;
        *upper = j < N_OUT ? k_out[j] : UINT32_MAX;
    }
    return k_out[i < N_OUT ? i : N_OUT - 1];
}

uint32_t mw_height_shown(uint32_t birth, const uint8_t key[32])
{
    if (birth == 0 || !key) return birth;
    uint8_t h[32];
    const uint8_t b[4] = { (uint8_t)birth, (uint8_t)(birth >> 8), (uint8_t)(birth >> 16),
                           (uint8_t)(birth >> 24) };
    mw_keccak_ctx c;
    mw_keccak_init(&c);
    mw_keccak_update(&c, (const uint8_t*)"mw.birth.shift", 14);
    mw_keccak_update(&c, key, 32);
    mw_keccak_update(&c, b, 4);
    mw_keccak_final(&c, h);
    uint32_t off = 1u + ((uint32_t)h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16) % (MW_HEIGHT_SHIFT - 1u);
    if (birth <= off) return 1u;
    if ((birth - off) % 10u == 0) off++;
    return birth - off;
}

uint32_t mw_height_export(uint32_t birth, const uint8_t key[32])
{
    if (birth == 0) return 0;
    const uint32_t h = mw_height_shown(birth, key);
    return h > MW_HEIGHT_LAG ? h - MW_HEIGHT_LAG : 1u;
}

void mw_height_month(uint32_t height, mw_network_t net, char out[8])
{
    // civil_from_days (H. Hinnant).
    const uint32_t z = (uint32_t)(mw_height_time(height, net) / 86400u) + 719468u;
    const uint32_t era = z / 146097u, doe = z - era * 146097u;
    const uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    const uint32_t mp = (5u * (doe - (365u * yoe + yoe / 4u - yoe / 100u)) + 2u) / 153u;
    const uint32_t m = mp < 10u ? mp + 3u : mp - 9u;
    const uint32_t y = yoe + era * 400u + (m <= 2u ? 1u : 0u);
    (void)snprintf(out, 8, "%04u-%02u", (unsigned)(y % 10000u), (unsigned)(m % 100u));
}
