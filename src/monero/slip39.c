// SLIP-39 recovery (see slip39.h).
#include "slip39.h"

#include <string.h>

#include "../crypto/hash.h"
#include "../crypto/memzero.h"

#define RADIX_BITS        10
#define ID_EXP_WORDS      2
#define METADATA_WORDS    7         // id/exp 2 + params 2 + checksum 3
#define CHECKSUM_WORDS    3
#define DIGEST_LEN        4
#define SECRET_INDEX      255
#define DIGEST_INDEX      254
#define ROUND_COUNT       4
#define BASE_ITERATIONS   10000u

// ------------------------------------------------------------ RS1024
static uint32_t rs1024_polymod(const char* cust, const uint16_t* v, int n) {
    static const uint32_t GEN[10] = {
        0xE0E040u, 0x1C1C080u, 0x3838100u, 0x7070200u, 0xE0E0009u,
        0x1C0C2412u, 0x38086C24u, 0x3090FC48u, 0x21B1F890u, 0x3F3F120u };
    uint32_t chk = 1;
    const int nc = (int)strlen(cust);
    for (int i = 0; i < nc + n; i++) {
        const uint32_t val = i < nc ? (uint8_t)cust[i] : v[i - nc];
        const uint32_t b = chk >> 20;
        chk = ((chk & 0xFFFFFu) << 10) ^ val;
        for (int j = 0; j < 10; j++) {
            if ((b >> j) & 1u) chk ^= GEN[j];
        }
    }
    return chk;
}

// ------------------------------------------------------------ decode
mw_err_t mw_slip39_decode(const uint16_t* idx, int n, mw_slip39_share_t* out) {
    if (idx == NULL || out == NULL) return MW_ERR_INVALID_ARG;
    if (n != MW_SLIP39_WORDS_128 && n != MW_SLIP39_WORDS_256) return MW_ERR_NUM_WORDS;
    for (int i = 0; i < n; i++) {
        if (idx[i] >= 1024u) return MW_ERR_UNKNOWN_WORD;
    }
    memset(out, 0, sizeof(*out));

    const uint32_t id_exp = ((uint32_t)idx[0] << 10) | idx[1];
    const int ext = (int)((id_exp >> 4) & 1u);
    if (rs1024_polymod(ext ? "shamir_extendable" : "shamir", idx, n) != 1u) {
        return MW_ERR_CHECKSUM;
    }
    out->id       = (uint16_t)(id_exp >> 5);
    out->ext      = (uint8_t)ext;
    out->iter_exp = (uint8_t)(id_exp & 0xFu);

    const uint32_t p = ((uint32_t)idx[2] << 10) | idx[3];
    out->group_index      = (uint8_t)((p >> 16) & 0xFu);
    out->group_threshold  = (uint8_t)(((p >> 12) & 0xFu) + 1u);
    out->group_count      = (uint8_t)(((p >> 8) & 0xFu) + 1u);
    out->member_index     = (uint8_t)((p >> 4) & 0xFu);
    out->member_threshold = (uint8_t)((p & 0xFu) + 1u);
    if (out->group_threshold > out->group_count) {
        mw_memzero(out, sizeof(*out));
        return MW_ERR_FORMAT;
    }

    // Value: words 4 .. n-4, big-endian bit string, padding bits on top.
    const int words = n - METADATA_WORDS;
    const int bits  = words * RADIX_BITS;
    const int pad   = bits % 16;
    if (pad > 8) { mw_memzero(out, sizeof(*out)); return MW_ERR_FORMAT; }
    const int len = (bits - pad) / 8;
    if (len < 16 || len > MW_SLIP39_MAX_SECRET) {
        mw_memzero(out, sizeof(*out));
        return MW_ERR_FORMAT;
    }
    for (int b = 0; b < bits; b++) {
        const uint16_t w = idx[4 + b / RADIX_BITS];
        const int bit = (w >> (RADIX_BITS - 1 - b % RADIX_BITS)) & 1;
        if (b < pad) {
            if (bit) { mw_memzero(out, sizeof(*out)); return MW_ERR_FORMAT; }
            continue;
        }
        const int vb = b - pad;
        if (bit) out->value[vb >> 3] |= (uint8_t)(0x80u >> (vb & 7));
    }
    out->value_len = (uint8_t)len;
    return MW_OK;
}

// ------------------------------------------------------------ share set
void mw_slip39_set_init(mw_slip39_set_t* s) {
    if (s) memset(s, 0, sizeof(*s));
}

void mw_slip39_set_wipe(mw_slip39_set_t* s) {
    if (s) mw_memzero(s, sizeof(*s));
}

static int same_backup(const mw_slip39_share_t* a, const mw_slip39_share_t* b) {
    return a->id == b->id && a->ext == b->ext && a->iter_exp == b->iter_exp &&
           a->group_threshold == b->group_threshold &&
           a->group_count == b->group_count && a->value_len == b->value_len;
}

int mw_slip39_status(const mw_slip39_set_t* s, mw_slip39_status_t* st) {
    mw_slip39_status_t tmp;
    if (st == NULL) st = &tmp;
    memset(st, 0, sizeof(*st));
    if (s == NULL || s->count == 0) return 0;
    st->group_threshold = s->share[0].group_threshold;
    st->group_count     = s->share[0].group_count;
    for (int i = 0; i < s->count; i++) {
        const mw_slip39_share_t* sh = &s->share[i];
        st->have[sh->group_index]++;
        st->need[sh->group_index] = sh->member_threshold;
    }
    for (int g = 0; g < MW_SLIP39_MAX_GROUPS; g++) {
        if (st->need[g] && st->have[g] >= st->need[g]) st->groups_done++;
    }
    return st->groups_done >= st->group_threshold;
}

mw_slip39_add_t mw_slip39_set_add(mw_slip39_set_t* s, const mw_slip39_share_t* sh) {
    if (s->count > 0) {
        if (!same_backup(&s->share[0], sh)) return MW_SLIP39_OTHER_BACKUP;
        for (int i = 0; i < s->count; i++) {
            const mw_slip39_share_t* o = &s->share[i];
            if (o->group_index != sh->group_index) continue;
            if (o->member_threshold != sh->member_threshold) return MW_SLIP39_MISMATCH;
            if (o->member_index == sh->member_index) {
                return memcmp(o->value, sh->value, sh->value_len) == 0
                           ? MW_SLIP39_DUPLICATE : MW_SLIP39_MISMATCH;
            }
        }
        mw_slip39_status_t st;
        if (mw_slip39_status(s, &st)) return MW_SLIP39_ENOUGH;
        if (st.need[sh->group_index] && st.have[sh->group_index] >= st.need[sh->group_index]) {
            return MW_SLIP39_GROUP_FULL;
        }
    }
    if (s->count >= MW_SLIP39_MAX_SHARES) return MW_SLIP39_FULL;
    s->share[s->count++] = *sh;
    return MW_SLIP39_ADDED;
}

// ------------------------------------------------------------ GF(256)
typedef struct { uint8_t exp[255]; uint8_t log[256]; } gf_t;

static void gf_init(gf_t* g) {
    unsigned poly = 1;
    memset(g, 0, sizeof(*g));
    for (int i = 0; i < 255; i++) {
        g->exp[i] = (uint8_t)poly;
        g->log[poly] = (uint8_t)i;
        poly = (poly << 1) ^ poly;              // * 3
        if (poly & 0x100u) poly ^= 0x11Bu;
    }
}

// Lagrange interpolation at x of the points (xs[i], ys[i]).
static int interpolate(const gf_t* g, int n, const uint8_t* xs,
                       const uint8_t (*ys)[MW_SLIP39_MAX_SECRET], int len,
                       uint8_t x, uint8_t* out) {
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            if (xs[i] == xs[j]) return -1;
        }
    }
    for (int i = 0; i < n; i++) {
        if (xs[i] == x) { memcpy(out, ys[i], (size_t)len); return 0; }
    }
    int log_prod = 0;
    for (int i = 0; i < n; i++) log_prod += g->log[xs[i] ^ x];
    memset(out, 0, (size_t)len);
    for (int i = 0; i < n; i++) {
        int lb = log_prod - g->log[xs[i] ^ x];
        for (int j = 0; j < n; j++) {
            if (j != i) lb -= g->log[xs[i] ^ xs[j]];
        }
        lb %= 255;
        if (lb < 0) lb += 255;
        for (int k = 0; k < len; k++) {
            const uint8_t v = ys[i][k];
            if (v) out[k] ^= g->exp[(g->log[v] + lb) % 255];
        }
    }
    return 0;
}

// SLIP-39 RecoverSecret(T, shares) with the digest check.
static mw_err_t recover_secret(const gf_t* g, int threshold, int n, const uint8_t* xs,
                               const uint8_t (*ys)[MW_SLIP39_MAX_SECRET], int len,
                               uint8_t* out) {
    if (threshold == 1) {
        memcpy(out, ys[0], (size_t)len);
        return MW_OK;
    }
    uint8_t digest_share[MW_SLIP39_MAX_SECRET], h[32];
    mw_err_t e = MW_OK;
    if (interpolate(g, n, xs, ys, len, SECRET_INDEX, out) != 0 ||
        interpolate(g, n, xs, ys, len, DIGEST_INDEX, digest_share) != 0) {
        e = MW_ERR_FORMAT;
    } else {
        mw_hmac_sha256(digest_share + DIGEST_LEN, (size_t)(len - DIGEST_LEN),
                       out, (size_t)len, h);
        if (memcmp(h, digest_share, DIGEST_LEN) != 0) e = MW_ERR_CHECKSUM;
    }
    mw_memzero(digest_share, sizeof(digest_share));
    mw_memzero(h, sizeof(h));
    if (e != MW_OK) mw_memzero(out, (size_t)len);
    return e;
}

// ------------------------------------------------------------ Feistel
static void slip39_decrypt(uint8_t* ems, int len, const char* pp, uint8_t e,
                           uint16_t id, int ext) {
    const int half = len / 2;
    uint8_t l[16], r[16], f[16], salt[6 + 2 + 16], pw[1 + 256];
    const size_t pp_len = pp ? strlen(pp) : 0;
    size_t salt_len = 0;
    if (!ext) {
        memcpy(salt, "shamir", 6);
        salt[6] = (uint8_t)(id >> 8);
        salt[7] = (uint8_t)id;
        salt_len = 8;
    }
    memcpy(l, ems, (size_t)half);
    memcpy(r, ems + half, (size_t)half);
    if (pp_len) memcpy(pw + 1, pp, pp_len);
    const uint32_t iters = (BASE_ITERATIONS << e) / ROUND_COUNT;
    for (int i = ROUND_COUNT - 1; i >= 0; i--) {
        pw[0] = (uint8_t)i;
        memcpy(salt + salt_len, r, (size_t)half);
        mw_pbkdf2_sha256(pw, 1 + pp_len, salt, salt_len + (size_t)half, iters,
                         f, (size_t)half);
        for (int k = 0; k < half; k++) f[k] ^= l[k];
        memcpy(l, r, (size_t)half);
        memcpy(r, f, (size_t)half);
    }
    memcpy(ems, r, (size_t)half);
    memcpy(ems + half, l, (size_t)half);
    mw_memzero(l, sizeof(l)); mw_memzero(r, sizeof(r)); mw_memzero(f, sizeof(f));
    mw_memzero(salt, sizeof(salt)); mw_memzero(pw, sizeof(pw));
}

mw_err_t mw_slip39_combine(const mw_slip39_set_t* s, const char* passphrase,
                           uint8_t out[MW_SLIP39_MAX_SECRET], size_t* out_len) {
    if (s == NULL || out == NULL) return MW_ERR_INVALID_ARG;
    mw_slip39_status_t st;
    if (!mw_slip39_status(s, &st)) return MW_ERR_NUM_WORDS;
    if (passphrase && strlen(passphrase) > 256) return MW_ERR_RANGE;

    const mw_slip39_share_t* first = &s->share[0];
    const int len = first->value_len;
    gf_t g;
    gf_init(&g);

    uint8_t gx[MW_SLIP39_MAX_GROUPS];
    uint8_t gy[MW_SLIP39_MAX_GROUPS][MW_SLIP39_MAX_SECRET];
    uint8_t mx[16];
    uint8_t my[16][MW_SLIP39_MAX_SECRET];
    int ng = 0;
    mw_err_t e = MW_OK;

    for (int grp = 0; grp < MW_SLIP39_MAX_GROUPS && ng < st.group_threshold; grp++) {
        if (!st.need[grp] || st.have[grp] < st.need[grp]) continue;
        int nm = 0;
        for (int i = 0; i < s->count && nm < st.need[grp]; i++) {
            if (s->share[i].group_index != grp) continue;
            mx[nm] = s->share[i].member_index;
            memcpy(my[nm], s->share[i].value, (size_t)len);
            nm++;
        }
        e = recover_secret(&g, st.need[grp], nm, mx,
                           (const uint8_t (*)[MW_SLIP39_MAX_SECRET])my, len, gy[ng]);
        if (e != MW_OK) goto done;
        gx[ng++] = (uint8_t)grp;
    }
    e = recover_secret(&g, st.group_threshold, ng, gx,
                       (const uint8_t (*)[MW_SLIP39_MAX_SECRET])gy, len, out);
    if (e != MW_OK) goto done;

    slip39_decrypt(out, len, passphrase, first->iter_exp, first->id, first->ext);
    if (out_len) *out_len = (size_t)len;

done:
    mw_memzero(gy, sizeof(gy));
    mw_memzero(my, sizeof(my));
    if (e != MW_OK) mw_memzero(out, MW_SLIP39_MAX_SECRET);
    return e;
}
