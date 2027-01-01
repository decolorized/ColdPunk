// Key image cache - see ki_cache.h.
//
// v9.2: one sealed container per user ("account"), next to its directory:
//
//     file      := iv(16) || tag(16) || AES-GCM(plain), label "mw.kic.v1"
//     plain     := header(32) || sections || zero padding
//     header    := "MWKS" || version(1) || 0(3) || generation(u32) ||
//                  payload length(u32) || section count(u32) || 0(12)
//     section   := wallet id(u32) || variant(1) || kind(1) || birth(u16) ||
//                  account(32) || count(u32) || count * entry
//     birth     := kind 0: the creation block / 1000 (0.3.74) and the flags
//                  MW_KI_BIRTH_* (0.3.75), 0 none; count may be 0 with it
//     account   := keccak256("mw.ki.account" || spend_pub || view_pub)
//     kind 0    key images; entry := out_pub(32) || image(32) || major(u32) ||
//               minor(u32) || flags(1) || amount(u64) || bal(1) ||
//               tx_pub(32) || global index(u64) || transfer index + 1(u32) ||
//               key image signature(64) || spending tx R(32) ||
//               newest ring member's global index(u64) || tx number(u32)
//               (version 4, 0.3.5..0.3.6 before the pending state: without
//               the last three;
//               version 3, 0.3.5 before "all saved key images": without
//               the transfer index and the signature;
//               version 2, 0.3..0.3.4: without tx_pub and the index;
//               version 1, before 0.3: without amount and bal either)
//     kind 1    signed transactions (v0.3); entry := seq(u32) || sent(u64) ||
//               fee(u64) || change(u64) || recipients(1) || own only(1) ||
//               0(2) || address start(16)
//   Version 1 and 2 containers are read and written back as version 3.
//
// The file is named "c" + the 24 hex digits of the user's directory name
// (wallet_store.h) and is at least 64 KiB; it grows in 64 KiB steps when the
// caches need more, so the number of key images is limited only by flash and
// RAM (a container larger than 64 KiB tells a flash dump that this slot is
// a user that holds many outputs - the price of never refusing one). Every
// slot of the device has one: the decoys' are random.
//
// Rollback (audit round 1): every save bumps the generation and records it
// in the user's sealed directory (mw_wallet_store_ki_gen). A container whose
// generation is BELOW the recorded one is an old copy put back - it would
// hide SPENT flags - and is refused: the caches start empty (the next key
// image export rebuilds them) and mw_ki_cache_rolled_back() reports it. This
// stops a file swap, not an attacker who puts back the whole flash image.
//
// Older formats are imported once (mw_ki_cache_import_old): per-wallet
// files "ki_<id>_<v>.bin" with NVS generations "kig<id><v>" (before v9) and
// "k<24 hex>" (v9.1), both "MWKI" records sealed under "mw.ki.v1.<id>.<v>".
#include "ki_cache.h"
#include "file_store.h"
#include "secure_storage.h"
#include "wallet_store.h"

#include "../crypto/aes_gcm.h"
#include "../crypto/hash.h"
#include "../crypto/memzero.h"
#include "../crypto/random.h"
#include "../hal/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#if defined(__has_include)
#  if __has_include(<esp_heap_caps.h>)
#    include <esp_heap_caps.h>
#    define MW_KI_PSRAM 1
#  endif
#endif

#define KS_MAGIC      "MWKS"
#define KS_VERSION    5
#define KS_LABEL      "mw.kic.v1"
#define KS_HDR        32
#define KS_SEC_HDR    (4 + 1 + 3 + 32 + 4)
#define KI_ENTRY      (32 + 32 + 4 + 4 + 1)       // version 1, and the old files
#define KI_ENTRY2     (KI_ENTRY + 8 + 1)
#define KI_ENTRY3     (KI_ENTRY2 + 32 + 8)
#define KI_ENTRY4     (KI_ENTRY3 + 4 + 64)
#define KI_ENTRY5     (KI_ENTRY4 + 32 + 8 + 4)
#define TX_ENTRY      48
#define SEC_KI        0
#define SEC_TX        1
#define KS_SEAL_HDR   32

// The per-wallet record of older firmware ("MWKI").
#define KI_MAGIC      "MWKI"
#define KI_VERSION    1
#define KI_HDR        (4 + 1 + 3 + 32 + 4)

// Platform blob API (secure_storage.cpp / secure_storage_host.c).
mw_err_t mw_store_blob_read(const char* key, void* out, size_t cap, size_t* len_out);
mw_err_t mw_store_blob_erase(const char* key);

static struct {
    bool           open;
    bool           rolled_back;  // the container was older than the directory says
    uint32_t       wallet_id;
    uint8_t        variant;
    uint8_t        account[32];
    uint32_t       count;
    uint32_t       cap;          // entries allocated (nblk * KI_BLK_N)
    bool           dirty;
    bool           ram_only;     // 2026-11: the last save failed (any reason)
    bool           ram_notice;   // ... and the UI has not been told yet
    bool           keep_file;    // the container did not read at the open: never written
    mw_err_t       ram_reason;
    mw_ki_entry_t** blk;         // 2026-11: the entries, KI_BLK_N a block
    uint32_t       nblk, blk_cap;
    mw_ki_tx_t*    tx;           // MW_KI_TX_MAX when allocated
    uint32_t       ntx;
    uint16_t       birth;        // 0.3.74: in MW_KI_BIRTH_UNIT blocks
    uint8_t        loaded_version; // container version the entries came from
    // 0.3.6, between sync_begin() and sync_end(): the transaction keys of
    // the pending (or "not sent") inputs and whether the export confirmed
    // them, and the newest global index the export listed.
    bool           sync;
    mw_pubkey_t*   sync_tx;
    uint8_t*       sync_ok;
    uint32_t       sync_ntx;
    uint32_t       sync_cap;
    uint64_t       sync_gidx;
    // 0.3.89: a large wallet is exported in several parts of ONE snapshot
    // (same number of transfers, each part goes on where the last ended).
    // What the parts said so far holds together: see sync_begin_part().
    bool           run_cont;     // this part continues the run
    uint64_t       run_total, run_from, run_to, run_gidx;
} g;

static bool balance_on(void)
{
    return !(mw_wallet_store_opts() & MW_ACC_OPT_NO_BALANCE);
}

#if defined(MW_HOST_BUILD)
// Host tests: a RAM budget (mw_host_ki_ram()).
static size_t g_host_ram = SIZE_MAX;
static size_t g_host_ram_used;
void mw_host_ki_ram(size_t bytes) { g_host_ram = bytes; }
#endif

// 0.3.39: the first MW_ERR_IO of a save or open (source line), for the
// "flash error" message (mw_ki_cache_fault_line()); reset by mw_ki_cache_save().
static int g_io_line;

// 0.3.48: progress of a save (owner: "При сохранении keyimages на экране
// ничего не происходит, хотя должен бежать прогрессбар"). Called after
// every 4 KiB chunk written: plaintext bytes done / total of the container.
static mw_ki_progress_fn g_prog;
static void*             g_prog_user;

void mw_ki_cache_set_progress(mw_ki_progress_fn fn, void* user)
{
    g_prog = fn;
    g_prog_user = user;
}
static mw_err_t ki_io(int line)
{
    if (!g_io_line) g_io_line = line;
    return MW_ERR_IO;
}
int mw_ki_cache_fault_line(void) { return g_io_line; }

static void* ki_alloc(size_t n)
{
    if (n == 0) n = 1;
#if defined(MW_HOST_BUILD)
    if (g_host_ram != SIZE_MAX && (g_host_ram_used > g_host_ram || n > g_host_ram - g_host_ram_used))
        return NULL;
    void* hp = malloc(n);
    if (hp) g_host_ram_used += n;
    return hp;
#endif
#if defined(MW_KI_PSRAM)
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (p) return p;
#endif
    return malloc(n);
}

static void ki_free(void* p, size_t n)
{
    if (!p) return;
    if (n == 0) n = 1;
    mw_memzero(p, n);
    free(p);
#if defined(MW_HOST_BUILD)
    g_host_ram_used = g_host_ram_used > n ? g_host_ram_used - n : 0;
#endif
}

static void put_u32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void account_hash(const mw_account_keys_t* keys, uint8_t out[32])
{
    uint8_t buf[13 + 64];
    memcpy(buf, "mw.ki.account", 13);
    memcpy(buf + 13, keys->pub.spend.b, 32);
    memcpy(buf + 45, keys->pub.view.b, 32);
    mw_keccak256(buf, sizeof(buf), out);
}

static void put_entry(uint8_t* p, const mw_ki_entry_t* e)
{
    memcpy(p, e->out_pub.b, 32);
    memcpy(p + 32, e->image.b, 32);
    put_u32(p + 64, e->major);
    put_u32(p + 68, e->minor);
    p[72] = e->flags;
}

static void get_entry(const uint8_t* p, mw_ki_entry_t* e)
{
    memset(e, 0, sizeof *e);
    memcpy(e->out_pub.b, p, 32);
    memcpy(e->image.b, p + 32, 32);
    e->major = get_u32(p + 64);
    e->minor = get_u32(p + 68);
    e->flags = p[72];
}

static void put_u64(uint8_t* p, uint64_t v)
{
    put_u32(p, (uint32_t)v);
    put_u32(p + 4, (uint32_t)(v >> 32));
}
static uint64_t get_u64(const uint8_t* p)
{
    return (uint64_t)get_u32(p) | ((uint64_t)get_u32(p + 4) << 32);
}

// Version 2 entries.
static void put_entry2(uint8_t* p, const mw_ki_entry_t* e)
{
    put_entry(p, e);
    put_u64(p + 73, e->amount);
    p[81] = (uint8_t)(e->bal & MW_KI_B_STORED);   // never the RAM-only bits
}
static void get_entry2(const uint8_t* p, mw_ki_entry_t* e)
{
    get_entry(p, e);
    e->amount = get_u64(p + 73);
    e->bal = (uint8_t)(p[81] & MW_KI_B_STORED);
}

// Version 3 entries (0.3.5).
static void put_entry3(uint8_t* p, const mw_ki_entry_t* e)
{
    put_entry2(p, e);
    memcpy(p + 82, e->tx_pub.b, 32);
    put_u64(p + 114, e->gidx);
}
static void put_entry4(uint8_t* p, const mw_ki_entry_t* e)
{
    put_entry3(p, e);
    put_u32(p + 122, e->tidx1);
    memcpy(p + 126, e->sig, 64);
}
static void get_entry3(const uint8_t* p, mw_ki_entry_t* e)
{
    get_entry2(p, e);
    memcpy(e->tx_pub.b, p + 82, 32);
    e->gidx = get_u64(p + 114);
}
static void get_entry4(const uint8_t* p, mw_ki_entry_t* e)
{
    get_entry3(p, e);
    e->tidx1 = get_u32(p + 122);
    memcpy(e->sig, p + 126, 64);
}
// Version 5 entries (0.3.6, the pending state).
static void put_entry5(uint8_t* p, const mw_ki_entry_t* e)
{
    put_entry4(p, e);
    memcpy(p + 190, e->spend_tx.b, 32);
    put_u64(p + 222, e->spend_gidx);
    put_u32(p + 230, e->spend_seq);
}
static void get_entry5(const uint8_t* p, mw_ki_entry_t* e)
{
    get_entry4(p, e);
    memcpy(e->spend_tx.b, p + 190, 32);
    e->spend_gidx = get_u64(p + 222);
    e->spend_seq = get_u32(p + 230);
}
static void get_entry_v(uint8_t version, const uint8_t* p, mw_ki_entry_t* e)
{
    if (version == 1)      get_entry(p, e);
    else if (version == 2) get_entry2(p, e);
    else if (version == 3) get_entry3(p, e);
    else if (version == 4) get_entry4(p, e);
    else                   get_entry5(p, e);
}

static void put_tx(uint8_t* p, const mw_ki_tx_t* t)
{
    memset(p, 0, TX_ENTRY);
    put_u32(p, t->seq);
    put_u64(p + 4, t->sent);
    put_u64(p + 12, t->fee);
    put_u64(p + 20, t->change);
    p[28] = t->n_recipients;
    p[29] = t->own_only;
    for (size_t i = 0; i < MW_KI_TX_ADDR && t->addr[i]; i++) p[32 + i] = (uint8_t)t->addr[i];
}
static void get_tx(const uint8_t* p, mw_ki_tx_t* t)
{
    memset(t, 0, sizeof *t);
    t->seq = get_u32(p);
    t->sent = get_u64(p + 4);
    t->fee = get_u64(p + 12);
    t->change = get_u64(p + 20);
    t->n_recipients = p[28];
    t->own_only = p[29];
    memcpy(t->addr, p + 32, MW_KI_TX_ADDR);
    t->addr[MW_KI_TX_ADDR] = 0;
}

// ---------------------------------------------------------------------------
// RAM: the entries live in blocks of KI_BLK_N (2026-11). Growing adds a
// block and never moves the others, so the peak is the entries plus one
// block (doubling one array needed the old and the new array at once), and
// a pointer to an entry stays valid while the cache is open.
// ---------------------------------------------------------------------------
#define KI_BLK_SHIFT  8u
#define KI_BLK_N      (1u << KI_BLK_SHIFT)        // 256 entries, 64 KiB
#define KI_BLK_BYTES  ((size_t)KI_BLK_N * sizeof(mw_ki_entry_t))
#define E(i)          (&g.blk[(uint32_t)(i) >> KI_BLK_SHIFT][(uint32_t)(i) & (KI_BLK_N - 1u)])

// Room for `need` entries (in PSRAM when there is).
static bool grow(uint32_t need)
{
    while (g.cap < need) {
        if (g.cap > 0xFFFFFFFFu - KI_BLK_N) return false;
        if (g.nblk == g.blk_cap) {
            const uint32_t nc = g.blk_cap ? g.blk_cap * 2u : 16u;
            if (nc < g.blk_cap) return false;
            mw_ki_entry_t** t = (mw_ki_entry_t**)ki_alloc((size_t)nc * sizeof *t);
            if (!t) return false;
            memset(t, 0, (size_t)nc * sizeof *t);
            if (g.blk) {
                memcpy(t, g.blk, (size_t)g.nblk * sizeof *t);
                ki_free(g.blk, (size_t)g.blk_cap * sizeof *t);
            }
            g.blk = t;
            g.blk_cap = nc;
        }
        mw_ki_entry_t* b = (mw_ki_entry_t*)ki_alloc(KI_BLK_BYTES);
        if (!b) return false;
        memset(b, 0, KI_BLK_BYTES);
        g.blk[g.nblk++] = b;
        g.cap += KI_BLK_N;
    }
    return true;
}

static void blocks_free(void)
{
    for (uint32_t i = 0; i < g.nblk; i++) ki_free(g.blk[i], KI_BLK_BYTES);
    if (g.blk) ki_free(g.blk, (size_t)g.blk_cap * sizeof(mw_ki_entry_t*));
    g.blk = NULL;
    g.nblk = g.blk_cap = g.cap = 0;
}

// Free RAM for key images (before MW_KI_RAM_MARGIN).
static size_t ki_ram_free(void)
{
#if defined(MW_HOST_BUILD)
    if (g_host_ram == SIZE_MAX) return (size_t)1 << 30;
    return g_host_ram > g_host_ram_used ? g_host_ram - g_host_ram_used : 0;
#elif defined(MW_KI_PSRAM)
    size_t f = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    if (f == 0) f = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    return f;
#else
    return SIZE_MAX / 2;
#endif
}

// ---------------------------------------------------------------------------
// The container
// ---------------------------------------------------------------------------
void mw_ki_store_file_name(char* out, size_t cap)
{
    char hex[MW_SLOT_HEX + 1];
    if (!out || !cap) return;
    out[0] = '\0';
    if (cap < MW_SLOT_HEX + 2 || mw_wallet_store_slot_hex(hex) != MW_OK) return;
    snprintf(out, cap, "c%s", hex);
}

static size_t file_size_for(size_t payload)
{
    const size_t need = KS_SEAL_HDR + KS_HDR + payload;
    const size_t sz = (need + MW_KI_STORE_STEP - 1) / MW_KI_STORE_STEP * MW_KI_STORE_STEP;
    return sz < MW_KI_STORE_STEP ? MW_KI_STORE_STEP : sz;
}

// Entry size of a section of `kind` in a container of `version`; 0 for a
// kind this firmware does not know.
static size_t entry_len(uint8_t version, uint8_t kind)
{
    if (kind == SEC_KI) return version == 1 ? KI_ENTRY : version == 2 ? KI_ENTRY2 :
                                version == 3 ? KI_ENTRY3 : version == 4 ? KI_ENTRY4 :
                                KI_ENTRY5;
    if (kind == SEC_TX && version >= 2) return TX_ENTRY;
    return 0;
}

typedef struct {
    uint32_t id;
    uint8_t  variant;        // 0xFF: both variants of id
    bool     active;
} skip_t;

// ---- 2026-11: read and written in parts ----------------------------------
// A container of megabytes is never held in RAM: it is decrypted and
// encrypted in chunks of KS_CHUNK (aes_gcm.h, the stream functions), the
// new one goes to the temporary file of mw_fstore_wopen() and replaces the
// old one only when complete. The seal header (IV || tag) is written last,
// into the first 32 bytes: the format is the one of mw_seal(). Plaintext
// read from a stream counts only once the tag verified (ks_scan()).
#define KS_CHUNK 4096u

// The structure of a container (its sections, not their entries).
typedef struct {
    uint32_t id;
    uint8_t  variant;
    uint8_t  kind;
    uint32_t count;
} ks_sec_t;

typedef struct {
    bool      ok;            // describes a container that opened (tag verified)
    bool      legacy;        // ... under the key of the old bring-up mode
    bool      damaged;       // the sections after `nsec` did not parse
    char      name[MW_FSTORE_NAME_MAX + 1];
    uint8_t   seal[KS_SEAL_HDR];
    size_t    size;
    uint8_t   version;
    uint32_t  gen;
    uint32_t  nsec;
    uint32_t  sec_cap;
    ks_sec_t* sec;
} ks_map_t;

// The last container read or written, so that a save need not read it
// through twice (once for the header it writes first, once to copy). It is
// used only while the file still has the same size and seal header (a
// different file under the same key cannot have both); wiped on close.
static ks_map_t g_map;

static void map_free(ks_map_t* m)
{
    if (m->sec) ki_free(m->sec, (size_t)m->sec_cap * sizeof(ks_sec_t));
    memset(m, 0, sizeof *m);
}

static bool map_add(ks_map_t* m, const ks_sec_t* s)
{
    if (m->nsec == m->sec_cap) {
        const uint32_t nc = m->sec_cap ? m->sec_cap * 2u : 16u;
        if (nc < m->sec_cap) return false;
        ks_sec_t* n = (ks_sec_t*)ki_alloc((size_t)nc * sizeof *n);
        if (!n) return false;
        if (m->sec) {
            memcpy(n, m->sec, (size_t)m->nsec * sizeof *n);
            ki_free(m->sec, (size_t)m->sec_cap * sizeof(ks_sec_t));
        }
        m->sec = n;
        m->sec_cap = nc;
    }
    m->sec[m->nsec++] = *s;
    return true;
}

// ---- reading -------------------------------------------------------------
typedef struct {
    mw_fstore_rd_t*  f;
    mw_gcm_stream_t* gcm;
    uint8_t  seal[KS_SEAL_HDR];
    size_t   size;           // of the file
    size_t   left;           // ciphertext bytes still in the file
    uint8_t* buf;            // KS_CHUNK of decrypted bytes
    size_t   pos, len;
} ks_rd_t;

static void rd_close(ks_rd_t* r)
{
    mw_gcm_stream_free(r->gcm);
    mw_fstore_rclose(r->f);
    if (r->buf) ki_free(r->buf, KS_CHUNK);
    memset(r, 0, sizeof *r);
}

// MW_ERR_RANGE: no such file; MW_ERR_FORMAT: too short; MW_ERR_IO /
// MW_ERR_MEMORY / MW_ERR_NOT_SUPPORTED (no key): faults.
static mw_err_t rd_open(ks_rd_t* r, const char* name, bool legacy)
{
    size_t len = 0;
    memset(r, 0, sizeof *r);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    if (mw_fstore_size(name, &len) != MW_OK) return MW_ERR_RANGE;
    mw_err_t e = mw_fstore_ropen(name, &r->f, &r->size);
    if (e != MW_OK) return e == MW_ERR_MEMORY ? e : ki_io(__LINE__);
    if (r->size < KS_SEAL_HDR + KS_HDR) { rd_close(r); return MW_ERR_FORMAT; }
    r->buf = (uint8_t*)ki_alloc(KS_CHUNK);
    if (!r->buf) { rd_close(r); return MW_ERR_MEMORY; }
    if (mw_fstore_rget(r->f, r->seal, KS_SEAL_HDR) != MW_OK) { rd_close(r); return ki_io(__LINE__); }
    e = mw_unseal_stream_begin(KS_LABEL, r->seal, legacy, &r->gcm);
    if (e != MW_OK) { rd_close(r); return e == MW_ERR_INVALID_ARG ? ki_io(__LINE__) : e; }
    r->left = r->size - KS_SEAL_HDR;
    return MW_OK;
}

static mw_err_t rd_fill(ks_rd_t* r)
{
    const size_t n = r->left < KS_CHUNK ? r->left : KS_CHUNK;
    if (n == 0) return MW_ERR_FORMAT;            // past the end
    if (mw_fstore_rget(r->f, r->buf, n) != MW_OK) return ki_io(__LINE__);
    if (mw_gcm_stream_update(r->gcm, r->buf, n, r->buf) != MW_AES_GCM_OK) return ki_io(__LINE__);
    r->left -= n;
    r->pos = 0;
    r->len = n;
    return MW_OK;
}

// The next n plaintext bytes into out (NULL: skipped).
static mw_err_t rd_get(ks_rd_t* r, uint8_t* out, size_t n)
{
    while (n) {
        if (r->pos == r->len) {
            const mw_err_t e = rd_fill(r);
            if (e != MW_OK) return e;
        }
        size_t k = r->len - r->pos;
        if (k > n) k = n;
        if (out) { memcpy(out, r->buf + r->pos, k); out += k; }
        r->pos += k;
        n -= k;
    }
    return MW_OK;
}

// Reads the rest, then checks the tag: MW_OK or MW_ERR_DECRYPT (or a fault).
static mw_err_t rd_finish(ks_rd_t* r)
{
    while (r->left) {
        const mw_err_t e = rd_fill(r);
        if (e != MW_OK) return e;
    }
    r->pos = r->len;
    return mw_gcm_stream_verify(r->gcm, r->seal + 16) == MW_AES_GCM_OK ? MW_OK : MW_ERR_DECRYPT;
}

// ---- writing -------------------------------------------------------------
typedef struct {
    mw_fstore_wr_t*  f;
    mw_gcm_stream_t* gcm;
    uint8_t  seal[KS_SEAL_HDR];
    uint8_t* buf;            // KS_CHUNK of plaintext, encrypted in place
    size_t   len;            // bytes in buf
    size_t   total;          // plaintext bytes put
    size_t   want;           // plaintext bytes the file will have (progress)
} ks_wr_t;

static void wr_abort(ks_wr_t* w)
{
    mw_gcm_stream_free(w->gcm);
    mw_fstore_wabort(w->f);
    if (w->buf) ki_free(w->buf, KS_CHUNK);
    mw_memzero(w, sizeof *w);
}

static mw_err_t wr_open(ks_wr_t* w, const char* name, const uint8_t commit[32])
{
    static const uint8_t zero[KS_SEAL_HDR] = { 0 };
    memset(w, 0, sizeof *w);
    w->buf = (uint8_t*)ki_alloc(KS_CHUNK);
    if (!w->buf) return MW_ERR_MEMORY;
    mw_err_t e = mw_seal_stream_begin(KS_LABEL, commit, w->seal, &w->gcm);
    if (e == MW_OK) e = mw_fstore_wopen(name, &w->f);
    if (e == MW_OK) e = mw_fstore_wput(w->f, zero, sizeof zero);   // the seal header, last
    if (e != MW_OK) {
        wr_abort(w);
        return e == MW_ERR_MEMORY || e == MW_ERR_NOT_SUPPORTED ? e : ki_io(__LINE__);
    }
    return MW_OK;
}

static mw_err_t wr_flush(ks_wr_t* w)
{
    if (!w->len) return MW_OK;
    if (mw_gcm_stream_update(w->gcm, w->buf, w->len, w->buf) != MW_AES_GCM_OK) return ki_io(__LINE__);
    const mw_err_t e = mw_fstore_wput(w->f, w->buf, w->len);
    w->len = 0;
    if (e == MW_OK && g_prog && w->want)
        g_prog((uint32_t)(w->total > w->want ? w->want : w->total), (uint32_t)w->want, g_prog_user);
    return e == MW_OK ? MW_OK : ki_io(__LINE__);
}

// n plaintext bytes (p NULL: zeros).
static mw_err_t wr_put(ks_wr_t* w, const uint8_t* p, size_t n)
{
    while (n) {
        size_t k = KS_CHUNK - w->len;
        if (k > n) k = n;
        if (p) { memcpy(w->buf + w->len, p, k); p += k; }
        else   memset(w->buf + w->len, 0, k);
        w->len += k;
        w->total += k;
        n -= k;
        if (w->len == KS_CHUNK) {
            const mw_err_t e = wr_flush(w);
            if (e != MW_OK) return e;
        }
    }
    return MW_OK;
}

// Finishes the file; seal_out: its seal header.
static mw_err_t wr_commit(ks_wr_t* w, uint8_t seal_out[KS_SEAL_HDR])
{
    mw_err_t e = wr_flush(w);
    if (e == MW_OK && mw_gcm_stream_finish(w->gcm, w->seal + 16) != MW_AES_GCM_OK) e = ki_io(__LINE__);
    if (e != MW_OK) { wr_abort(w); return e; }
    memcpy(seal_out, w->seal, KS_SEAL_HDR);
    e = mw_fstore_wcommit(w->f, w->seal, KS_SEAL_HDR);
    w->f = NULL;                                 // freed by wcommit()
    wr_abort(w);
    return e == MW_OK ? MW_OK : ki_io(__LINE__);
}

// Plaintext straight from a reader to a writer.
static mw_err_t rd_copy(ks_rd_t* r, ks_wr_t* w, size_t n)
{
    while (n) {
        if (r->pos == r->len) {
            const mw_err_t e = rd_fill(r);
            if (e != MW_OK) return e;
        }
        size_t k = r->len - r->pos;
        if (k > n) k = n;
        const mw_err_t e = wr_put(w, r->buf + r->pos, k);
        if (e != MW_OK) return e;
        r->pos += k;
        n -= k;
    }
    return MW_OK;
}

// ---- reading a container through -----------------------------------------
// With a loader the sections of that wallet and account go into the open
// cache g (a container older than min_gen loads nothing: `rolled`).
typedef struct {
    uint32_t       id;
    uint8_t        variant;
    const uint8_t* account;
    uint32_t       min_gen;
    bool           rolled;
} ks_load_t;

static bool tx_alloc(void);

static void discard_loaded(void)
{
    for (uint32_t b = 0; b < g.nblk; b++) mw_memzero(g.blk[b], KI_BLK_BYTES);
    g.count = 0;
    if (g.tx) mw_memzero(g.tx, sizeof(mw_ki_tx_t) * MW_KI_TX_MAX);
    g.ntx = 0;
    g.loaded_version = 0;
    g.birth = 0;
}

static mw_err_t load_entries(ks_rd_t* r, uint8_t kind, uint32_t count, uint8_t version,
                             size_t el)
{
    uint8_t eb[KI_ENTRY5];
    mw_err_t e = MW_OK;
    if (kind == SEC_TX) {
        if (!tx_alloc()) return MW_ERR_MEMORY;
        const uint32_t skip = count > MW_KI_TX_MAX ? count - MW_KI_TX_MAX : 0;
        e = rd_get(r, NULL, (size_t)skip * TX_ENTRY);
        g.ntx = 0;
        for (uint32_t i = skip; i < count && e == MW_OK; i++) {
            e = rd_get(r, eb, TX_ENTRY);
            if (e == MW_OK) get_tx(eb, &g.tx[g.ntx++]);
        }
        mw_memzero(eb, sizeof eb);
        return e;
    }
    if (!grow(count)) {
        MW_LOGE("kicache", "no memory for %lu cached key images", (unsigned long)count);
        return MW_ERR_MEMORY;
    }
    g.count = 0;
    for (uint32_t i = 0; i < count && e == MW_OK; i++) {
        e = rd_get(r, eb, el);
        if (e == MW_OK) get_entry_v(version, eb, E(i));
    }
    mw_memzero(eb, sizeof eb);
    if (e == MW_OK) {
        g.count = count;
        g.loaded_version = version;
    }
    return e;
}

// One pass over `name`: its structure into m (reset first) and, with ld, the
// entries into g.
static mw_err_t scan_once(const char* name, bool legacy, ks_map_t* m, ks_load_t* ld)
{
    ks_rd_t r;
    uint8_t hdr[KS_HDR], sh[KS_SEC_HDR];
    bool bad = false;
    map_free(m);
    mw_err_t e = rd_open(&r, name, legacy);
    if (e != MW_OK) return e;
    const size_t pl = r.size - KS_SEAL_HDR;
    e = rd_get(&r, hdr, KS_HDR);
    const uint8_t version = hdr[4];
    const uint32_t gen = get_u32(hdr + 8);
    const uint32_t payload = get_u32(hdr + 12);
    const uint32_t sections = get_u32(hdr + 16);
    if (e == MW_OK && (memcmp(hdr, KS_MAGIC, 4) != 0 || version < 1 || version > KS_VERSION ||
                       (size_t)payload > pl - KS_HDR))
        bad = true;
    if (e == MW_OK && !bad && ld && gen < ld->min_gen) ld->rolled = true;
    const bool load = ld && !ld->rolled;
    size_t off = KS_HDR;
    const size_t end = KS_HDR + (size_t)payload;
    for (uint32_t i = 0; e == MW_OK && !bad && i < sections; i++) {
        if (off + KS_SEC_HDR > end) { m->damaged = true; break; }
        e = rd_get(&r, sh, KS_SEC_HDR);
        if (e != MW_OK) break;
        const uint8_t kind = version == 1 ? SEC_KI : sh[5];
        const size_t el = entry_len(version, kind);
        if (!el) { m->damaged = true; break; }
        const uint32_t count = get_u32(sh + 40);
        if (count > (end - off - KS_SEC_HDR) / el) { m->damaged = true; break; }
        const ks_sec_t s = { get_u32(sh), sh[4], kind, count };
        if (!map_add(m, &s)) { e = MW_ERR_MEMORY; break; }
        if (load && s.id == ld->id && s.variant == ld->variant &&
            memcmp(sh + 8, ld->account, 32) == 0) {
            if (kind == SEC_KI && version == KS_VERSION)
                g.birth = (uint16_t)(sh[6] | (sh[7] << 8));
            e = load_entries(&r, kind, count, version, el);
        } else
            e = rd_get(&r, NULL, (size_t)count * el);
        off += KS_SEC_HDR + (size_t)count * el;
    }
    if (e == MW_OK) e = rd_finish(&r);
    if (e == MW_OK && bad) e = MW_ERR_FORMAT;
    if (e == MW_OK) {
        m->ok = true;
        m->legacy = legacy;
        snprintf(m->name, sizeof m->name, "%s", name);
        memcpy(m->seal, r.seal, KS_SEAL_HDR);
        m->size = r.size;
        m->version = version;
        m->gen = gen;
    } else {
        map_free(m);
    }
    mw_memzero(hdr, sizeof hdr);
    mw_memzero(sh, sizeof sh);
    rd_close(&r);
    return e;
}

// Reads `name` through (see scan_once), under the key of the old bring-up
// mode when the current one does not open it.
//   MW_OK                          opened: m->ok
//   MW_ERR_RANGE                   no such file
//   MW_ERR_DECRYPT / MW_ERR_FORMAT does not open / parse
//   MW_ERR_IO / MW_ERR_MEMORY / MW_ERR_NOT_SUPPORTED   faults (the file may be fine)
// Unless MW_OK, nothing stays loaded.
static mw_err_t ks_scan(const char* name, ks_map_t* m, ks_load_t* ld)
{
    mw_err_t e = scan_once(name, false, m, ld);
    if ((e == MW_ERR_DECRYPT || e == MW_ERR_FORMAT || e == MW_ERR_IO) && mw_aes_gcm_hw_drop()) {
        // 0.3.76: once more without the AES peripheral.
        if (ld) { discard_loaded(); ld->rolled = false; }
        e = scan_once(name, false, m, ld);
    }
    if (e == MW_ERR_DECRYPT) {
        if (ld) { discard_loaded(); ld->rolled = false; }
        const mw_err_t e2 = scan_once(name, true, m, ld);
        if (e2 != MW_ERR_DECRYPT && e2 != MW_ERR_FORMAT) e = e2;
    }
    if (e != MW_OK && ld) discard_loaded();
    return e;
}

static bool is_fault(mw_err_t e)
{
    return e == MW_ERR_IO || e == MW_ERR_MEMORY || e == MW_ERR_NOT_SUPPORTED;
}

// The structure of `name`: g_map while it still describes the file, else
// read through (codes of ks_scan()).
static mw_err_t ks_map_get(const char* name, ks_map_t** out)
{
    *out = &g_map;
    if (g_map.ok && strcmp(g_map.name, name) == 0) {
        size_t len = 0, size = 0;
        mw_fstore_rd_t* f = NULL;
        uint8_t seal[KS_SEAL_HDR];
        bool same = false;
        if (mw_fstore_size(name, &len) == MW_OK && len == g_map.size &&
            mw_fstore_ropen(name, &f, &size) == MW_OK) {
            same = size == g_map.size && mw_fstore_rget(f, seal, sizeof seal) == MW_OK &&
                   memcmp(seal, g_map.seal, sizeof seal) == 0;
            mw_fstore_rclose(f);
        }
        if (same) return MW_OK;
    }
    return ks_scan(name, &g_map, NULL);
}

// Bytes a section of an old container takes in the new one (0: dropped).
static size_t sec_out_len(uint8_t version, const ks_sec_t* s, skip_t skip, bool strip)
{
    if (skip.active && s->id == skip.id && (skip.variant == 0xFF || skip.variant == s->variant))
        return 0;
    if (s->kind == SEC_TX && strip) return 0;
    if (s->kind == SEC_KI) return KS_SEC_HDR + (size_t)s->count * KI_ENTRY5;
    return KS_SEC_HDR + (size_t)s->count * entry_len(version, s->kind);
}

// 2026-11: the free space a growing container `self` leaves: enough to
// rewrite the largest container of another slot (written to a temporary
// name first, so it needs its whole size) plus a directory.
#define KS_LIST_MAX (MW_USER_FILES_MAX + 16)
static size_t store_reserve(const char* self)
{
    static char names[KS_LIST_MAX][MW_FSTORE_NAME_MAX + 1];   // off the stack
    size_t big = 0;
    const int n = mw_fstore_list("c", names, KS_LIST_MAX);
    for (int i = 0; i < n && i < KS_LIST_MAX; i++) {
        size_t len = 0;
        if (strlen(names[i]) != 1u + MW_SLOT_HEX || strcmp(names[i], self) == 0) continue;
        if (mw_fstore_size(names[i], &len) == MW_OK && len > big) big = len;
    }
    const size_t r = big + MW_KI_DIR_MARGIN;
    return r > MW_KI_STORE_RESERVE ? r : MW_KI_STORE_RESERVE;
}

size_t mw_ki_store_reserve(void) { return store_reserve(""); }

// 2026-11: the largest size a container now `cur` bytes may grow to with
// `avail` bytes free (its old file counted as used) - a multiple of
// MW_KI_STORE_STEP, never below cur. Two rules:
//   * the others: `reserve` stays free after this write (store_reserve());
//   * itself: after the new file replaced the old one, the free space still
//     holds a temporary copy of the NEW size plus MW_KI_DIR_MARGIN, so the
//     grown container can always be saved again at its size - growing by a
//     lot in one save (a big outputs import) must not leave a container
//     that can never be rewritten.
static size_t grow_limit(size_t avail, size_t cur, size_t reserve)
{
    size_t a = avail > reserve ? avail - reserve : 0;                 // S <= avail - reserve
    const size_t tot = avail + cur;
    size_t b = tot > MW_KI_DIR_MARGIN ? (tot - MW_KI_DIR_MARGIN) / 2 : 0;  // 2S + margin <= avail + cur
    size_t lim = (a < b ? a : b) / MW_KI_STORE_STEP * MW_KI_STORE_STEP;
    return lim < cur ? cur : lim;
}

static void sec_head(uint8_t* p, uint32_t id, uint8_t variant, uint8_t kind,
                     const uint8_t account[32], uint32_t count)
{
    memset(p, 0, KS_SEC_HDR);
    put_u32(p, id);
    p[4] = variant;
    p[5] = kind;
    memcpy(p + 8, account, 32);
    put_u32(p + 40, count);
}

// The commitment the synthetic IV takes (mw_seal_stream_begin()): binds the
// whole plaintext - the old container by its seal (a different content has
// a different tag), what is dropped or stripped, the generation, the size
// and every byte of the open cache's sections.
static void write_commit(const ks_map_t* old, skip_t skip, bool add, bool strip, uint32_t gen,
                         size_t size, uint8_t out[32])
{
    mw_sha256_ctx h;
    uint8_t b[KI_ENTRY5];
    mw_sha256_init(&h);
    mw_sha256_update(&h, (const uint8_t*)"mw.kic.commit", 13);
    memset(b, 0, 48);
    if (old) {
        memcpy(b, old->seal, KS_SEAL_HDR);
        b[32] = 1;
        b[33] = old->legacy;
    }
    put_u32(b + 34, gen);
    put_u32(b + 38, (uint32_t)size);
    put_u32(b + 42, skip.active ? skip.id : 0);
    b[46] = (uint8_t)(skip.active ? skip.variant : 0xFE);
    b[47] = (uint8_t)((add ? 1 : 0) | (strip ? 2 : 0));
    mw_sha256_update(&h, b, 48);
    if (add) {
        mw_sha256_update(&h, g.account, 32);
        put_u32(b, g.wallet_id);
        b[4] = g.variant;
        put_u32(b + 5, g.count);
        put_u32(b + 9, g.ntx);
        b[13] = (uint8_t)g.birth;
        b[14] = (uint8_t)(g.birth >> 8);
        mw_sha256_update(&h, b, 15);
        for (uint32_t i = 0; i < g.count; i++) {
            put_entry5(b, E(i));
            mw_sha256_update(&h, b, KI_ENTRY5);
        }
        for (uint32_t i = 0; i < g.ntx; i++) {
            put_tx(b, &g.tx[i]);
            mw_sha256_update(&h, b, TX_ENTRY);
        }
    }
    mw_sha256_final(&h, out);
    mw_memzero(b, sizeof b);
    mw_memzero(&h, sizeof h);
}

// Writes container `name`: the sections of the old container `src` (its
// structure `old`, NULL: none; opened under `src_key` when given, the
// installed key otherwise) except those `skip` names, then the open cache
// when `add`. With `strip` the amounts go and transaction lists are left
// out. *nm: the structure written. Old versions are widened to the current
// one. Nothing replaces the old file unless everything went right.
static mw_err_t store_write_x(const char* name, const char* src, const ks_map_t* old,
                              const uint8_t* src_key, skip_t skip, bool add, uint32_t gen,
                              bool strip, ks_map_t* nm)
{
    memset(nm, 0, sizeof *nm);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    if (old && old->damaged) {
        // A damaged payload: what follows the damage is lost, the rest kept.
        MW_LOGE("kicache", "key image cache container damaged: partly dropped");
    }
    size_t payload = 0;
    uint32_t nsec = 0;
    for (uint32_t i = 0; old && i < old->nsec; i++) {
        const size_t l = sec_out_len(old->version, &old->sec[i], skip, strip);
        if (l) { payload += l; nsec++; }
    }
    // 0.3.75: a creation block alone is a section too (no entries).
    const bool own_ki = add && (g.count || g.birth), own_tx = add && g.ntx;
    if (own_ki) { payload += KS_SEC_HDR + (size_t)g.count * KI_ENTRY5; nsec++; }
    if (own_tx) { payload += KS_SEC_HDR + (size_t)g.ntx * TX_ENTRY; nsec++; }
    if (payload > 0xFFFFFFFFu - KS_HDR - KS_SEAL_HDR - MW_KI_STORE_STEP) return MW_ERR_TOO_MANY;
    const size_t size = file_size_for(payload);
    const size_t pl = size - KS_SEAL_HDR;
    {
        // Growing must leave the reserve free, so that the other accounts'
        // directories and containers can always be rewritten (2026-11: at
        // least MW_KI_STORE_RESERVE, more when another container is large),
        // and room to rewrite this one at its new size (grow_limit()).
        size_t cur = 0, avail = 0;
        if (mw_fstore_size(name, &cur) != MW_OK) cur = 0;
        if (size > cur && mw_fstore_free_bytes(&avail) == MW_OK &&
            size > grow_limit(avail, cur, store_reserve(name))) {
            MW_LOGE("kicache", "storage full: the key image cache cannot grow to %u KiB",
                    (unsigned)(size / 1024u));
            return MW_ERR_TOO_MANY;
        }
    }

    uint8_t commit[32], hdr[KS_HDR], sh[KS_SEC_HDR], eb[KI_ENTRY5];
    ks_rd_t r;
    ks_wr_t w;
    mw_err_t e = MW_OK;
    memset(&r, 0, sizeof r);
    memset(&w, 0, sizeof w);
    write_commit(old, skip, add, strip, gen, size, commit);

    const bool copy = old && old->nsec;
    if (copy) {
        uint8_t keep[32];
        bool swapped = false;
        if (src_key && mw_secure_user_key_copy(keep) == MW_OK) {
            (void)mw_secure_user_key_set(src_key);
            swapped = true;
        }
        e = rd_open(&r, src, old->legacy);
        if (swapped) (void)mw_secure_user_key_set(keep);
        mw_memzero(keep, sizeof keep);
        if (e == MW_ERR_RANGE || e == MW_ERR_FORMAT) e = ki_io(__LINE__);       // it was there
        if (e == MW_OK && (r.size != old->size || memcmp(r.seal, old->seal, KS_SEAL_HDR) != 0))
            e = ki_io(__LINE__);                                                  // changed meanwhile
        if (e == MW_OK) e = rd_get(&r, hdr, KS_HDR);
        // 0.3.76: it opened a moment ago, so another header means wrong
        // decryption (its own line, to tell it from a wrong section below).
        if (e == MW_OK && (memcmp(hdr, KS_MAGIC, 4) != 0 || hdr[4] != old->version))
            e = ki_io(__LINE__);
    }
    if (e == MW_OK) e = wr_open(&w, name, commit);
    if (e == MW_OK) {
        w.want = pl;
        if (g_prog) g_prog(0, (uint32_t)pl, g_prog_user);
        memset(hdr, 0, sizeof hdr);
        memcpy(hdr, KS_MAGIC, 4);
        hdr[4] = KS_VERSION;
        put_u32(hdr + 8, gen);
        put_u32(hdr + 12, (uint32_t)payload);
        put_u32(hdr + 16, nsec);
        e = wr_put(&w, hdr, KS_HDR);
    }
    for (uint32_t i = 0; copy && e == MW_OK && i < old->nsec; i++) {
        const ks_sec_t* s = &old->sec[i];
        const size_t el = entry_len(old->version, s->kind);
        e = rd_get(&r, sh, KS_SEC_HDR);
        if (e != MW_OK) break;
        const uint8_t kind = old->version == 1 ? SEC_KI : sh[5];
        if (get_u32(sh) != s->id || sh[4] != s->variant || kind != s->kind ||
            get_u32(sh + 40) != s->count) { e = ki_io(__LINE__); break; }
        if (!sec_out_len(old->version, s, skip, strip)) {
            e = rd_get(&r, NULL, (size_t)s->count * el);
            continue;
        }
        const ks_sec_t o = { s->id, s->variant, s->kind, s->count };
        if (!map_add(nm, &o)) { e = MW_ERR_MEMORY; break; }
        if (s->kind == SEC_KI && (old->version != KS_VERSION || strip)) {
            sh[5] = SEC_KI;
            if (old->version != KS_VERSION) sh[6] = sh[7] = 0;
            e = wr_put(&w, sh, KS_SEC_HDR);
            for (uint32_t k = 0; e == MW_OK && k < s->count; k++) {
                mw_ki_entry_t x;
                e = rd_get(&r, eb, el);
                if (e != MW_OK) break;
                get_entry_v(old->version, eb, &x);
                if (strip) {
                    x.amount = 0; x.bal = 0;
                    memset(x.spend_tx.b, 0, 32); x.spend_gidx = 0; x.spend_seq = 0;
                }
                put_entry5(eb, &x);
                mw_memzero(&x, sizeof x);
                e = wr_put(&w, eb, KI_ENTRY5);
            }
        } else {
            e = wr_put(&w, sh, KS_SEC_HDR);
            if (e == MW_OK) e = rd_copy(&r, &w, (size_t)s->count * el);
        }
    }
    if (copy && e == MW_OK) {
        // The old container must verify to the end: what was copied counts
        // only then. It did a moment ago, so a failure is a read fault.
        e = rd_finish(&r);
        if (e == MW_ERR_DECRYPT || e == MW_ERR_FORMAT) {
            MW_LOGE("kicache", "key image cache container changed while being copied");
            map_free(&g_map);
            e = ki_io(__LINE__);
        }
    }
    rd_close(&r);
    if (own_ki && e == MW_OK) {
        const ks_sec_t o = { g.wallet_id, g.variant, SEC_KI, g.count };
        sec_head(sh, g.wallet_id, g.variant, SEC_KI, g.account, g.count);
        sh[6] = (uint8_t)g.birth;
        sh[7] = (uint8_t)(g.birth >> 8);
        e = map_add(nm, &o) ? wr_put(&w, sh, KS_SEC_HDR) : MW_ERR_MEMORY;
        for (uint32_t i = 0; e == MW_OK && i < g.count; i++) {
            put_entry5(eb, E(i));
            e = wr_put(&w, eb, KI_ENTRY5);
        }
    }
    if (own_tx && e == MW_OK) {
        const ks_sec_t o = { g.wallet_id, g.variant, SEC_TX, g.ntx };
        sec_head(sh, g.wallet_id, g.variant, SEC_TX, g.account, g.ntx);
        e = map_add(nm, &o) ? wr_put(&w, sh, KS_SEC_HDR) : MW_ERR_MEMORY;
        for (uint32_t i = 0; e == MW_OK && i < g.ntx; i++) {
            put_tx(eb, &g.tx[i]);
            e = wr_put(&w, eb, TX_ENTRY);
        }
    }
    if (e == MW_OK && w.total != KS_HDR + payload) e = MW_ERR_FORMAT;     // never
    if (e == MW_OK) e = wr_put(&w, NULL, pl - w.total);                   // zero padding
    if (e == MW_OK) e = wr_commit(&w, nm->seal);
    else            wr_abort(&w);
    mw_memzero(eb, sizeof eb);
    mw_memzero(sh, sizeof sh);
    mw_memzero(hdr, sizeof hdr);
    mw_memzero(commit, sizeof commit);
    if (e != MW_OK) { map_free(nm); return e; }
    nm->ok = true;
    snprintf(nm->name, sizeof nm->name, "%s", name);
    nm->size = size;
    nm->version = KS_VERSION;
    nm->gen = gen;
    return MW_OK;
}

// Rewrites the container of the installed key with a new generation:
// `skip` dropped, the open cache added when `add`. A container that is an
// old copy, or does not open, keeps none of its sections.
static mw_err_t store_update_x(skip_t skip, bool add, bool strip)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    ks_map_t* m = NULL;
    ks_map_t nm;
    mw_ki_store_file_name(name, sizeof name);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    mw_err_t e = ks_map_get(name, &m);
    if (is_fault(e)) return e;                            // a fault: keep the file
    const uint32_t want = mw_wallet_store_ki_gen();
    const ks_map_t* old = (e == MW_OK && m->ok && m->gen >= want) ? m : NULL;
    uint32_t gen = (old && old->gen > want ? old->gen : want) + 1u;
    if (gen == 0) gen = 0xFFFFFFFFu;
    e = store_write_x(name, name, old, NULL, skip, add, gen, strip, &nm);
    if (e != MW_OK) return e;
    map_free(&g_map);
    g_map = nm;
    // File first, then the directory: a cut in between leaves the container
    // one generation ahead, which loads fine.
    return mw_wallet_store_ki_gen_set(gen);
}

static mw_err_t store_update(skip_t skip, bool add)
{
    return store_update_x(skip, add, false);
}

mw_err_t mw_ki_store_create_gen(uint32_t gen)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    size_t len = 0;
    skip_t none = { 0, 0, false };
    ks_map_t nm;
    mw_ki_store_file_name(name, sizeof name);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    if (mw_fstore_size(name, &len) == MW_OK) return MW_OK;
    const mw_err_t e = store_write_x(name, name, NULL, NULL, none, false, gen, false, &nm);
    map_free(&nm);
    return e;
}

mw_err_t mw_ki_store_create(void)
{
    return mw_ki_store_create_gen(mw_wallet_store_ki_gen());
}

mw_err_t mw_ki_store_remove(void)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    mw_ki_cache_close();
    mw_ki_store_file_name(name, sizeof name);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    return mw_fstore_remove(name);
}

mw_err_t mw_ki_store_move(const uint8_t old_key[32], const uint8_t new_key[32])
{
    char from[MW_FSTORE_NAME_MAX + 1], to[MW_FSTORE_NAME_MAX + 1];
    ks_map_t mo, nm;
    skip_t none = { 0, 0, false };
    size_t len = 0;
    if (!old_key || !new_key) return MW_ERR_INVALID_ARG;
    mw_ki_cache_close();
    memset(&mo, 0, sizeof mo);
    (void)mw_secure_user_key_set(old_key);
    mw_ki_store_file_name(from, sizeof from);
    mw_err_t e = from[0] ? ks_scan(from, &mo, NULL) : MW_ERR_RANGE;
    (void)mw_secure_user_key_set(new_key);
    mw_ki_store_file_name(to, sizeof to);
    if (!from[0] || !to[0] || strcmp(from, to) == 0) { map_free(&mo); return MW_OK; }
    if (is_fault(e)) { map_free(&mo); return e; }        // retried later
    if (e == MW_OK) {
        e = store_write_x(to, from, &mo, old_key, none, false, mo.gen, false, &nm);
        map_free(&nm);
    } else if (e != MW_ERR_RANGE) {
        MW_LOGE("kicache", "key image caches not moved (%s): dropped", mw_err_str(e));
        e = MW_OK;
    } else {
        e = MW_OK;
    }
    map_free(&mo);
    if (e != MW_OK) return e;                // the old one stays; retried later
    e = mw_ki_store_create_gen(0);           // an empty one when nothing was moved
    if (e == MW_OK && mw_fstore_size(from, &len) == MW_OK) e = mw_fstore_remove(from);
    return e;
}

mw_err_t mw_ki_store_room(mw_ki_room_t* out)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    ks_map_t* m = NULL;
    size_t avail = 0;
    if (!out) return MW_ERR_INVALID_ARG;
    memset(out, 0, sizeof *out);
    mw_ki_store_file_name(name, sizeof name);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    if (mw_fstore_size(name, &out->container) != MW_OK) out->container = 0;
    mw_err_t e = mw_fstore_free_bytes(&avail);
    if (e != MW_OK) return e;
    // What the next save writes: the other sections as they are, this
    // wallet's from RAM (as store_update_x() would).
    e = ks_map_get(name, &m);
    if (is_fault(e)) return e;
    const ks_map_t* old = (e == MW_OK && m->ok && m->gen >= mw_wallet_store_ki_gen()) ? m : NULL;
    const skip_t mine = { g.wallet_id, g.variant, g.open };
    size_t payload = 0;
    for (uint32_t i = 0; old && i < old->nsec; i++) {
        payload += sec_out_len(old->version, &old->sec[i], mine, false);
        // 2026-11-28: the key images of the account, the open wallet's from RAM.
        if (old->sec[i].kind == SEC_KI && sec_out_len(old->version, &old->sec[i], mine, false))
            out->stored += old->sec[i].count;
    }
    out->opened = old != NULL || out->container == 0;
    out->store_free = avail;
    if (g.open) {
        out->stored += g.count;
        out->stored_open = g.count;
    }
    if (g.open && (g.count || g.birth)) payload += KS_SEC_HDR + (size_t)g.count * KI_ENTRY5;
    if (g.open && g.ntx) payload += KS_SEC_HDR + (size_t)g.ntx * TX_ENTRY;
    out->need = KS_SEAL_HDR + KS_HDR + payload;
    out->reserve = store_reserve(name);
    // As store_write_x() decides.
    const size_t lim = grow_limit(avail, out->container, out->reserve);
    out->limit = lim;
    out->full = file_size_for(payload) > lim;
    if (!out->full) {
        size_t left = lim - out->need;
        if (!(g.open && g.count)) left = left > KS_SEC_HDR ? left - KS_SEC_HDR : 0;
        const size_t k = left / KI_ENTRY5;
        out->more_flash = k > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)k;
    }
    // 2026-11: RAM - the free slots of the blocks there are, then whole
    // blocks out of the free RAM above the margin.
    const size_t fr = ki_ram_free();
    out->ram_free = fr > MW_KI_RAM_MARGIN ? fr - MW_KI_RAM_MARGIN : 0;
    {
        uint64_t k = (uint64_t)(out->ram_free / KI_BLK_BYTES) * KI_BLK_N;
        if (g.open && g.cap > g.count) k += g.cap - g.count;
        out->more_ram = k > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)k;
    }
    out->by_ram = out->more_ram < out->more_flash;
    out->more = out->by_ram ? out->more_ram : out->more_flash;
    out->low = out->more < MW_KI_LOW_LEFT;
    return MW_OK;
}

size_t mw_ki_store_size(void)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    size_t len = 0;
    mw_ki_store_file_name(name, sizeof name);
    if (!name[0] || mw_fstore_size(name, &len) != MW_OK) return 0;
    return len;
}

// ---------------------------------------------------------------------------
// The open cache
// ---------------------------------------------------------------------------
static bool tx_alloc(void)
{
    if (!g.tx) g.tx = (mw_ki_tx_t*)ki_alloc(sizeof(mw_ki_tx_t) * MW_KI_TX_MAX);
    if (g.tx && g.ntx == 0) memset(g.tx, 0, sizeof(mw_ki_tx_t) * MW_KI_TX_MAX);
    return g.tx != NULL;
}

// 0.3.6: before the pending state an outputs export that called an input of
// a transaction signed here "not spent" took the spent mark away (a PC that
// had not seen the transaction yet put spent money back into the balance).
// Such inputs become pending; with no ring data their proof of a fresh PC
// is an output newer than every output this cache knows.
static void migrate_pending(void)
{
    uint64_t top = 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < g.count; i++)
        if ((*E(i)).gidx > top) top = (*E(i)).gidx;
    for (uint32_t i = 0; i < g.count; i++) {
        mw_ki_entry_t* x = E(i);
        if ((x->flags & MW_KI_F_SPENT) && (x->bal & MW_KI_B_AMOUNT) &&
            !(x->bal & (MW_KI_B_SPENT | MW_KI_B_PENDING))) {
            x->bal |= MW_KI_B_PENDING;
            x->spend_gidx = top;
            n++;
        }
    }
    if (n) {
        g.dirty = true;
        MW_LOGI("kicache", "%u input(s) of transactions signed here were taken back by an "
                           "outputs export: pending again", (unsigned)n);
    }
}

// 2026-11: enters the fallback (mw_ki_cache_ram_only()); the UI is told
// every time (mw_ki_cache_ram_notice_take()).
static void enter_ram_only(mw_err_t why)
{
    if (!g.ram_only) {
        int fl = 0, fe = 0;
        mw_fstore_last_error(&fl, &fe);
        MW_LOGE("kicache", "key image cache not saved (%s, ki line %d, fstore line %d errno %d): "
                "%u key images kept in RAM only until the wallet closes",
                mw_err_str(why), g_io_line, fl, fe, (unsigned)g.count);
    }
    g.ram_only = true;
    g.ram_reason = why;
    g.ram_notice = true;
}

mw_err_t mw_ki_cache_open(uint32_t wallet_id, uint8_t variant,
                          const mw_account_keys_t* keys)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    if (keys == NULL || variant > 1) return MW_ERR_INVALID_ARG;
    mw_ki_cache_close();
    g_io_line = 0;
    if (!grow(1)) return MW_ERR_MEMORY;
    g.wallet_id = wallet_id;
    g.variant = variant;
    g.count = 0;
    g.dirty = false;
    account_hash(keys, g.account);
    g.open = true;

    // Read through in chunks: the entries go straight into the blocks and
    // count only once the container's tag verified (ks_scan()).
    mw_ki_store_file_name(name, sizeof name);
    ks_load_t ld = { wallet_id, variant, g.account, mw_wallet_store_ki_gen(), false };
    const mw_err_t e = ks_scan(name, &g_map, &ld);
    if (e == MW_OK && ld.rolled) {
        g.rolled_back = true;
        MW_LOGE("kicache", "key image caches are an OLD copy (generation %lu, expected "
                "%lu): ignored, re-export the outputs",
                (unsigned long)g_map.gen, (unsigned long)ld.min_gen);
    } else if (e == MW_ERR_DECRYPT || e == MW_ERR_FORMAT) {
        MW_LOGE("kicache", "key image cache container does not open (%s): starts empty",
                mw_err_str(e));
    } else if (e == MW_OK && g_map.damaged) {
        MW_LOGE("kicache", "key image cache container damaged");
    } else if (is_fault(e)) {
        // 2026-11: the container may be fine (no RAM, a read fault): it must
        // not be overwritten with this empty cache, so this session never
        // saves - the fallback, and the user is told.
        g.keep_file = true;
        enter_ram_only(e);
    }
    if (g.count && g.loaded_version && g.loaded_version < 5) migrate_pending();
    return MW_OK;
}

static void sync_free(void)
{
    if (g.sync_tx) ki_free(g.sync_tx, (size_t)g.sync_cap * sizeof(mw_pubkey_t));
    if (g.sync_ok) ki_free(g.sync_ok, g.sync_cap);
    g.sync_tx = NULL;
    g.sync_ok = NULL;
    g.sync_ntx = g.sync_cap = 0;
    g.sync = false;
}

void mw_ki_cache_close(void)
{
    sync_free();
    blocks_free();
    if (g.tx) ki_free(g.tx, sizeof(mw_ki_tx_t) * MW_KI_TX_MAX);
    map_free(&g_map);
    mw_memzero(&g, sizeof(g));
}

bool     mw_ki_cache_is_open(void) { return g.open; }
uint32_t mw_ki_cache_count(void)   { return g.open ? g.count : 0; }
bool mw_ki_cache_first_output(uint64_t* gidx, bool* pre_rct, bool* whole)
{
    bool any = false, old = false, all = false;
    uint64_t low = UINT64_MAX;
    for (uint32_t i = 0; g.open && i < g.count; i++) {
        const mw_ki_entry_t* e = E(i);
        // Change of a transaction signed here has no index until exported,
        // and never gets one when that transaction was not sent. 0.3.82: it
        // does have its transaction's key; index 0 was read as the first
        // RingCT block. No RingCT output of a wallet has the index 0.
        if (mw_ct_is_zero(e->tx_pub.b, 32)) continue;
        if (e->gidx == 0 && !(e->flags & MW_KI_F_PRE_RCT)) continue;
        any = true;
        if (e->tidx1 == 1u) all = true;
        if (e->flags & MW_KI_F_PRE_RCT) old = true;
        else if (e->gidx < low) low = e->gidx;
    }
    if (gidx) *gidx = low;
    if (pre_rct) *pre_rct = old;
    if (whole) *whole = all;
    return any;
}

uint16_t mw_ki_cache_birth(void) { return g.open ? g.birth : 0; }

void mw_ki_cache_set_birth(uint16_t thousands)
{
    if (!g.open || g.birth == thousands) return;
    g.birth = thousands;
    g.dirty = true;
}

void mw_ki_cache_clear(void)
{
    if (!g.open) return;
    blocks_free();
    g.count = 0;
    if (!(g.birth & MW_KI_BIRTH_TYPED)) g.birth = 0;       // KEEP has the bit too
    g.dirty = true;
}
bool     mw_ki_cache_rolled_back(void) { return g.open && g.rolled_back; }

const mw_ki_entry_t* mw_ki_cache_find_pub(const mw_pubkey_t* out_pub)
{
    if (!g.open || !out_pub) return NULL;
    for (uint32_t i = 0; i < g.count; i++)
        if (memcmp((*E(i)).out_pub.b, out_pub->b, 32) == 0) return E(i);
    return NULL;
}

const mw_ki_entry_t* mw_ki_cache_find_image(const mw_keyimage_t* image)
{
    if (!g.open || !image) return NULL;
    for (uint32_t i = 0; i < g.count; i++)
        if (memcmp((*E(i)).image.b, image->b, 32) == 0) return E(i);
    return NULL;
}

uint32_t mw_ki_cache_known_indices(uint32_t acct, uint32_t* majors, uint32_t* minors,
                                   uint32_t cap, uint32_t* max_major,
                                   uint32_t* max_minor_acct, uint32_t* max_minor_main)
{
    uint32_t n = 0, top = 0, top_acct = 0, top_main = 0;
    if (g.open) {
        for (uint32_t i = 0; i < g.count; i++) {
            const mw_ki_entry_t* e = E(i);
            if (e->major > top) top = e->major;
            if (e->major == acct && e->minor > top_acct) top_acct = e->minor;
            if (e->major == 0 && e->minor > top_main) top_main = e->minor;
        }
        // Pass 0: outside the search window; pass 1: the rest.
        for (int pass = 0; pass < 2 && majors && minors; pass++) {
            for (uint32_t i = 0; i < g.count && n < cap; i++) {
                const mw_ki_entry_t* e = E(i);
                if (e->major == 0 && e->minor == 0) continue;
                const bool in_window = e->minor == 0 || e->major == acct || e->major == 0;
                if (in_window != (pass == 1)) continue;
                bool dup = false;
                for (uint32_t j = 0; j < n && !dup; j++)
                    dup = majors[j] == e->major && minors[j] == e->minor;
                if (dup) continue;
                majors[n] = e->major;
                minors[n] = e->minor;
                n++;
            }
        }
    }
    if (max_major) *max_major = top;
    if (max_minor_acct) *max_minor_acct = top_acct;
    if (max_minor_main) *max_minor_main = top_main;
    return n;
}

// RAM only, between snapshot_begin() and snapshot_end(): not listed yet.
#define KI_B_UNSEEN 0x80

void mw_ki_cache_snapshot_begin(void)
{
    if (!g.open) return;
    for (uint32_t i = 0; i < g.count; i++) (*E(i)).bal |= KI_B_UNSEEN;
}

uint32_t mw_ki_cache_snapshot_end(void)
{
    uint32_t n = 0;
    if (!g.open) return 0;
    for (uint32_t i = 0; i < g.count; i++) {
        mw_ki_entry_t* x = E(i);
        if (!(x->bal & KI_B_UNSEEN)) continue;
        x->bal &= (uint8_t)~KI_B_UNSEEN;
        if (!(x->bal & MW_KI_B_AMOUNT) && !(x->flags & MW_KI_F_SPENT) &&
            !(x->bal & (MW_KI_B_SPENT | MW_KI_B_STALE))) {
            x->bal |= MW_KI_B_STALE;
            g.dirty = true;
            n++;
        }
    }
    return n;
}

// A transfer index belongs to one output: an output now listed at `tidx1`
// takes it from any other entry (the online wallet was rescanned, or it is
// another wallet that numbers its transfers differently).
static bool tidx_release(uint32_t tidx1, uint32_t keep)
{
    bool any = false;
    for (uint32_t i = 0; i < g.count; i++) {
        if (i != keep && (*E(i)).tidx1 == tidx1) {
            (*E(i)).tidx1 = 0;
            mw_memzero((*E(i)).sig, 64);
            any = true;
        }
    }
    return any;
}

// RAM only, during a sync: an export that knows the key image of this
// pending input says it is not spent.
#define KI_B_SAID_UNSPENT 0x20

static void said_unspent_clear(void)
{
    for (uint32_t i = 0; i < g.count; i++) (*E(i)).bal &= (uint8_t)~KI_B_SAID_UNSPENT;
}

static void run_reset(void)
{
    said_unspent_clear();
    g.run_cont = false;
    g.run_total = g.run_from = g.run_to = g.run_gidx = 0;
}

// A part that numbers the outputs differently than the cache: it may come
// from another PC than the parts before it. What those said is dropped.
static void run_conflict(uint64_t gidx)
{
    if (!g.sync || !g.run_cont) return;
    said_unspent_clear();
    g.run_cont = false;
    g.sync_gidx = gidx;
}

static void sync_confirm_tx(const mw_pubkey_t* r)
{
    if (!g.sync || mw_ct_is_zero(r->b, 32)) return;
    for (uint32_t k = 0; k < g.sync_ntx; k++)
        if (memcmp(g.sync_tx[k].b, r->b, 32) == 0) { g.sync_ok[k] = 1; return; }
}

static bool sync_tx_confirmed(const mw_pubkey_t* r)
{
    if (!g.sync || mw_ct_is_zero(r->b, 32)) return false;
    for (uint32_t k = 0; k < g.sync_ntx; k++)
        if (memcmp(g.sync_tx[k].b, r->b, 32) == 0) return g.sync_ok[k] != 0;
    return false;
}

mw_err_t mw_ki_cache_put(const mw_ki_entry_t* in)
{
    if (!g.open) return MW_ERR_NOT_SUPPORTED;
    if (!in) return MW_ERR_INVALID_ARG;
    mw_ki_entry_t e = *in;
    const bool in_known = (e.bal & MW_KI_B_IN_KNOWN) != 0;
    e.bal &= MW_KI_B_STORED;
    if (!balance_on()) {
        e.amount = 0; e.bal = 0;
        memset(e.spend_tx.b, 0, 32); e.spend_gidx = 0; e.spend_seq = 0;
    }
    if (g.sync) {
        // What an outputs export shows: how far its PC has scanned, and
        // the outputs of transactions signed here (their key R).
        if (e.gidx > g.sync_gidx) g.sync_gidx = e.gidx;
        sync_confirm_tx(&e.tx_pub);
    }
    for (uint32_t i = 0; i < g.count; i++) {
        mw_ki_entry_t* x = E(i);
        if (memcmp(x->out_pub.b, e.out_pub.b, 32) == 0) {
            x->bal &= (uint8_t)~KI_B_UNSEEN;             // listed by a snapshot
            if (!mw_ct_is_zero(e.tx_pub.b, 32) &&
                (memcmp(x->tx_pub.b, e.tx_pub.b, 32) != 0 || x->gidx != e.gidx)) {
                x->tx_pub = e.tx_pub;
                x->gidx = e.gidx;
                g.dirty = true;
            }
            if (e.tidx1 && (x->tidx1 != e.tidx1 || memcmp(x->sig, e.sig, 64) != 0)) {
                if (x->tidx1 && x->tidx1 != e.tidx1) run_conflict(e.gidx);
                if (x->tidx1 != e.tidx1 && tidx_release(e.tidx1, i)) run_conflict(e.gidx);
                x->tidx1 = e.tidx1;
                memcpy(x->sig, e.sig, 64);
                g.dirty = true;
            }
            if (memcmp(x->image.b, e.image.b, 32) != 0 || x->major != e.major ||
                x->minor != e.minor) {
                x->image = e.image;                  // recomputed: trust the new one
                x->major = e.major;
                x->minor = e.minor;
                g.dirty = true;
            }
            if ((x->flags | e.flags) != x->flags) {
                x->flags |= e.flags;
                g.dirty = true;
            }
            // 0.3.6: "spent" is sticky - whoever saw the output spent was
            // right; "not spent" only means that PC has not seen it yet.
            uint8_t nb = x->bal;
            if (e.bal & MW_KI_B_AMOUNT) {
                if (x->amount != e.amount) { x->amount = e.amount; g.dirty = true; }
                nb = (uint8_t)((nb & ~MW_KI_B_STALE) | MW_KI_B_AMOUNT);
            }
            if (e.bal & MW_KI_B_SPENT) {
                if ((nb & (MW_KI_B_PENDING | MW_KI_B_UNSENT)) &&
                    !mw_ct_is_zero(x->spend_tx.b, 32)) {
                    // Spent in the chain: the transaction signed here went
                    // out, so all of its inputs are spent.
                    sync_confirm_tx(&x->spend_tx);
                    x->flags |= MW_KI_F_SPENT;
                }
                nb = (uint8_t)((nb | MW_KI_B_SPENT) & ~(MW_KI_B_PENDING | MW_KI_B_UNSENT));
            } else if ((e.bal & MW_KI_B_PENDING) && !(nb & MW_KI_B_SPENT)) {
                // An input of a transaction signed here.
                // What an export said before this signing is not about it.
                nb = (uint8_t)((nb | MW_KI_B_PENDING) & ~(MW_KI_B_UNSENT | KI_B_SAID_UNSPENT));
                if (memcmp(x->spend_tx.b, e.spend_tx.b, 32) != 0 ||
                    x->spend_gidx != e.spend_gidx || x->spend_seq != e.spend_seq) {
                    x->spend_tx = e.spend_tx;
                    x->spend_gidx = e.spend_gidx;
                    x->spend_seq = e.spend_seq;
                    g.dirty = true;
                }
            } else if (g.sync && in_known && (e.bal & MW_KI_B_AMOUNT) &&
                       (nb & MW_KI_B_PENDING)) {
                nb |= KI_B_SAID_UNSPENT;                 // RAM only, read by sync_end()
            }
            if ((nb & MW_KI_B_STORED) != (x->bal & MW_KI_B_STORED)) g.dirty = true;
            x->bal = nb;
            return MW_OK;
        }
    }
    if (g.count == 0xFFFFFFFFu || !grow(g.count + 1)) return MW_ERR_MEMORY;
    if (e.tidx1 && tidx_release(e.tidx1, g.count)) run_conflict(e.gidx);
    if (e.bal & MW_KI_B_SPENT) e.bal &= (uint8_t)~(MW_KI_B_PENDING | MW_KI_B_UNSENT);
    *E(g.count) = e;
    g.count++;
    g.dirty = true;
    return MW_OK;
}

// 0.3.89: `offset`, `count`, `total`: the place of this file among the
// transfers of the online wallet. All parts of one export are cut from one
// snapshot, so "not spent" in one part and a newer output in another are
// said about the same moment: the PC that listed `total` transfers had
// scanned as far as the newest of them when it said "not spent".
// Parts belong together only when the number of transfers is the same and
// the part starts inside or right after what the run already covers; any
// other file starts a new run. Nothing is kept over a restart or a close.
static void sync_begin(uint64_t offset, uint64_t count, uint64_t total)
{
    sync_free();
    if (!g.open) return;
    g.run_cont = total != 0 && total == g.run_total && offset > g.run_from &&
                 offset <= g.run_to;
    if (!g.run_cont) {
        run_reset();
        g.run_total = total;
        g.run_from = offset;
    }
    if (offset + count > g.run_to || !total) g.run_to = offset + count;
    uint32_t n = 0;
    for (uint32_t i = 0; i < g.count; i++)
        if (((*E(i)).bal & (MW_KI_B_PENDING | MW_KI_B_UNSENT)) &&
            !mw_ct_is_zero((*E(i)).spend_tx.b, 32)) n++;
    if (n > 512) n = 512;                // more distinct ones: no match by R for the rest
    if (n) {
        g.sync_tx = (mw_pubkey_t*)ki_alloc((size_t)n * sizeof(mw_pubkey_t));
        g.sync_ok = (uint8_t*)ki_alloc(n);
        if (!g.sync_tx || !g.sync_ok) {
            sync_free();
            n = 0;
        } else {
            g.sync_cap = n;
            memset(g.sync_ok, 0, n);
            for (uint32_t i = 0; i < g.count && g.sync_ntx < n; i++) {
                const mw_ki_entry_t* x = E(i);
                if (!(x->bal & (MW_KI_B_PENDING | MW_KI_B_UNSENT)) ||
                    mw_ct_is_zero(x->spend_tx.b, 32)) continue;
                bool dup = false;
                for (uint32_t k = 0; k < g.sync_ntx && !dup; k++)
                    dup = memcmp(g.sync_tx[k].b, x->spend_tx.b, 32) == 0;
                if (!dup) g.sync_tx[g.sync_ntx++] = x->spend_tx;
            }
        }
    }
    g.sync = true;
    g.sync_gidx = g.run_cont ? g.run_gidx : 0;
}

void mw_ki_cache_sync_begin(void) { sync_begin(0, 0, 0); }

void mw_ki_cache_sync_begin_part(uint64_t offset, uint64_t count, uint64_t total)
{
    if (count > total || offset > total - count) { sync_begin(0, 0, 0); return; }
    sync_begin(offset, count, total);
}

void mw_ki_cache_sync_end(mw_ki_sync_t* out)
{
    mw_ki_sync_t r = { 0, 0, 0 };
    if (g.open && g.sync) {
        for (uint32_t i = 0; i < g.count; i++) {
            mw_ki_entry_t* x = E(i);
            const uint8_t was = x->bal;
            if (was & (MW_KI_B_PENDING | MW_KI_B_UNSENT)) {
                if (sync_tx_confirmed(&x->spend_tx)) {
                    x->bal = (uint8_t)((was | MW_KI_B_SPENT) &
                                       ~(MW_KI_B_PENDING | MW_KI_B_UNSENT));
                    x->flags |= MW_KI_F_SPENT;
                    r.confirmed++;
                } else if ((was & MW_KI_B_PENDING) && (was & KI_B_SAID_UNSPENT) &&
                           g.sync_gidx > x->spend_gidx &&
                           g.sync_gidx - x->spend_gidx >= MW_KI_FRESH_OUTPUTS) {
                    // A PC that knows the key image and has scanned past the
                    // signing has not seen it spent: it was not sent.
                    x->bal = (uint8_t)((was & ~MW_KI_B_PENDING) | MW_KI_B_UNSENT);
                    x->flags &= (uint8_t)~MW_KI_F_SPENT;
                    r.unsent++;
                } else if (was & MW_KI_B_PENDING) {
                    r.pending++;
                }
            }
            if (!(x->bal & MW_KI_B_PENDING)) x->bal &= (uint8_t)~KI_B_SAID_UNSPENT;
            if ((x->bal & MW_KI_B_STORED) != (was & MW_KI_B_STORED)) g.dirty = true;
        }
        if (r.confirmed || r.unsent)
            MW_LOGI("kicache", "pending inputs: %u confirmed spent, %u not sent, %u still "
                               "pending (newest output in the export: %llu)",
                    (unsigned)r.confirmed, (unsigned)r.unsent, (unsigned)r.pending,
                    (unsigned long long)g.sync_gidx);
        g.run_gidx = g.sync_gidx;
        if (g.run_to >= g.run_total) run_reset();     // the last part (or the only one)
    }
    sync_free();
    if (out) *out = r;
}

void mw_ki_cache_sync_abort(void)
{
    if (g.open) run_reset();
    sync_free();
}

mw_ki_txs_t mw_ki_cache_tx_state(uint32_t seq)
{
    bool spent = false, unsent = false;
    if (!g.open || seq == 0) return MW_KI_TXS_UNKNOWN;
    for (uint32_t i = 0; i < g.count; i++) {
        const mw_ki_entry_t* x = E(i);
        if (x->spend_seq != seq) continue;
        if (x->bal & MW_KI_B_PENDING) return MW_KI_TXS_PENDING;
        if (x->bal & MW_KI_B_UNSENT) unsent = true;
        else if (x->bal & MW_KI_B_SPENT) spent = true;
    }
    return spent ? MW_KI_TXS_CONFIRMED : unsent ? MW_KI_TXS_UNSENT : MW_KI_TXS_UNKNOWN;
}

void mw_ki_cache_pending(uint64_t* amount, uint32_t* outputs)
{
    uint64_t a = 0;
    uint32_t n = 0;
    if (g.open) {
        for (uint32_t i = 0; i < g.count; i++) {
            const mw_ki_entry_t* x = E(i);
            if (!(x->bal & MW_KI_B_PENDING)) continue;
            if (x->bal & MW_KI_B_AMOUNT) a += x->amount;
            n++;
        }
    }
    if (amount) *amount = a;
    if (outputs) *outputs = n;
}

static uint32_t pending_cancel(uint32_t seq, bool forget_seq)
{
    uint32_t n = 0;
    if (!g.open) return 0;
    for (uint32_t i = 0; i < g.count; i++) {
        mw_ki_entry_t* x = E(i);
        if (!(x->bal & MW_KI_B_PENDING) || x->spend_seq != seq) continue;
        x->bal = (uint8_t)((x->bal & ~MW_KI_B_PENDING) | MW_KI_B_UNSENT);
        x->flags &= (uint8_t)~MW_KI_F_SPENT;
        if (forget_seq) x->spend_seq = 0;
        n++;
    }
    if (n) g.dirty = true;
    return n;
}

uint32_t mw_ki_cache_pending_cancel(uint32_t seq) { return pending_cancel(seq, false); }

// The signed result never left the device (the sink failed or was
// cancelled): its number goes to the next transaction, so it is dropped too.
uint32_t mw_ki_cache_sign_undo(uint32_t seq) { return seq ? pending_cancel(seq, true) : 0; }

uint32_t mw_ki_cache_tx_next_seq(void)
{
    return (g.open && g.tx && g.ntx) ? g.tx[g.ntx - 1].seq + 1u : 1u;
}

uint32_t mw_ki_cache_run_before(uint32_t offset, uint32_t max, uint8_t* out,
                                uint32_t* start)
{
    if (start) *start = offset;
    if (!g.open || offset == 0 || max == 0) return 0;
    // A run can be no longer than the cache: map only the window
    // [offset - w, offset), index -> entry, in one pass.
    uint32_t w = max < offset ? max : offset;
    if (w > g.count) w = g.count;
    if (w == 0) return 0;
    const uint32_t base = offset - w;
    const size_t bytes = (size_t)w * sizeof(uint32_t);
    uint32_t* pos = (uint32_t*)ki_alloc(bytes);
    if (!pos) return 0;
    memset(pos, 0xFF, bytes);
    for (uint32_t i = 0; i < g.count; i++) {
        const uint32_t t = (*E(i)).tidx1;
        if (t > base && t <= offset && !mw_ct_is_zero((*E(i)).sig, 64)) pos[t - 1 - base] = i;
    }
    uint32_t n = 0;
    while (n < w && pos[w - 1 - n] != 0xFFFFFFFFu) n++;
    const uint32_t first = offset - n;
    if (out) {
        for (uint32_t k = 0; k < n; k++) {
            const mw_ki_entry_t* x = E(pos[w - n + k]);
            memcpy(out + (size_t)k * 96, x->image.b, 32);
            memcpy(out + (size_t)k * 96 + 32, x->sig, 64);
        }
    }
    ki_free(pos, bytes);
    if (start) *start = first;
    return n;
}

mw_err_t mw_ki_cache_balance(uint64_t* total, uint32_t* outputs, uint32_t* unknown)
{
    uint64_t t = 0;
    uint32_t n = 0, u = 0;
    if (!g.open) return MW_ERR_NOT_SUPPORTED;
    for (uint32_t i = 0; i < g.count; i++) {
        const mw_ki_entry_t* x = E(i);
        if (!(x->bal & MW_KI_B_AMOUNT)) {
            if (!(x->flags & MW_KI_F_SPENT) &&
                !(x->bal & (MW_KI_B_SPENT | MW_KI_B_STALE | MW_KI_B_PENDING))) u++;
            continue;
        }
        if (x->bal & (MW_KI_B_SPENT | MW_KI_B_PENDING)) continue;   // pending: shown apart
        t += x->amount;
        n++;
    }
    if (total) *total = t;
    if (outputs) *outputs = n;
    if (unknown) *unknown = u;
    return MW_OK;
}

uint32_t mw_ki_cache_tx_count(void) { return g.open ? g.ntx : 0; }

bool mw_ki_cache_get(uint32_t i, mw_ki_entry_t* out)
{
    if (!g.open || !out || i >= g.count) return false;
    *out = (*E(i));
    out->bal &= MW_KI_B_STORED;
    return true;
}

bool mw_ki_cache_tx_get(uint32_t i, mw_ki_tx_t* out)
{
    if (!g.open || !out || i >= g.ntx) return false;
    *out = g.tx[i];
    return true;
}

mw_err_t mw_ki_cache_tx_add(const mw_ki_tx_t* t)
{
    if (!t) return MW_ERR_INVALID_ARG;
    if (!g.open) return MW_ERR_NOT_SUPPORTED;
    if (!balance_on()) return MW_OK;
    if (!tx_alloc()) return MW_ERR_MEMORY;
    if (g.ntx == MW_KI_TX_MAX) {
        memmove(g.tx, g.tx + 1, sizeof(mw_ki_tx_t) * (MW_KI_TX_MAX - 1));
        g.ntx--;
    }
    mw_ki_tx_t* n = &g.tx[g.ntx];
    *n = *t;
    n->seq = g.ntx ? g.tx[g.ntx - 1].seq + 1u : 1u;
    n->addr[MW_KI_TX_ADDR] = 0;
    g.ntx++;
    g.dirty = true;
    return MW_OK;
}

mw_err_t mw_ki_cache_balance_forget_all(void)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    size_t len = 0;
    skip_t none = { 0, 0, false };
    if (g.open) {
        for (uint32_t i = 0; i < g.count; i++) {
            (*E(i)).amount = 0; (*E(i)).bal = 0;
            memset((*E(i)).spend_tx.b, 0, 32); (*E(i)).spend_gidx = 0; (*E(i)).spend_seq = 0;
        }
        if (g.tx) mw_memzero(g.tx, sizeof(mw_ki_tx_t) * MW_KI_TX_MAX);
        g.ntx = 0;
    }
    mw_ki_store_file_name(name, sizeof name);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    if (mw_fstore_size(name, &len) != MW_OK) return MW_OK;
    // The open cache is written by its own save(); the file loses every
    // amount and list here, the open wallet's included.
    return store_update_x(none, false, true);
}

void mw_ki_cache_mark_spent(const mw_keyimage_t* image)
{
    if (!g.open || !image) return;
    for (uint32_t i = 0; i < g.count; i++) {
        if (memcmp((*E(i)).image.b, image->b, 32) == 0 &&
            !((*E(i)).flags & MW_KI_F_SPENT)) {
            (*E(i)).flags |= MW_KI_F_SPENT;
            g.dirty = true;
        }
    }
}

bool mw_ki_cache_dirty(void) { return g.open && g.dirty; }
bool mw_ki_cache_ram_only(void) { return g.open && g.ram_only; }

mw_err_t mw_ki_cache_ram_reason(void) { return g.open && g.ram_only ? g.ram_reason : MW_OK; }

bool mw_ki_cache_load_failed(void) { return g.open && g.keep_file; }

bool mw_ki_cache_ram_notice_take(void)
{
    const bool n = g.open && g.ram_notice;
    g.ram_notice = false;
    return n;
}

mw_err_t mw_ki_cache_save(void)
{
    if (!g.open) return MW_ERR_NOT_SUPPORTED;
    if (!g.dirty) return MW_OK;
    g_io_line = 0;
    skip_t mine = { g.wallet_id, g.variant, true };
    // 2026-11: a container that could not be read at the open is never
    // overwritten (its entries are not in RAM).
    mw_err_t e = g.keep_file ? (g.ram_reason != MW_OK ? g.ram_reason : MW_ERR_IO)
                             : store_update(mine, true);
    if (e == MW_ERR_IO && !g.keep_file && mw_aes_gcm_hw_drop()) {
        // 0.3.76: the old container is untouched until a save went right, so
        // the save is simply done again, without the AES peripheral.
        MW_LOGE("kicache", "save failed at line %d: again with software AES", g_io_line);
        g_io_line = 0;
        e = store_update(mine, true);
    }
    if (e == MW_OK) {
        g.dirty = false;
        g.rolled_back = false;
        g.ram_only = false;
        g.ram_reason = MW_OK;
        g.ram_notice = false;
    } else {
        // 2026-11: the fallback, whatever went wrong (full, no RAM, a write
        // or read fault): everything stays in RAM for this session.
        enter_ram_only(e);
    }
    return e;
}

mw_err_t mw_ki_cache_erase_wallet(uint32_t wallet_id)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    size_t len = 0;
    skip_t both = { wallet_id, 0xFF, true };
    if (g.open && g.wallet_id == wallet_id) mw_ki_cache_close();
    mw_ki_store_file_name(name, sizeof name);
    if (!name[0]) return MW_ERR_NOT_SUPPORTED;
    if (mw_fstore_size(name, &len) != MW_OK) return MW_OK;
    return store_update(both, false);           // only drop, never add here
}

// ---------------------------------------------------------------------------
// Older formats
// ---------------------------------------------------------------------------
static void old_seal_label(uint32_t id, uint8_t variant, char* out, size_t cap)
{
    snprintf(out, cap, "mw.ki.v1.%08lx.%u", (unsigned long)id, (unsigned)variant);
}

// v9.1 name: "k" + 24 hex of HMAC(user key, "mw.ki.file" || id || variant).
static void v1_file_name(uint32_t id, uint8_t variant, char* out, size_t cap)
{
    static const char hx[] = "0123456789abcdef";
    uint8_t d[5] = { (uint8_t)id, (uint8_t)(id >> 8), (uint8_t)(id >> 16),
                     (uint8_t)(id >> 24), variant };
    uint8_t mac[32];
    out[0] = '\0';
    if (cap < 26 || mw_secure_user_mac("mw.ki.file", d, sizeof d, mac) != MW_OK) return;
    out[0] = 'k';
    for (int i = 0; i < 12; i++) {
        out[1 + 2 * i] = hx[mac[i] >> 4];
        out[2 + 2 * i] = hx[mac[i] & 15];
    }
    out[25] = '\0';
    mw_memzero(mac, sizeof mac);
}

static void legacy_file_name(uint32_t id, uint8_t variant, char* out, size_t cap)
{
    snprintf(out, cap, "ki_%08lx_%u.bin", (unsigned long)id, (unsigned)variant);
}

// Reads one per-wallet record into the (closed) cache state g.
//   MW_OK          it opened
//   MW_ERR_DECRYPT it does not open (dropped)
//   other          a fault: kept for a retry
static mw_err_t old_read(const char* name, uint32_t id, uint8_t variant)
{
    char label[40];
    size_t size = 0, got = 0;
    if (mw_fstore_size(name, &size) != MW_OK) return ki_io(__LINE__);
    if (size < KS_SEAL_HDR + KI_HDR) return MW_ERR_DECRYPT;
    uint8_t* file = (uint8_t*)ki_alloc(size);
    uint8_t* plain = (uint8_t*)ki_alloc(size);
    mw_err_t ok = MW_ERR_DECRYPT;
    if (!file || !plain) ok = MW_ERR_MEMORY;
    else if (mw_fstore_read(name, file, size, &got) != MW_OK || got != size) ok = ki_io(__LINE__);
    else {
        const size_t ct = size - KS_SEAL_HDR;
        old_seal_label(id, variant, label, sizeof label);
        if (mw_unseal(label, file + KS_SEAL_HDR, ct, file, file + 16, plain, ct) == MW_OK &&
            memcmp(plain, KI_MAGIC, 4) == 0 && plain[4] == KI_VERSION) {
            const uint32_t n = get_u32(plain + 40);
            if (n <= (ct - KI_HDR) / KI_ENTRY && KI_HDR + (size_t)n * KI_ENTRY == ct) {
                if (!grow(n ? n : 1)) {
                    ok = MW_ERR_MEMORY;
                } else {
                    memcpy(g.account, plain + 8, 32);
                    const uint8_t* p = plain + KI_HDR;
                    for (uint32_t i = 0; i < n; i++, p += KI_ENTRY) get_entry(p, E(i));
                    g.count = n;
                    ok = MW_OK;
                }
            }
        }
    }
    ki_free(file, size);
    ki_free(plain, size);
    return ok;
}

void mw_ki_cache_import_old(uint32_t wallet_id)
{
    for (uint8_t v = 0; v < 2; v++) {
        char names[2][MW_FSTORE_NAME_MAX + 1];
        legacy_file_name(wallet_id, v, names[0], sizeof names[0]);
        v1_file_name(wallet_id, v, names[1], sizeof names[1]);
        for (int k = 0; k < 2; k++) {
            size_t len = 0;
            if (!names[k][0] || mw_fstore_size(names[k], &len) != MW_OK) continue;
            mw_ki_cache_close();
            const mw_err_t r = old_read(names[k], wallet_id, v);
            if (r != MW_OK && r != MW_ERR_DECRYPT) {      // a fault: retried later
                mw_ki_cache_close();
                continue;
            }
            if (r == MW_OK && g.count) {
                g.open = true;
                g.wallet_id = wallet_id;
                g.variant = v;
                g.dirty = true;
                skip_t mine = { wallet_id, v, true };
                if (store_update(mine, true) != MW_OK) {
                    MW_LOGE("kicache", "old key image cache of wallet %lu not imported",
                            (unsigned long)wallet_id);
                    mw_ki_cache_close();
                    continue;                     // the old file stays for a retry
                }
            }
            mw_ki_cache_close();
            (void)mw_fstore_remove(names[k]);
        }
        char gk[16];
        snprintf(gk, sizeof gk, "kig%08lx%u", (unsigned long)wallet_id, (unsigned)v);
        (void)mw_store_blob_erase(gk);
    }
}

bool mw_ki_cache_old_left(uint32_t wallet_id)
{
    for (uint8_t v = 0; v < 2; v++) {
        char name[MW_FSTORE_NAME_MAX + 1];
        size_t len = 0;
        v1_file_name(wallet_id, v, name, sizeof name);
        if (name[0] && mw_fstore_size(name, &len) == MW_OK) return true;
        legacy_file_name(wallet_id, v, name, sizeof name);
        if (mw_fstore_size(name, &len) == MW_OK) return true;
    }
    return false;
}

void mw_ki_cache_drop_old(uint32_t wallet_id)
{
    for (uint8_t v = 0; v < 2; v++) {
        char name[MW_FSTORE_NAME_MAX + 1];
        size_t len = 0;
        v1_file_name(wallet_id, v, name, sizeof name);
        if (name[0] && mw_fstore_size(name, &len) == MW_OK) (void)mw_fstore_remove(name);
        legacy_file_name(wallet_id, v, name, sizeof name);
        if (mw_fstore_size(name, &len) == MW_OK) (void)mw_fstore_remove(name);
    }
}

#ifdef MW_HOST_BUILD
// Host tests: writes the account's container in version 1 (before 0.3) with
// one section of `n` entries.
mw_err_t mw_host_ki_write_v1_container(uint32_t id, uint8_t variant,
                                       const mw_account_keys_t* keys,
                                       const mw_ki_entry_t* e, uint32_t n);
mw_err_t mw_host_ki_write_v1_container(uint32_t id, uint8_t variant,
                                       const mw_account_keys_t* keys,
                                       const mw_ki_entry_t* e, uint32_t n)
{
    char name[MW_FSTORE_NAME_MAX + 1];
    const size_t payload = KS_SEC_HDR + (size_t)n * KI_ENTRY;
    const size_t size = file_size_for(payload);
    const size_t pl = size - KS_SEAL_HDR;
    uint8_t* plain = (uint8_t*)ki_alloc(pl);
    uint8_t* file = (uint8_t*)ki_alloc(size);
    if (!plain || !file) return MW_ERR_MEMORY;
    memset(plain, 0, pl);
    memcpy(plain, KS_MAGIC, 4);
    plain[4] = 1;
    const uint32_t gen = mw_wallet_store_ki_gen() + 1u;
    put_u32(plain + 8, gen);
    put_u32(plain + 12, (uint32_t)payload);
    put_u32(plain + 16, 1);
    uint8_t* p = plain + KS_HDR;
    put_u32(p, id);
    p[4] = variant;
    account_hash(keys, p + 8);
    put_u32(p + 40, n);
    for (uint32_t i = 0; i < n; i++) put_entry(p + KS_SEC_HDR + i * KI_ENTRY, &e[i]);
    mw_ki_store_file_name(name, sizeof name);
    mw_err_t r = mw_seal(KS_LABEL, plain, pl, file, file + 16, file + KS_SEAL_HDR, pl);
    if (r == MW_OK) r = mw_fstore_write(name, file, size);
    if (r == MW_OK) r = mw_wallet_store_ki_gen_set(gen);
    ki_free(plain, pl);
    ki_free(file, size);
    return r;
}

// Host tests: writes a per-wallet record the way older firmware did - the
// v9.1 name, or with `legacy` the name used before v9.
mw_err_t mw_host_ki_write_old(uint32_t id, uint8_t variant, const mw_account_keys_t* keys,
                              const mw_ki_entry_t* e, uint32_t n, bool legacy);
mw_err_t mw_host_ki_write_old(uint32_t id, uint8_t variant, const mw_account_keys_t* keys,
                              const mw_ki_entry_t* e, uint32_t n, bool legacy)
{
    char name[MW_FSTORE_NAME_MAX + 1], label[40];
    const size_t pt = KI_HDR + (size_t)n * KI_ENTRY;
    uint8_t* plain = (uint8_t*)ki_alloc(pt);
    uint8_t* file = (uint8_t*)ki_alloc(KS_SEAL_HDR + pt);
    if (!plain || !file) return MW_ERR_MEMORY;
    memset(plain, 0, pt);
    memcpy(plain, KI_MAGIC, 4);
    plain[4] = KI_VERSION;
    plain[5] = 1;
    account_hash(keys, plain + 8);
    put_u32(plain + 40, n);
    for (uint32_t i = 0; i < n; i++) put_entry(plain + KI_HDR + i * KI_ENTRY, &e[i]);
    old_seal_label(id, variant, label, sizeof label);
    mw_err_t r = mw_seal(label, plain, pt, file, file + 16, file + KS_SEAL_HDR, pt);
    if (legacy) legacy_file_name(id, variant, name, sizeof name);
    else        v1_file_name(id, variant, name, sizeof name);
    if (r == MW_OK) r = mw_fstore_write(name, file, KS_SEAL_HDR + pt);
    ki_free(plain, pt);
    ki_free(file, KS_SEAL_HDR + pt);
    return r;
}
#endif
