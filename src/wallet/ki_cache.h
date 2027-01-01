// Key image cache (task 3, algorithm step 9).
//
// The device remembers, per wallet and per passphrase variant, the key images
// it has handed to the online wallet: every output of a key image export and
// the change outputs of every transaction it signed. When an unsigned
// transaction arrives, each input's key image is looked up here:
//
//   * unknown          the online wallet selected an output whose key image
//                      was never synchronised - it cannot know whether that
//                      output is spent, so the user is told to run "export
//                      outputs / import key images" first. The transaction
//                      is refused.
//   * spent by device  the output was already an input of a transaction this
//                      device signed; the user is warned (the earlier
//                      transaction may never have been broadcast).
//
// The cache also remembers each output's subaddress index, which is how the
// signer finds the key of an input received on a subaddress.
//
// Storage (v9.2): one sealed container per account ("c<24 hex>" next to its
// directory "u<24 hex>"), AES-256-GCM under the account's key (mw_seal) -
// key images link outputs to the wallet, which is private information. It is
// 64 KiB at least and grows in 64 KiB steps: the number of key images is not
// limited (only by flash and RAM). See ki_cache.c.
#ifndef MW_KI_CACHE_H
#define MW_KI_CACHE_H

#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

// Size step (and minimum) of an account's container file.
#define MW_KI_STORE_STEP  (64u * 1024u)
// Free space a growing container leaves on the storage partition, so that
// every account's directory and container can still be rewritten.
// 2026-11: layout 4ab (448 KB storage, two accounts) keeps 128 KB: still more
// than one 64 KB container and a directory being rewritten.
#ifndef MW_KI_STORE_RESERVE
#if defined(MW_FLASH_MB) && MW_FLASH_MB == 4 && defined(MW_FLASH_AB) && MW_FLASH_AB
#define MW_KI_STORE_RESERVE (128u * 1024u)
#else
#define MW_KI_STORE_RESERVE (192u * 1024u)
#endif
#endif

// 2026-11: on top of the largest container of ANOTHER account: room for
// rewriting a directory and the file system's own blocks. The free space is
// shared, so one account may grow far beyond the others (asymmetric), but
// never so far that another account's container could not be rewritten:
// the reserve kept is max(MW_KI_STORE_RESERVE, largest other + this).
#ifndef MW_KI_DIR_MARGIN
#define MW_KI_DIR_MARGIN  (32u * 1024u)
#endif
// 2026-11: "storage nearly full" once fewer key images than this still fit
// (~70 KB; on 4ab, ~1000 key images in all, that is about 70 % used).
#ifndef MW_KI_LOW_LEFT
#define MW_KI_LOW_LEFT    300u
#endif
// 2026-11: RAM the key images never take (signing, the screen, the link):
// the room estimate counts the free RAM above it.
#ifndef MW_KI_RAM_MARGIN
#define MW_KI_RAM_MARGIN  (512u * 1024u)
#endif
// RAM of one key image while the wallet is open (sizeof(mw_ki_entry_t)).
#define MW_KI_RAM_ENTRY   256u

#define MW_KI_F_EXPORTED  0x01   // produced by a key image export
#define MW_KI_F_SPENT     0x02   // an input of a transaction this device signed
#define MW_KI_F_CHANGE    0x04   // change of a transaction this device signed
#define MW_KI_F_PRE_RCT   0x08   // 0.3.74: from before RingCT, its global index
                                 // counts another list and says nothing here

// v0.3, the balance estimate (off with MW_ACC_OPT_NO_BALANCE):
#define MW_KI_B_AMOUNT    0x01   // `amount` is known
#define MW_KI_B_SPENT     0x02   // spent: by the last outputs export, or by a
                                 // transaction this device signed since
#define MW_KI_B_STALE     0x04   // 0.3.5: amount unknown and absent from a full
                                 // outputs export - not the online wallet's;
                                 // left out of the balance (cleared by any
                                 // later record with an amount)
// 0.3.6, several PCs (watch-only wallets of one address): an output stays
// spent once anyone has seen it spent - an outputs export saying "not spent"
// no longer clears MW_KI_B_SPENT (a PC that lags behind says so too). What
// this device signs is PENDING until an outputs export settles it:
//   * confirmed (-> MW_KI_B_SPENT): the export lists an output of that
//     transaction (its key R: the change, a payment to self) or says the
//     input is spent;
//   * not sent (-> MW_KI_B_UNSENT, back in the balance): the export knows
//     the input's key image, says it is not spent, AND lists an output at
//     least MW_KI_FRESH_OUTPUTS global indices newer than the newest ring
//     member of the transaction - proof that this PC has scanned the chain
//     past the signing. Otherwise it stays pending (or the user cancels it).
// A later confirmation still wins over "not sent".
#define MW_KI_B_PENDING   0x08   // input of a transaction signed here, not settled
#define MW_KI_B_UNSENT    0x10   // that transaction was found not sent (or cancelled)
// Input only, to mw_ki_cache_put() during a sync: the online wallet knows
// this output's key image (m_key_image_known), so its "not spent" counts.
#define MW_KI_B_IN_KNOWN  0x40
// Bits mw_ki_cache_put() keeps / the container stores.
#define MW_KI_B_STORED    0x1F

// Outputs between the newest ring member of a signed transaction and an
// output that proves the PC has scanned past it: ~1-2 hours of blocks.
#define MW_KI_FRESH_OUTPUTS 5000u

typedef struct {
    mw_pubkey_t   out_pub;       // the output's one-time public key
    mw_keyimage_t image;
    uint32_t      major, minor;  // subaddress of the output
    uint8_t       flags;
    // v0.3. Merged by put(): an entry with MW_KI_B_AMOUNT replaces amount and
    // bal (an outputs export, the change of a signed transaction); one
    // without only adds MW_KI_B_SPENT (an input of a signed transaction).
    uint64_t      amount;        // piconero
    uint8_t       bal;           // MW_KI_B_*
    // 0.3.5, from the outputs export: the transaction the output came in
    // (its public key R; all zero = not known, e.g. change of a transaction
    // signed here before it was exported) and the output's global index,
    // which grows with the block height. Kept when a later record lacks them.
    mw_pubkey_t   tx_pub;
    uint64_t      gidx;
    // 0.3.5, for "all saved key images": the output's index in the online
    // wallet's transfers PLUS ONE (0 = not known) and the key image's
    // signature (c || r) as the key image file carries it. Set by every
    // outputs export; a later output at the same index takes it over.
    uint32_t      tidx1;
    uint8_t       sig[64];
    // 0.3.6, an input of a transaction signed here: that transaction's key
    // R, the global index of the newest member of its rings, and its number
    // in the list of signed transactions (0 = not known).
    mw_pubkey_t   spend_tx;
    uint64_t      spend_gidx;
    uint32_t      spend_seq;
} mw_ki_entry_t;

// A transaction this device signed (v0.3), for the list next to the balance.
// The device has no clock: `seq` numbers them per wallet.
#define MW_KI_TX_MAX      200    // per wallet and variant; the oldest go first
#define MW_KI_TX_ADDR     16     // the start of the first recipient's address
typedef struct {
    uint32_t seq;
    uint64_t sent;               // to recipients that are not this wallet
    uint64_t fee;
    uint64_t change;
    uint8_t  n_recipients;
    uint8_t  own_only;           // every recipient was this wallet
    char     addr[MW_KI_TX_ADDR + 1];
} mw_ki_tx_t;

// Loads (or starts empty) the cache of wallet `wallet_id`, passphrase
// variant `variant` (0 = no passphrase, 1 = with). `keys` binds the file to
// the account: a file whose account hash differs is ignored and replaced.
mw_err_t mw_ki_cache_open(uint32_t wallet_id, uint8_t variant,
                          const mw_account_keys_t* keys);
// Wipes the RAM copy (does not save).
void     mw_ki_cache_close(void);
bool     mw_ki_cache_is_open(void);

// 0.3.74, the wallet's first payment: the lowest global index of the known
// outputs (it grows with the blocks). *pre_rct: some are from before RingCT,
// so the index means nothing. *whole: the first transfer of the online wallet
// is among them, i.e. nothing it found earlier is missing here (Feather
// leaves out outputs whose key images it has unless "Export all outputs" is
// ticked). false when no output with an index is known.
bool     mw_ki_cache_first_output(uint64_t* gidx, bool* pre_rct, bool* whole);
// The creation block learned from it, in thousands of blocks, kept in this
// container because it is per passphrase variant: the directory record of a
// wallet must not tell that a passphrase wallet exists. 0 = none.
// 0.3.75: a block set in the wallet menu is kept here too (TYPED), so each of
// the two wallets of a record has its own; the record keeps the block of the
// creation or the restore, where both start.
#define MW_KI_BIRTH_UNIT 1000u
#define MW_KI_BIRTH_KEEP 0xFFFFu  // the user refused the learned block: the record
                                  // stays in force and is not asked about again
#define MW_KI_BIRTH_TYPED 0x8000u // the user set it; thousands 0: "not known"
#define MW_KI_BIRTH_ASKED 0x4000u // with TYPED: a move was refused, not asked again
#define MW_KI_BIRTH_MASK  0x3FFFu
uint16_t mw_ki_cache_birth(void);
void     mw_ki_cache_set_birth(uint16_t thousands);
uint32_t mw_ki_cache_count(void);
// 0.3.82: forgets the key images of the open wallet (this passphrase variant
// only) and the creation block learned from them; a block the user set and
// the list of signed transactions stay. RAM only until save().
void     mw_ki_cache_clear(void);
// True when the file found on open was an older copy than the one last
// saved (rollback); the cache was started empty instead.
bool     mw_ki_cache_rolled_back(void);

const mw_ki_entry_t* mw_ki_cache_find_pub(const mw_pubkey_t* out_pub);
const mw_ki_entry_t* mw_ki_cache_find_image(const mw_keyimage_t* image);

// Own subaddress indices the cache knows, for the destination check
// (mw_tx_check_destinations): up to `cap` distinct (major, minor) other than
// (0,0) - indices that the check's own search window would not reach first
// (accounts other than `acct` and 0, non-zero minors) - plus the highest
// account and the highest minor of account `acct` and of account 0. Returns
// the number written; all zero when the cache is closed.
uint32_t mw_ki_cache_known_indices(uint32_t acct, uint32_t* majors, uint32_t* minors,
                                   uint32_t cap, uint32_t* max_major,
                                   uint32_t* max_minor_acct, uint32_t* max_minor_main);

// Inserts or updates by out_pub; flags are OR-ed into an existing entry.
// No limit on the count; MW_ERR_MEMORY only when RAM runs out (saving may
// still fail with MW_ERR_TOO_MANY when the storage partition is full) (nothing is
// evicted: a silently forgotten key image would make a spent output look
// unknown).
mw_err_t mw_ki_cache_put(const mw_ki_entry_t* e);
// Sets MW_KI_F_SPENT on the entry with this key image (no-op if absent).
void     mw_ki_cache_mark_spent(const mw_keyimage_t* image);
mw_err_t mw_ki_cache_save(void);
// 0.3.48: progress of the container writes (a save, an erase, a re-key):
// done / total plaintext bytes, after every 4 KiB. NULL: none.
typedef void (*mw_ki_progress_fn)(uint32_t done, uint32_t total, void* user);
void mw_ki_cache_set_progress(mw_ki_progress_fn fn, void* user);
// Whether the open cache has changes save() would write.
bool     mw_ki_cache_dirty(void);

// The balance estimate of the open cache: the sum of the outputs with a
// known amount that are not spent. *outputs: how many those are; *unknown:
// outputs whose amount is not known (synchronised before 0.3, or with the
// estimate off). MW_ERR_NOT_SUPPORTED when the cache is closed.
mw_err_t mw_ki_cache_balance(uint64_t* total, uint32_t* outputs, uint32_t* unknown);
// 0.3.5: "all saved key images". Writes the key image records (image(32) ||
// c(32) || r(32), the key image file's layout) of the online wallet's
// transfers start..offset-1 from the cache: the longest run of consecutive
// indices that ends at offset-1, at most `max` records. *start gets its first
// index (= offset when there is none). Returns the number written; `out`
// needs 96 bytes each (NULL: count only).
uint32_t mw_ki_cache_run_before(uint32_t offset, uint32_t max, uint8_t* out,
                                uint32_t* start);

// 0.3.5: an outputs export from the hot wallet's first transfer (offset 0)
// lists every output it has. begin() before its records are put, end()
// after: entries it did not list and whose amount is unknown are marked
// MW_KI_B_STALE. Returns how many were marked.
void     mw_ki_cache_snapshot_begin(void);
uint32_t mw_ki_cache_snapshot_end(void);

// Entry i of the open cache (0 .. mw_ki_cache_count()-1), in the order they
// were added. false when out of range or closed.
bool     mw_ki_cache_get(uint32_t i, mw_ki_entry_t* out);

// The signed transactions of the open cache, newest last.
uint32_t mw_ki_cache_tx_count(void);
bool     mw_ki_cache_tx_get(uint32_t i, mw_ki_tx_t* out);
// Records one (no-op with the estimate off or the cache closed).
mw_err_t mw_ki_cache_tx_add(const mw_ki_tx_t* t);
// The number the next mw_ki_cache_tx_add() will give (1 when closed).
uint32_t mw_ki_cache_tx_next_seq(void);

// 0.3.6: the state of signed transaction `seq`, from its inputs.
typedef enum {
    MW_KI_TXS_UNKNOWN = 0,       // no input carries its number (older firmware)
    MW_KI_TXS_PENDING,           // signed, not settled by an outputs export yet
    MW_KI_TXS_CONFIRMED,         // the PC has seen it in the chain
    MW_KI_TXS_UNSENT             // not sent (export) or cancelled by the user
} mw_ki_txs_t;
mw_ki_txs_t mw_ki_cache_tx_state(uint32_t seq);
// Sum and count of the pending outputs (inputs of unsettled transactions).
void     mw_ki_cache_pending(uint64_t* amount, uint32_t* outputs);
// The user says transaction `seq` was not sent (seq 0: the pending inputs
// without a number - signed by older firmware): its pending inputs go back
// into the balance. Returns how many.
uint32_t mw_ki_cache_pending_cancel(uint32_t seq);
// The signed result of transaction `seq` never left the device (sending it
// failed or was cancelled): like a cancel, and the number is forgotten
// because the next signed transaction gets it.
uint32_t mw_ki_cache_sign_undo(uint32_t seq);

// 0.3.6: an outputs export is being put. begin() before its records, end()
// after: settles the pending transactions (see MW_KI_B_PENDING).
typedef struct {
    uint32_t confirmed;          // pending inputs now confirmed spent
    uint32_t unsent;             // pending inputs back in the balance
    uint32_t pending;            // still pending
} mw_ki_sync_t;
void     mw_ki_cache_sync_begin(void);
// 0.3.89: the same for a file that is one part of a larger export (its
// offset, count and total): a payment whose input and a later output come in
// different parts is settled too.
void     mw_ki_cache_sync_begin_part(uint64_t offset, uint64_t count, uint64_t total);
void     mw_ki_cache_sync_end(mw_ki_sync_t* out);
// The export turned out bad: nothing is settled.
void     mw_ki_cache_sync_abort(void);
// The estimate switched off: every amount and every transaction list of the
// account is dropped from the container (and from the open cache).
mw_err_t mw_ki_cache_balance_forget_all(void);

// Removes both variants of a wallet (wallet deletion).
mw_err_t mw_ki_cache_erase_wallet(uint32_t wallet_id);

// ---- the account's container ------------------------------------------------
// Its name under the installed key ("" without a key); `cap` >= 26.
void     mw_ki_store_file_name(char* out, size_t cap);
// Creates an empty container when the account has none (new account);
// _gen with the generation to write (no access to the loaded directory).
mw_err_t mw_ki_store_create(void);
mw_err_t mw_ki_store_create_gen(uint32_t gen);
// Removes the container (account deletion).
mw_err_t mw_ki_store_remove(void);
// Password change: moves the container from `old_key` (name and seal) to
// `new_key`. Idempotent. One that cannot be moved is dropped - the caches
// are rebuilt by the next key image export - so a password change never
// fails because of it; MW_ERR_MEMORY / MW_ERR_IO: nothing was dropped, try
// again (the change stays pending). Leaves `new_key` installed.
mw_err_t mw_ki_store_move(const uint8_t old_key[32], const uint8_t new_key[32]);
// Size of the container file (0: none).
size_t   mw_ki_store_size(void);
// 2026-11-29: the free space the storage keeps for rewriting the containers
// and directories there are (max(MW_KI_STORE_RESERVE, largest container +
// MW_KI_DIR_MARGIN)); a new slot is made only with this left over.
size_t   mw_ki_store_reserve(void);

// 2026-11: room for key images in the account's container, with the open
// cache as the next save would write it.
// 2026-11: RAM as well - every key image takes 256 bytes in RAM while the
// wallet is open; `more` is the smaller of the two counts.
typedef struct {
    size_t   container;   // size of the file now (0: none)
    size_t   need;        // bytes the next save writes (before the 64 KiB steps)
    size_t   limit;       // largest size the container may have now
    size_t   reserve;     // free space kept for the other accounts
    size_t   ram_free;    // free RAM for the key images (after MW_KI_RAM_MARGIN)
    uint32_t more_flash;  // key images that still fit in the storage
    uint32_t more_ram;    // ... in RAM
    uint32_t more;        // the smaller of the two (estimate)
    bool     full;        // the next save cannot be written (MW_ERR_TOO_MANY)
    bool     low;         // more < MW_KI_LOW_LEFT
    bool     by_ram;      // RAM is the tighter limit
    // 2026-11-28 (the "Free space" page):
    size_t   store_free;  // free bytes of the whole storage (mw_fstore_free_bytes)
    uint32_t stored;      // key images of the account (all its wallets; the
                          // open one as RAM holds it)
    uint32_t stored_open; // ... of the wallet open now (0: none open)
    bool     opened;      // the container opened (counts are known)
} mw_ki_room_t;
mw_err_t mw_ki_store_room(mw_ki_room_t* out);
// 2026-11, the fallback ("emergency mode"): the last save of the open cache
// failed - for ANY reason: the storage is full, no RAM for the buffers, a
// write or read fault - or the container could not be read when the wallet
// opened (it is then never overwritten in this session, so nothing in it is
// lost). The cache keeps working in RAM (lookups, signing), but what was
// added since the last good save is gone when the wallet closes, the device
// locks or the power goes: the next session needs the outputs export
// again. Cleared by a save that succeeds.
bool     mw_ki_cache_ram_only(void);
// The error that put the cache in that mode (MW_OK: not in it).
mw_err_t mw_ki_cache_ram_reason(void);
// 0.3.39: source line of the first flash fault of the last save or open (0 = none).
int      mw_ki_cache_fault_line(void);
// True once after every failed save (and after an open that could not read
// the container): the UI must tell the user every time (2026-11: "always
// notify").
bool     mw_ki_cache_ram_notice_take(void);
// The mode came from the open: the saved key images are NOT in RAM (the
// container could not be read) and this session leaves the file as it is.
bool     mw_ki_cache_load_failed(void);
#ifdef MW_HOST_BUILD
// Host tests: a RAM budget for the key image cache (its entries, buffers
// and containers), SIZE_MAX: none.
void     mw_host_ki_ram(size_t bytes);
#endif

// Imports the per-wallet cache files of older firmware for `wallet_id` into
// the container and removes them (and their NVS generations).
void     mw_ki_cache_import_old(uint32_t wallet_id);
// Whether such files of `wallet_id` are still there (an import failed).
bool     mw_ki_cache_old_left(uint32_t wallet_id);
// Removes those files under the installed key without importing them.
void     mw_ki_cache_drop_old(uint32_t wallet_id);

#ifdef __cplusplus
}
#endif
#endif
