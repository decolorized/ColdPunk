// Larger persistent records that do not fit NVS (the 20 KiB NVS partition
// holds the wallet directory, the settings and the password record).
//
// Device: LittleFS on the "storage" data partition (partitions.csv); a FAT
//         partition of firmware before 0.3 until mw_fstore_migrate().
//         Host: one file per name in the host store directory.
//
// Callers store ONLY sealed data here (mw_seal, secure_storage.h): the
// partition is not covered by the NVS encryption and a flash dump reads it.
#ifndef MW_FILE_STORE_H
#define MW_FILE_STORE_H

#include "../monero/monero_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MW_FSTORE_NAME_MAX 32

mw_err_t mw_fstore_init(void);          // mounts (formats on first use)
bool     mw_fstore_ready(void);
// 0.3.39: source line and errno of the last MW_ERR_IO (0 = none), for
// diagnostics shown with "flash error" messages.
void     mw_fstore_last_error(int* line, int* err);
// Replaces the file atomically: written to a temporary name, then renamed.
mw_err_t mw_fstore_write(const char* name, const uint8_t* data, size_t len);
// 2026-11: a file written and read in parts (the key image container, up
// to megabytes, is never held in RAM whole). Writing goes to the temporary
// name; mw_fstore_wcommit() first rewrites the first `head_len` bytes with
// `head` (a header known only at the end; 0 / NULL: none), then replaces
// the file atomically as mw_fstore_write() does. mw_fstore_wabort() removes
// the temporary file. Both free `w`, also when they fail.
typedef struct mw_fstore_wr mw_fstore_wr_t;
mw_err_t mw_fstore_wopen(const char* name, mw_fstore_wr_t** out);
mw_err_t mw_fstore_wput(mw_fstore_wr_t* w, const uint8_t* data, size_t len);
mw_err_t mw_fstore_wcommit(mw_fstore_wr_t* w, const uint8_t* head, size_t head_len);
void     mw_fstore_wabort(mw_fstore_wr_t* w);
// Reading in parts: MW_ERR_IO when the file does not exist; rget() reads
// exactly `len` bytes or fails (MW_ERR_IO).
typedef struct mw_fstore_rd mw_fstore_rd_t;
mw_err_t mw_fstore_ropen(const char* name, mw_fstore_rd_t** out, size_t* size);
mw_err_t mw_fstore_rget(mw_fstore_rd_t* r, uint8_t* buf, size_t len);
void     mw_fstore_rclose(mw_fstore_rd_t* r);
#ifdef MW_HOST_BUILD
// Host tests: faults of the writes and reads in parts.
//   MW_HOST_FS_OK          none
//   MW_HOST_FS_WRITE       wput() fails once `after` bytes went to the file
//   MW_HOST_FS_COMMIT      wcommit() fails (the rename)
//   MW_HOST_FS_READ        rget() fails once `after` bytes were read
// The fault stays until it is set again.
enum { MW_HOST_FS_OK = 0, MW_HOST_FS_WRITE, MW_HOST_FS_COMMIT, MW_HOST_FS_READ };
void mw_host_fstore_fault(int kind, size_t after);
#endif
// MW_ERR_IO when the file does not exist.
mw_err_t mw_fstore_size(const char* name, size_t* len);
mw_err_t mw_fstore_read(const char* name, uint8_t* buf, size_t cap, size_t* len);
// Overwrites the content with zeros before removing it (best effort on flash
// with wear levelling; see docs/security.md).
mw_err_t mw_fstore_remove(const char* name);
// Names (without the directory) of the files whose name starts with
// `prefix`, at most `max` of them, into names[i][MW_FSTORE_NAME_MAX + 1].
// Returns how many there are in total (may exceed `max`); -1 on an I/O error.
// `names` may be NULL to only count.
int      mw_fstore_list(const char* prefix, char (*names)[MW_FSTORE_NAME_MAX + 1], int max);
// Changes whenever the file `name` is written or removed (0: no such file
// on LittleFS; on the FAT of older firmware any change of any file moves
// it). For callers that cache something read from a file.
uint32_t mw_fstore_seq(const char* name);
// Free bytes of the store.
mw_err_t mw_fstore_free_bytes(size_t* out);
// 2026-11-28: size of the storage partition (the "Free space" page).
mw_err_t mw_fstore_total_bytes(size_t* out);
// Factory reset: removes every file (device: erases the whole partition).
mw_err_t mw_fstore_wipe_all(void);

// v0.3: the storage still is the FAT of an older firmware.
bool     mw_fstore_on_fat(void);
// Conversion to LittleFS through PSRAM (file_store_esp32.cpp):
//   prepare()  reads every file into PSRAM, twice, comparing CRCs; the FAT
//              is untouched. *info: how many files and bytes.
//   commit()   erases the partition, formats it as LittleFS and writes the
//              files back (read back against their CRCs). A power cut in
//              here loses the files: mw_fstore_migration_lost() says so at
//              the next start.
//   abort()    drops what prepare() read; the FAT stays in use.
typedef struct { uint32_t files, bytes; } mw_fstore_mig_info_t;
mw_err_t mw_fstore_migrate_prepare(mw_fstore_mig_info_t* info);
mw_err_t mw_fstore_migrate_commit(void);
void     mw_fstore_migrate_abort(void);
bool     mw_fstore_migration_lost(void);

// 2026-11, another flash layout (flash_layout.h). When the storage does not
// mount, the storage areas of the other layouts are searched (read only) for
// the wallets: a firmware for a smaller flash was used on this board before.
// Found, and they fit here: copied into this storage (NVS "fsadopt" while it
// runs; an interrupted copy starts over at the next start, the source stays
// untouched) - mw_fstore_adopted(). Found but they cannot be moved (the two
// areas overlap, or too many accounts for this build): nothing is formatted,
// the store stays unavailable - mw_fstore_foreign() names that layout.
bool        mw_fstore_adopted(void);
const char* mw_fstore_foreign(void);     // NULL: none
// Progress of prepare() (0..400) and commit() (450..1000).
typedef void (*mw_fstore_progress_fn)(int permille);
void     mw_fstore_set_progress(mw_fstore_progress_fn fn);

#ifdef __cplusplus
}
#endif
#endif
