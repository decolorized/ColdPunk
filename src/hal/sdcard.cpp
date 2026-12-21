// microSD: over SPI (sharing the display bus, TZ 2.2 / 3.2) or over SDIO
// (SD_MMC) when the board header sets MW_SD_SDMMC (ES3C28P). Waveshare
// ESP32-S3-Touch-LCD-2 uses SPI on the display bus. Waveshare
// ESP32-S3-Touch-LCD-3.5B uses SD_MMC in 1-bit mode (MW_SD_SDMMC_1BIT) with
// DAT3/CS on the TCA9554 expander, held high so the card stays in SD mode.
//
// FAT32 with long file names, files up to MW_SD_FILE_MAX (256 KB, the same
// ceiling as the USB link).  A file is always read whole into the caller's
// buffer: mw_sd_read_file() refuses anything that would not fit before it
// opens the file, so no streaming parser is ever needed.
//
// Bus sharing
// -----------
// The card and the panel sit on the same SCK/MOSI/MISO.  Two rules keep that
// working:
//   1. Arduino_GFX is built on Arduino_HWSPI with is_shared_interface = true
//      (see display.cpp), so both users arbitrate through SPIClass
//      beginTransaction()/endTransaction().
//   2. A chip select that is not being talked to must be driven high.  The SD
//      library leaves SD_CS high between transactions; TFT_CS is forced high
//      here before the card is probed, because an ST7789 that is still
//      selected will happily eat the card's initialisation clocks.
//
// Path handling
// -------------
// Every path from the outside world goes through sd_path(), which bounds the
// length, forces a leading '/', and rejects "..".  Nothing in this file
// copies into a fixed buffer without checking the length first.
#if defined(ARDUINO) && !defined(MW_HOST_BUILD)

#include <Arduino.h>
#include <string.h>
#include "display_drivers.h"
#include "io_expander.h"

#if !HAS_SD

mw_err_t mw_sd_init(void)  { return MW_ERR_NOT_SUPPORTED; }
bool     mw_sd_present(void) { return false; }
mw_err_t mw_sd_read_file(const char* p, uint8_t* b, size_t c, size_t* l)
{ (void)p; (void)b; (void)c; if (l) *l = 0; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_write_file(const char* p, const uint8_t* b, size_t l)
{ (void)p; (void)b; (void)l; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_list(const char* d, char (*n)[64], int m, int* c)
{ (void)d; (void)n; (void)m; if (c) *c = 0; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_format(void) { return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_format_ex(mw_sd_format_prog_fn p, mw_sd_format_report_t* r)
{ (void)p; if (r) { memset(r, 0, sizeof *r); r->cancel_stage = -1; r->mkfs_fr = -1; r->mount_err = -1; } return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_unlink(const char* p) { (void)p; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_list_files(const char* d, mw_sd_entry_t* o, int m, int* c)
{ (void)d; (void)o; (void)m; if (c) *c = 0; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_read_head(const char* p, uint8_t* b, size_t c, size_t* l)
{ (void)p; (void)b; (void)c; if (l) *l = 0; return MW_ERR_NOT_SUPPORTED; }
bool     mw_sd_exists(const char* p) { (void)p; return false; }
mw_err_t mw_sd_stream_open(const char* p, uint32_t* s) { (void)p; if (s) *s = 0; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_stream_read(uint8_t* b, size_t c, size_t* g) { (void)b; (void)c; if (g) *g = 0; return MW_ERR_NOT_SUPPORTED; }
void     mw_sd_stream_close(void) {}
mw_err_t mw_sd_stream_seek(uint32_t p) { (void)p; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_wstream_open(const char* p, bool o, uint32_t* s) { (void)p; (void)o; if (s) *s = 0; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_wstream_write(const uint8_t* b, size_t l) { (void)b; (void)l; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_wstream_close(void) { return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_mkdir(const char* p) { (void)p; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_free_bytes(uint64_t* o) { if (o) *o = 0; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_erase_file(const char* p) { (void)p; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_set_mtime(const char* p, int64_t t) { (void)p; (void)t; return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_ensure(void) { return MW_ERR_NOT_SUPPORTED; }
mw_err_t mw_sd_init_formatting(void) { return MW_ERR_NOT_SUPPORTED; }
bool     mw_sd_present_raw(void) { return false; }
void     mw_sd_release(void) {}
void     mw_sd_watch_start(void) {}
void     mw_sd_watch_stop(void) {}
bool     mw_sd_watch_changed(void) { return false; }
bool     mw_sd_mounted(void) { return false; }

#else   // ================= HAS_SD ==========================================

#include <FS.h>
#include <sys/stat.h>
#include <utime.h>
#if MW_SD_SDMMC
#include <SD_MMC.h>
#define MW_SD_MOUNT "/sdcard"
#define SDFS SD_MMC
#else
#include <SPI.h>
#include <SD.h>
#define MW_SD_MOUNT "/sd"
#define SDFS SD
#endif

// SD cards must see their first commands at 100..400 kHz; only after the card
// answers CMD8/ACMD41 may the host go fast.  The Arduino SD library fixes the
// clock at SD.begin() time, so we mount twice: once slow to bring the card up,
// once at speed for the actual transfers.
#define MW_SD_INIT_HZ  400000U
#define MW_SD_FAST_HZ  20000000U
#define MW_SD_SAFE_HZ  4000000U

static bool s_sd_ready = false;
// 0.3.29: true only inside mw_sd_init_formatting(): the library may create a
// FAT on a card that has none (never otherwise).
static bool s_sd_mkfs_ok = false;
// 0.3.27: the write stream (mw_sd_wstream_*), closed by mw_sd_release().
static File s_wstream;
static bool s_wstream_err = false;

// --------------------------------------------------------------------------
// Bounded path normalisation
// --------------------------------------------------------------------------
// Returns MW_OK and writes a '/'-prefixed copy of `in` into `out`, which must
// be MW_SD_PATH_MAX bytes.  Rejects: NULL, empty, longer than the buffer, any
// ".." component, and embedded backslashes (a Windows-authored file name that
// would otherwise escape the directory).
static mw_err_t sd_path(char out[MW_SD_PATH_MAX], const char* in)
{
    if (!out || !in) return MW_ERR_INVALID_ARG;

    size_t len = strnlen(in, MW_SD_PATH_MAX);
    if (len == 0 || len >= MW_SD_PATH_MAX) return MW_ERR_INVALID_ARG;

    size_t need = (in[0] == '/') ? len : len + 1;
    if (need >= MW_SD_PATH_MAX) return MW_ERR_INVALID_ARG;

    size_t o = 0;
    if (in[0] != '/') out[o++] = '/';
    memcpy(out + o, in, len);
    out[o + len] = '\0';

    // Reject traversal and separators the FAT layer does not understand.
    for (const char* p = out; *p; ++p) {
        if (*p == '\\') return MW_ERR_INVALID_ARG;
        if (p[0] == '.' && p[1] == '.' &&
            (p == out || p[-1] == '/') &&
            (p[2] == '/' || p[2] == '\0')) return MW_ERR_INVALID_ARG;
    }
    return MW_OK;
}

// --------------------------------------------------------------------------
// Mount
// --------------------------------------------------------------------------
#if MW_SD_SDMMC
// SDIO: 4-bit first; a card or a slot that only does 1-bit still mounts.
#if !defined(SD_CLK) || !defined(SD_CMD) || !defined(SD_D0)
#error "MW_SD_SDMMC boards must define SD_CLK, SD_CMD and SD_D0 (see boards/README.md)"
#endif
// 4-bit needs D1..D3. A board that wires only CLK/CMD/D0 sets MW_SD_SDMMC_1BIT
// or simply leaves SD_D1..SD_D3 undefined; both build the 1-bit path only.
#if !MW_SD_SDMMC_1BIT && defined(SD_D1) && defined(SD_D2) && defined(SD_D3)
#define MW_SD_TRY_4BIT 1
#else
#define MW_SD_TRY_4BIT 0
#endif

static bool sd_mount_sdmmc(void)
{
#if MW_SD_TRY_4BIT
    if (SD_MMC.setPins(SD_CLK, SD_CMD, SD_D0, SD_D1, SD_D2, SD_D3) &&
        SD_MMC.begin(MW_SD_MOUNT, false /* 4-bit */, s_sd_mkfs_ok /* never, but for Format SD */,
                     SDMMC_FREQ_DEFAULT, 5)) {
        return true;
    }
    SD_MMC.end();
#endif
    // 1-bit: only CLK/CMD/D0 (on 1-bit boards DAT3 is pulled/driven high
    // elsewhere); also the fallback for a card or slot that refuses 4-bit.
    return SD_MMC.setPins(SD_CLK, SD_CMD, SD_D0) &&
           SD_MMC.begin(MW_SD_MOUNT, true /* 1-bit */, s_sd_mkfs_ok /* never, but for Format SD */,
                        SDMMC_FREQ_DEFAULT, 5);
}

mw_err_t mw_sd_init(void)
{
    if (s_sd_ready) return MW_OK;
    if (SD_DETECT >= 0) {
        pinMode(SD_DETECT, INPUT_PULLUP);
        if (digitalRead(SD_DETECT) != LOW) return MW_ERR_IO;   // no card
    }
#if HAS_IO_EXPANDER
    // DAT3 high at CMD0 selects SD (not SPI) mode.
    if (IOEXP_SD_CS >= 0) mw_ioexp_write(IOEXP_SD_CS, true);
#endif
#if SD_DAT3_PIN >= 0
    // 0.3.54: same, for a slot whose DAT3 is on a plain GPIO (Waveshare 2.8).
    pinMode(SD_DAT3_PIN, OUTPUT);
    digitalWrite(SD_DAT3_PIN, HIGH);
#endif
    if (!sd_mount_sdmmc()) { SD_MMC.end(); return MW_ERR_IO; }
    if (SD_MMC.cardType() == CARD_NONE) { SD_MMC.end(); return MW_ERR_IO; }
    s_sd_ready = true;
    return MW_OK;
}
#else
static uint32_t s_sd_hz = MW_SD_SAFE_HZ;   // the clock of the current mount
static bool sd_mount(uint32_t hz)
{
    s_sd_hz = hz;
    return SD.begin((uint8_t)SD_CS, SPI, hz, MW_SD_MOUNT, 5 /* max open files */,
                    s_sd_mkfs_ok /* never behind the user's back: only Format SD */);
}

mw_err_t mw_sd_init(void)
{
    if (s_sd_ready) return MW_OK;

    // Park every other chip select on the shared bus first.
    if (TFT_CS >= 0) { pinMode(TFT_CS, OUTPUT); digitalWrite(TFT_CS, HIGH); }
#if HAS_TOUCH && (TOUCH_DRIVER == TOUCH_XPT2046)
    if (TOUCH_CS >= 0) { pinMode(TOUCH_CS, OUTPUT);
                         digitalWrite(TOUCH_CS, HIGH); }
#endif
    pinMode(SD_CS, OUTPUT);
    digitalWrite(SD_CS, HIGH);

    if (SD_DETECT >= 0) {
        pinMode(SD_DETECT, INPUT_PULLUP);
        if (digitalRead(SD_DETECT) != LOW) return MW_ERR_IO;   // no card
    }

#if !MW_SPI_BUS_SHARED
    // Exclusive bus (the display is an OLED or an RGB panel): bring it up here.
    SPI.begin(SD_SCK, SD_MISO, SD_MOSI, -1);
#endif

    // Format SD on a card without a file system: one mount at 4 MHz that may
    // create the FAT (the library initialises the card at 400 kHz itself).
    if (s_sd_mkfs_ok) {
        if (!sd_mount(MW_SD_SAFE_HZ)) return MW_ERR_IO;
        if (SD.cardType() == CARD_NONE) { SD.end(); return MW_ERR_IO; }
        s_sd_ready = true;
        return MW_OK;
    }
    // Slow probe, then remount at speed.  If the fast mount fails - long
    // jumper wires, a marginal card - fall back to 4 MHz rather than giving up.
    if (!sd_mount(MW_SD_INIT_HZ)) return MW_ERR_IO;
    SD.end();
    if (!sd_mount(MW_SD_FAST_HZ)) {
        if (!sd_mount(MW_SD_SAFE_HZ)) return MW_ERR_IO;
    }

    if (SD.cardType() == CARD_NONE) { SD.end(); return MW_ERR_IO; }

    s_sd_ready = true;
    return MW_OK;
}
#endif

// 0.3.29: Settings > Format SD on a card that does not mount (no or a
// broken file system, e.g. a format cut short): the mount may create a FAT,
// after which mw_sd_format_ex() runs as usual.
mw_err_t mw_sd_init_formatting(void)
{
    mw_sd_release();
    s_sd_mkfs_ok = true;
    const mw_err_t e = mw_sd_init();
    s_sd_mkfs_ok = false;
    return e;
}

bool mw_sd_present_raw(void)
{
    if (SD_DETECT < 0) return true;
    pinMode(SD_DETECT, INPUT_PULLUP);
    return digitalRead(SD_DETECT) == LOW;
}

bool mw_sd_present(void)
{
    if (SD_DETECT >= 0 && digitalRead(SD_DETECT) != LOW) return false;
    return s_sd_ready && SDFS.cardType() != CARD_NONE;
}

// The card is a removable courier: it may have been pulled out and another
// one (or the same one, edited on the PC) put in at any time. A volume that
// stays mounted keeps FAT and directory sectors cached and keeps answering
// from them after the card is gone, and the SDMMC host then refuses to bring
// up the new card. So every use starts with a fresh mount, and the volume is
// released again as soon as the work is done (mw_sd_release()).
mw_err_t mw_sd_ensure(void)
{
    mw_sd_release();
    return mw_sd_init();
}

// Flushes everything still cached for the volume (FAT, directory entries,
// file data) to the card and unmounts it; the card can be pulled out safely
// afterwards.
void mw_sd_release(void)
{
    if (!s_sd_ready) return;
    mw_sd_stream_close();        // a file still open would outlive the volume
    if (s_wstream) (void)mw_sd_wstream_close();
    SDFS.end();
    s_sd_ready = false;
}

bool mw_sd_mounted(void) { return s_sd_ready; }

// --------------------------------------------------------------------------
// Hot-plug watch (see display_drivers.h)
// --------------------------------------------------------------------------
#define MW_SD_WATCH_MS 500

static volatile bool     s_w_run     = false;
static volatile bool     s_w_changed = false;
static SemaphoreHandle_t s_w_done    = NULL;

static void sd_watch_task(void* arg)
{
    (void)arg;
    // A sector read goes to the card itself, never to the FAT cache.
    static uint8_t sector[512] __attribute__((aligned(4)));
    while (s_w_run) {
        vTaskDelay(pdMS_TO_TICKS(MW_SD_WATCH_MS));
        if (!s_w_run) break;
        if (s_sd_ready) {
            bool gone = (SD_DETECT >= 0 && digitalRead(SD_DETECT) != LOW);
            if (!gone) gone = !SDFS.readRAW(sector, 0);
            if (gone) {
                mw_sd_release();
                s_w_changed = true;
                break;
            }
        } else if (SD_DETECT < 0 || digitalRead(SD_DETECT) == LOW) {
            if (mw_sd_init() == MW_OK) {
                s_w_changed = true;
                break;
            }
        }
    }
    memset(sector, 0, sizeof(sector));
    xSemaphoreGive(s_w_done);
    vTaskDelete(NULL);
}

void mw_sd_watch_start(void)
{
    if (s_w_run) return;                          // already watching
    if (!s_w_done) s_w_done = xSemaphoreCreateBinary();
    if (!s_w_done) return;
    (void)xSemaphoreTake(s_w_done, 0);            // stale give from a past run
    s_w_changed = false;
    s_w_run = true;
    if (xTaskCreate(sd_watch_task, "sd_watch", 8192, NULL, 1, NULL) != pdPASS) {
        s_w_run = false;
    }
}

void mw_sd_watch_stop(void)
{
    if (!s_w_done) return;
    const bool running = s_w_run;
    s_w_run = false;
    if (running) (void)xSemaphoreTake(s_w_done, portMAX_DELAY);
}

bool mw_sd_watch_changed(void) { return s_w_changed; }

// --------------------------------------------------------------------------
// Read
// --------------------------------------------------------------------------
mw_err_t mw_sd_read_file(const char* path, uint8_t* buf, size_t cap,
                         size_t* len)
{
    if (len) *len = 0;
    if (!buf || cap == 0) return MW_ERR_INVALID_ARG;
    if (!s_sd_ready)      return MW_ERR_IO;

    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, path);
    if (e != MW_OK) return e;

    File f = SDFS.open(full, FILE_READ);
    if (!f) return MW_ERR_IO;
    if (f.isDirectory()) { f.close(); return MW_ERR_INVALID_ARG; }

    size_t size = (size_t)f.size();
    if (size > MW_SD_FILE_MAX) { f.close(); return MW_ERR_TOO_MANY; }
    if (size > cap)            { f.close(); return MW_ERR_MEMORY; }

    size_t got = 0;
    while (got < size) {
        int n = f.read(buf + got, size - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    f.close();

    if (got != size) return MW_ERR_IO;
    if (len) *len = got;
    return MW_OK;
}

// --------------------------------------------------------------------------
// Read in pieces (2026-11-28: the firmware update, a file of up to 4 MB)
// --------------------------------------------------------------------------
static File s_stream;

mw_err_t mw_sd_stream_open(const char* path, uint32_t* size)
{
    if (size) *size = 0;
    mw_sd_stream_close();
    if (!s_sd_ready) return MW_ERR_IO;
    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, path);
    if (e != MW_OK) return e;
    s_stream = SDFS.open(full, FILE_READ);
    if (!s_stream) return MW_ERR_IO;
    if (s_stream.isDirectory()) { s_stream.close(); return MW_ERR_INVALID_ARG; }
    if (size) *size = (uint32_t)s_stream.size();
    return MW_OK;
}

mw_err_t mw_sd_stream_read(uint8_t* buf, size_t cap, size_t* got)
{
    if (got) *got = 0;
    if (!buf || !got) return MW_ERR_INVALID_ARG;
    if (!s_stream) return MW_ERR_IO;
    const int n = s_stream.read(buf, cap);
    if (n < 0) return MW_ERR_IO;
    *got = (size_t)n;
    return MW_OK;
}

void mw_sd_stream_close(void)
{
    if (s_stream) s_stream.close();
}

mw_err_t mw_sd_stream_seek(uint32_t pos)
{
    if (!s_stream) return MW_ERR_IO;
    return s_stream.seek(pos, SeekSet) ? MW_OK : MW_ERR_IO;
}

// --------------------------------------------------------------------------
// Write in pieces (0.3.27: the device backup, a file of the flash's size)
// --------------------------------------------------------------------------
mw_err_t mw_sd_wstream_open(const char* path, bool overwrite, uint32_t* size)
{
    if (size) *size = 0;
    if (s_wstream) s_wstream.close();
    s_wstream_err = false;
    if (!s_sd_ready) return MW_ERR_IO;
    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, path);
    if (e != MW_OK) return e;
    if (overwrite) {
        if (!SDFS.exists(full)) return MW_ERR_IO;
        // "r+": kept at its size, written over in place (no truncation, so
        // the same clusters are written again).
        s_wstream = SDFS.open(full, "r+");
        if (!s_wstream) return MW_ERR_IO;
        if (s_wstream.isDirectory()) { s_wstream.close(); return MW_ERR_INVALID_ARG; }
        if (size) *size = (uint32_t)s_wstream.size();
        if (!s_wstream.seek(0, SeekSet)) { s_wstream.close(); return MW_ERR_IO; }
        return MW_OK;
    }
    s_wstream = SDFS.open(full, FILE_WRITE);   // FILE_WRITE truncates on this core
    return s_wstream ? MW_OK : MW_ERR_IO;
}

mw_err_t mw_sd_wstream_write(const uint8_t* buf, size_t len)
{
    if (!s_wstream || (!buf && len)) return MW_ERR_IO;
    size_t put = 0;
    while (put < len) {
        size_t chunk = len - put;
        if (chunk > 4096) chunk = 4096;
        const size_t n = s_wstream.write(buf + put, chunk);
        if (n != chunk) { s_wstream_err = true; return MW_ERR_IO; }
        put += n;
    }
    return MW_OK;
}

mw_err_t mw_sd_wstream_close(void)
{
    if (!s_wstream) return MW_ERR_IO;
    s_wstream.flush();                // data and size to the card...
    s_wstream.close();                // ...and the directory entry
    const bool bad = s_wstream_err;
    s_wstream_err = false;
    return bad ? MW_ERR_IO : MW_OK;
}

mw_err_t mw_sd_mkdir(const char* path)
{
    if (!s_sd_ready) return MW_ERR_IO;
    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, path);
    if (e != MW_OK) return e;
    if (SDFS.exists(full)) return MW_OK;
    return SDFS.mkdir(full) ? MW_OK : MW_ERR_IO;
}

mw_err_t mw_sd_free_bytes(uint64_t* out)
{
    if (out) *out = 0;
    if (!s_sd_ready || !out) return MW_ERR_IO;
    const uint64_t total = SDFS.totalBytes(), used = SDFS.usedBytes();
    *out = total > used ? total - used : 0;
    return MW_OK;
}

// --------------------------------------------------------------------------
// Write
// --------------------------------------------------------------------------
mw_err_t mw_sd_write_file(const char* path, const uint8_t* buf, size_t len)
{
    if (!buf && len) return MW_ERR_INVALID_ARG;
    if (len > MW_SD_FILE_MAX) return MW_ERR_TOO_MANY;
    if (!s_sd_ready) return MW_ERR_IO;

    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, path);
    if (e != MW_OK) return e;

    File f = SDFS.open(full, FILE_WRITE);   // FILE_WRITE truncates on this core
    if (!f) return MW_ERR_IO;

    size_t put = 0;
    while (put < len) {
        // Chunked so a short write is detected instead of silently truncating.
        size_t chunk = len - put;
        if (chunk > 4096) chunk = 4096;
        size_t n = f.write(buf + put, chunk);
        if (n != chunk) { f.close(); SDFS.remove(full); return MW_ERR_IO; }
        put += n;
    }
    f.flush();                // file data and size reach the card here...
    f.close();                // ...and the directory entry with f_close()
    return MW_OK;
}

// --------------------------------------------------------------------------
// List
// --------------------------------------------------------------------------
mw_err_t mw_sd_list(const char* dir, char (*names)[64], int max, int* count)
{
    if (count) *count = 0;
    if (!names || max <= 0) return MW_ERR_INVALID_ARG;
    if (!s_sd_ready)        return MW_ERR_IO;

    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, (dir && dir[0]) ? dir : "/");
    if (e != MW_OK) return e;

    File d = SDFS.open(full);
    if (!d) return MW_ERR_IO;
    if (!d.isDirectory()) { d.close(); return MW_ERR_INVALID_ARG; }

    int n = 0;
    for (File f = d.openNextFile(); f; f = d.openNextFile()) {
        if (n >= max) { f.close(); break; }

        // f.name() is the bare LFN on core 2.x+ and a full path on older
        // cores; take whatever follows the last '/' either way.
        const char* nm = f.name();
        if (!nm) { f.close(); continue; }
        const char* slash = strrchr(nm, '/');
        if (slash) nm = slash + 1;

        // Bounded copy: MW_SD_NAME_MAX - 1 bytes plus the terminator, never
        // more, whatever the card claims the name length is.
        size_t nl = strnlen(nm, MW_SD_NAME_MAX);
        if (nl >= MW_SD_NAME_MAX) nl = MW_SD_NAME_MAX - 1;
        memcpy(names[n], nm, nl);
        names[n][nl] = '\0';
        ++n;
        f.close();
    }
    d.close();

    if (count) *count = n;
    return MW_OK;
}

// --------------------------------------------------------------------------
// File browser helpers
// --------------------------------------------------------------------------
mw_err_t mw_sd_list_files(const char* dir, mw_sd_entry_t* out, int max, int* count)
{
    if (count) *count = 0;
    if (!out || max <= 0) return MW_ERR_INVALID_ARG;
    if (!s_sd_ready)      return MW_ERR_IO;

    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, (dir && dir[0]) ? dir : "/");
    if (e != MW_OK) return e;

    File d = SDFS.open(full);
    if (!d) return MW_ERR_IO;
    if (!d.isDirectory()) { d.close(); return MW_ERR_INVALID_ARG; }

    int n = 0;
    for (File f = d.openNextFile(); f; f = d.openNextFile()) {
        if (n >= max) { f.close(); break; }
        if (f.isDirectory()) { f.close(); continue; }
        const char* nm = f.name();
        const char* slash = nm ? strrchr(nm, '/') : NULL;
        if (slash) nm = slash + 1;
        const size_t nl = nm ? strnlen(nm, MW_SD_ENTRY_NAME) : 0;
        // Skip what cannot be opened again by name: too long, hidden/system.
        if (nl == 0 || nl >= MW_SD_ENTRY_NAME || nm[0] == '.') { f.close(); continue; }
        memcpy(out[n].name, nm, nl);
        out[n].name[nl] = '\0';
        out[n].size  = (uint32_t)f.size();
        out[n].mtime = (int64_t)f.getLastWrite();
        ++n;
        f.close();
    }
    d.close();
    if (count) *count = n;
    return MW_OK;
}

mw_err_t mw_sd_read_head(const char* path, uint8_t* buf, size_t cap, size_t* len)
{
    if (len) *len = 0;
    if (!buf || cap == 0) return MW_ERR_INVALID_ARG;
    if (!s_sd_ready)      return MW_ERR_IO;
    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, path);
    if (e != MW_OK) return e;
    File f = SDFS.open(full, FILE_READ);
    if (!f) return MW_ERR_IO;
    if (f.isDirectory()) { f.close(); return MW_ERR_INVALID_ARG; }
    const int n = f.read(buf, cap);
    f.close();
    if (n < 0) return MW_ERR_IO;
    if (len) *len = (size_t)n;
    return MW_OK;
}

bool mw_sd_exists(const char* path)
{
    if (!s_sd_ready) return false;
    char full[MW_SD_PATH_MAX];
    if (sd_path(full, path) != MW_OK) return false;
    return SDFS.exists(full);
}

mw_err_t mw_sd_set_mtime(const char* path, int64_t unix_time)
{
    if (!s_sd_ready) return MW_ERR_IO;
    if (unix_time <= 0) return MW_ERR_INVALID_ARG;
    char full[MW_SD_PATH_MAX];
    mw_err_t e = sd_path(full, path);
    if (e != MW_OK) return e;
    // The FS layer has no utime(): go through the VFS mount point.
    char vfs[sizeof(MW_SD_MOUNT) + MW_SD_PATH_MAX];
    snprintf(vfs, sizeof(vfs), "%s%s", MW_SD_MOUNT, full);
    struct utimbuf t;
    t.actime  = (time_t)unix_time;
    t.modtime = (time_t)unix_time;
    return utime(vfs, &t) == 0 ? MW_OK : MW_ERR_IO;
}

// --------------------------------------------------------------------------
// Format
// --------------------------------------------------------------------------
// Neither Arduino SD library exposes a partition-level format, and the
// ESP-IDF one is behind a card handle this library keeps private.  What is
// implemented here is therefore a *quick erase*: every entry below the root is
// removed, leaving the existing FAT32 volume in place.
//
// That is the right behaviour for this device anyway - the card is the
// air-gap courier (TZ 3.2), and a user who asks to wipe it wants the
// outputs/keyimages/tx files gone, not a new partition table.  Nothing secret
// is ever written to the card unencrypted, so a quick erase is not a security
// downgrade either.
static mw_err_t sd_rm_tree(const char* path, int depth)
{
    if (depth > 8) return MW_ERR_TOO_MANY;      // bounded recursion

    File d = SDFS.open(path);
    if (!d) return MW_ERR_IO;
    if (!d.isDirectory()) { d.close(); return SDFS.remove(path) ? MW_OK
                                                             : MW_ERR_IO; }

    mw_err_t rc = MW_OK;
    for (File f = d.openNextFile(); f; f = d.openNextFile()) {
        char child[MW_SD_PATH_MAX];
        const char* nm = f.name();
        const char* slash = nm ? strrchr(nm, '/') : NULL;
        if (slash) nm = slash + 1;
        bool is_dir = f.isDirectory();
        f.close();
        if (!nm || !nm[0]) continue;

        // Bounded join: "<path>" + "/" + "<name>" + NUL must fit.
        size_t pl = strnlen(path, MW_SD_PATH_MAX);
        size_t nl = strnlen(nm,   MW_SD_NAME_MAX);
        bool   need_sep = (pl > 0 && path[pl - 1] != '/');
        if (pl + (need_sep ? 1u : 0u) + nl + 1u > MW_SD_PATH_MAX) {
            rc = MW_ERR_RANGE;                  // skip, but report
            continue;
        }
        memcpy(child, path, pl);
        size_t o = pl;
        if (need_sep) child[o++] = '/';
        memcpy(child + o, nm, nl);
        child[o + nl] = '\0';

        if (is_dir) {
            mw_err_t e = sd_rm_tree(child, depth + 1);
            if (e != MW_OK) rc = e;
            if (!SDFS.rmdir(child)) rc = MW_ERR_IO;
        } else if (!SDFS.remove(child)) {
            rc = MW_ERR_IO;
        }
    }
    d.close();
    return rc;
}

mw_err_t mw_sd_unlink(const char* path)
{
    char full[MW_SD_PATH_MAX];
    if (!s_sd_ready)      return MW_ERR_NOT_SUPPORTED;

    mw_err_t err = sd_path(full, path);
    if (err != MW_OK) return err;
    if (!SDFS.exists(full)) return MW_ERR_IO;
    return SDFS.remove(full) ? MW_OK : MW_ERR_IO;
}

// --------------------------------------------------------------------------
// Erase a file's data on the card (0.3.27, device backup wipe)
// --------------------------------------------------------------------------
// Sends the card's own ERASE (CMD32/CMD33/CMD38) for every sector that holds
// the file's data, found through the FAT cluster chain; the FAT entries and
// the directory entry are left alone, so the file is still there afterwards
// and is removed as usual (mw_sd_unlink). It tells the card's controller
// that those blocks are free, so it may really clear them instead of keeping
// them as spares. Best effort: a card or a bus that cannot erase just returns
// an error, and the caller goes on with the plain remove.
#include "ff.h"
#include "diskio.h"
#include "esp_heap_caps.h"
#include "../crypto/random.h"
#include "../crypto/memzero.h"
#if MW_SD_SDMMC
#include "sdmmc_cmd.h"
#endif

namespace {

// The FatFS drive and the card live in protected members of the Arduino
// file system classes; a derived class may read them. (decltype: SDFS is a
// macro for the mounted object in this file.)
#if MW_SD_SDMMC
typedef decltype(SD_MMC) sd_fs_t;
struct sd_peek : public sd_fs_t {
    static uint8_t pdrv(sd_fs_t& s) { return s.*(&sd_peek::_pdrv); }
    static sdmmc_card_t* card(sd_fs_t& s) { return s.*(&sd_peek::_card); }
};
#else
typedef decltype(SD) sd_fs_t;
struct sd_peek : public sd_fs_t {
    static uint8_t pdrv(sd_fs_t& s) { return s.*(&sd_peek::_pdrv); }
};
#endif

#define MW_SD_ERASE_CHUNK 8192u      // sectors (4 MB) per ERASE command, a file
#define MW_SD_ERASE_CHUNK_ALL 524288u // sectors (256 MB) per command, whole card

#if MW_SD_SDMMC
mw_err_t sd_erase_run(uint32_t start, uint32_t count)
{
    sdmmc_card_t* card = sd_peek::card(SD_MMC);
    if (!card) return MW_ERR_NOT_SUPPORTED;
    const esp_err_t e = sdmmc_erase_sectors(card, start, count, SDMMC_ERASE_ARG);
    if (e == ESP_ERR_NOT_SUPPORTED) return MW_ERR_NOT_SUPPORTED;
    return e == ESP_OK ? MW_OK : MW_ERR_IO;
}
#else
// SPI mode: the Arduino SD library has no erase, so the three commands go
// out here, on the same bus and chip select, inside one bus transaction.
uint8_t sd_crc7(const uint8_t* d, int n)
{
    uint8_t crc = 0;
    for (int i = 0; i < n; i++) {
        uint8_t b = d[i];
        for (int k = 0; k < 8; k++) {
            crc <<= 1;
            if ((b ^ crc) & 0x80) crc ^= 0x09;
            b <<= 1;
        }
    }
    return crc & 0x7F;
}

bool sd_spi_ready(uint32_t ms)
{
    const uint32_t t0 = millis();
    do {
        if (SPI.transfer(0xFF) == 0xFF) return true;
    } while (millis() - t0 < ms);
    return false;
}

// R1 of one command (0 = accepted). A valid CRC is always sent, so it works
// whether or not the library turned CRC checking on.
uint8_t sd_spi_cmd(uint8_t cmd, uint32_t arg)
{
    uint8_t p[6] = { (uint8_t)(0x40 | cmd), (uint8_t)(arg >> 24), (uint8_t)(arg >> 16),
                     (uint8_t)(arg >> 8), (uint8_t)arg, 0 };
    p[5] = (uint8_t)((sd_crc7(p, 5) << 1) | 1);
    if (!sd_spi_ready(500)) return 0xFF;
    SPI.writeBytes(p, sizeof p);
    uint8_t r = 0xFF;
    for (int i = 0; i < 10; i++) {
        r = SPI.transfer(0xFF);
        if (!(r & 0x80)) break;
    }
    return r;
}

mw_err_t sd_erase_run(uint32_t start, uint32_t count)
{
    const sdcard_type_t t = SD.cardType();
    if (t != CARD_SDHC && t != CARD_SD) return MW_ERR_NOT_SUPPORTED;   // MMC: other commands
    const uint32_t end = start + count - 1;
    // SDHC/SDXC address sectors, old SDSC cards address bytes.
    const uint32_t a0 = t == CARD_SDHC ? start : start << 9;
    const uint32_t a1 = t == CARD_SDHC ? end : end << 9;
    if (t != CARD_SDHC && end >= (1u << 23)) return MW_ERR_NOT_SUPPORTED;

    SPI.beginTransaction(SPISettings(s_sd_hz, MSBFIRST, SPI_MODE0));
    digitalWrite(SD_CS, LOW);
    mw_err_t e = MW_ERR_IO;
    if (sd_spi_cmd(32, a0) == 0 && sd_spi_cmd(33, a1) == 0 && sd_spi_cmd(38, 0) == 0) {
        // R1b: the card holds the line low until the erase is done
        // (30 s, plus 1 s for every 8 MB of a long range).
        e = sd_spi_ready(30000u + count / 16u) ? MW_OK : MW_ERR_IO;
    }
    digitalWrite(SD_CS, HIGH);
    SPI.transfer(0xFF);
    SPI.endTransaction();
    return e;
}
#endif

mw_err_t sd_erase_sectors(uint32_t start, uint32_t count, uint32_t chunk = MW_SD_ERASE_CHUNK)
{
    while (count) {
        const uint32_t n = count < chunk ? count : chunk;
        const mw_err_t e = sd_erase_run(start, n);
        if (e != MW_OK) return e;
        start += n;
        count -= n;
    }
    return MW_OK;
}

}  // namespace

mw_err_t mw_sd_erase_file(const char* path)
{
    char full[MW_SD_PATH_MAX];
    if (!s_sd_ready) return MW_ERR_NOT_SUPPORTED;
    mw_err_t err = sd_path(full, path);
    if (err != MW_OK) return err;
    if (s_wstream) return MW_ERR_IO;           // the file must be closed

    const uint8_t pdrv = sd_peek::pdrv(SDFS);
    if (pdrv >= FF_VOLUMES) return MW_ERR_NOT_SUPPORTED;
    char fpath[MW_SD_PATH_MAX + 4];
    snprintf(fpath, sizeof fpath, "%u:%s", (unsigned)pdrv, full);

    FIL fil;
    if (f_open(&fil, fpath, FA_READ) != FR_OK) return MW_ERR_IO;
    FATFS* fs = fil.obj.fs;
#if FF_MAX_SS != FF_MIN_SS
    const uint32_t ss = fs->ssize;
#else
    const uint32_t ss = FF_MAX_SS;
#endif
    const FSIZE_t size = fil.obj.objsize;
    const uint32_t csize = fs->csize;
    const FSIZE_t bcs = (FSIZE_t)csize * ss;
    const uint64_t nclust = (size + bcs - 1) / bcs;

    // Walk the chain with f_lseek: an offset one sector into cluster k leaves
    // fil.clust on cluster k (FatFS stops on the cluster before at an exact
    // boundary). Neighbouring clusters are erased as one run.
    uint32_t run0 = 0, runn = 0;
    mw_err_t e = MW_OK;
    for (uint64_t k = 0; k < nclust && e == MW_OK; k++) {
        FSIZE_t ofs = (FSIZE_t)k * bcs + ss;
        if (ofs > size) ofs = size;
        if (f_lseek(&fil, ofs) != FR_OK) { e = MW_ERR_IO; break; }
        const DWORD clst = fil.clust;
        if (clst < 2 || clst >= fs->n_fatent) { e = MW_ERR_IO; break; }
        const uint32_t sect = (uint32_t)(fs->database + (LBA_t)(clst - 2) * csize);
        if (runn && sect == run0 + runn) { runn += csize; continue; }
        if (runn) e = sd_erase_sectors(run0, runn);
        run0 = sect;
        runn = csize;
    }
    if (e == MW_OK && runn) e = sd_erase_sectors(run0, runn);
    f_close(&fil);
    return e;
}

// Format (Settings > Format SD), 0.3.31 (owner's order, see hal.h):
// erase -> read back (blank?) -> random data over the whole card -> FAT.
// 1: all 0x00, 2: all 0xFF, 0: anything else.
static int sd_sector_kind(const uint8_t* s)
{
    const uint8_t v = s[0];
    if (v != 0x00 && v != 0xFF) return 0;
    const uint32_t w = v ? 0xFFFFFFFFu : 0u;
    const uint32_t* p = (const uint32_t*)s;        // the buffer is 4-aligned
    for (int i = 0; i < 512 / 4; i++)
        if (p[i] != w) return 0;
    return v ? 2 : 1;
}

#define MW_SD_RESEED_SECTORS (64u * 2048u)          // fresh TRNG every 64 MB

// prog() with the first Cancel noted in the report (0.3.32, debug page).
static bool sd_fmt_step(mw_sd_format_prog_fn prog, mw_sd_format_report_t* r, int stage, int pm)
{
    if (!prog) return true;
    const bool go = prog(stage, pm);
    if (!go && r->cancel_stage < 0) {
        r->cancel_stage = (int8_t)stage;
        r->cancel_permille = (int16_t)pm;
    }
    return go;
}

// Bus, clock and card of the current mount, for the debug page.
static void sd_fmt_card_info(mw_sd_format_report_t* r)
{
    const sdcard_type_t t = SDFS.cardType();
    r->card_type = t == CARD_MMC ? MW_SD_CARD_MMC : t == CARD_SD ? MW_SD_CARD_SDSC
                 : t == CARD_SDHC ? MW_SD_CARD_SDHC : MW_SD_CARD_UNKNOWN;
#if MW_SD_SDMMC
    sdmmc_card_t* card = sd_peek::card(SD_MMC);
    if (card) {
        r->bus = card->log_bus_width >= 2 ? MW_SD_BUS_SDMMC4 : MW_SD_BUS_SDMMC1;
        r->bus_khz = (uint32_t)card->real_freq_khz;
        for (int i = 0; i < 7 && card->cid.name[i]; i++) {
            const char c = card->cid.name[i];
            r->card_name[i] = (c >= 0x20 && c < 0x7F) ? c : '?';
        }
        r->card_mfg = (uint8_t)card->cid.mfg_id;
    }
#else
    r->bus = MW_SD_BUS_SPI;
    r->bus_khz = s_sd_hz / 1000u;
#endif
}

mw_err_t mw_sd_format_ex(mw_sd_format_prog_fn prog, mw_sd_format_report_t* rep)
{
    mw_sd_format_report_t r;
    memset(&r, 0, sizeof r);
    r.cancel_stage = -1;
    r.mkfs_fr = -1;
    r.mount_err = -1;
    if (rep) *rep = r;
    if (!s_sd_ready) return MW_ERR_IO;
    mw_sd_stream_close();
    if (s_wstream) (void)mw_sd_wstream_close();

    sd_fmt_card_info(&r);
    const uint8_t pdrv = sd_peek::pdrv(SDFS);
    if (pdrv >= FF_VOLUMES) {                       // no FatFS drive: delete the files
        if (rep) *rep = r;
        return sd_rm_tree("/", 0);
    }
    r.sectors = (uint32_t)SDFS.numSectors();
    const uint32_t n = r.sectors;

    // 64 sectors at a time in DMA-capable RAM (smaller when RAM is short).
    uint32_t blk = 64;
    uint8_t* buf = NULL;
    while (blk && !(buf = (uint8_t*)heap_caps_malloc(blk * 512, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL)))
        blk /= 2;
    if (!buf) { if (rep) *rep = r; return MW_ERR_MEMORY; }
    r.buf_sectors = blk;
    bool go = true;                                 // false after Cancel
    uint32_t t0 = millis();

    // 1. Erase, 256 MB per command.
    (void)sd_fmt_step(prog, &r, MW_SD_FMT_ERASE, 0);
    mw_err_t ee = n ? MW_OK : MW_ERR_NOT_SUPPORTED;
    for (uint32_t s = 0; s < n && ee == MW_OK;) {
        const uint32_t k = n - s < MW_SD_ERASE_CHUNK_ALL ? n - s : MW_SD_ERASE_CHUNK_ALL;
        ee = sd_erase_sectors(s, k, MW_SD_ERASE_CHUNK_ALL);
        r.erase_cmds++;
        if (ee != MW_OK) { r.erase_fail_at = s; break; }
        s += k;
        go = sd_fmt_step(prog, &r, MW_SD_FMT_ERASE, (int)((uint64_t)s * 1000 / n)) && go;
    }
    r.erased = (ee == MW_OK);
    r.erase_err = (int32_t)ee;
    r.ms_erase = millis() - t0;

    // 2. Read-back: blank everywhere (skipped when the erase did not run).
    if (r.erased && go) {
        t0 = millis();
        go = sd_fmt_step(prog, &r, MW_SD_FMT_VERIFY, 0);
        uint32_t s = 0;
        while (s < n && go) {
            const uint32_t k = n - s < blk ? n - s : blk;
            if (disk_read(pdrv, buf, (LBA_t)s, (UINT)k) != RES_OK) {
                if (!r.read_errors) r.first_read_error = s;
                r.read_errors++;
            } else {
                for (uint32_t i = 0; i < k; i++) {
                    const int kind = sd_sector_kind(buf + i * 512);
                    if (kind == 1) { r.zero_sectors++; continue; }
                    if (kind == 2) { r.ff_sectors++; continue; }
                    if (!r.nonblank) r.first_nonblank = s + i;
                    r.nonblank++;
                }
                r.checked += k;
            }
            s += k;
            go = sd_fmt_step(prog, &r, MW_SD_FMT_VERIFY, (int)((uint64_t)s * 1000 / n));
        }
        r.verified = (s >= n) && r.read_errors == 0;
        r.ms_verify = millis() - t0;
    }

    // 3. Random data over the whole card. The DRBG (ChaCha20) is seeded
    // from the hardware TRNG and takes 64 fresh TRNG bytes, health-tested,
    // every 64 MB.
    if (go) {
        t0 = millis();
        r.reseeds++;
        if (mw_random_reseed() != MW_RNG_OK) r.reseed_fails++;
        go = sd_fmt_step(prog, &r, MW_SD_FMT_RANDOM, 0);
        uint32_t s = 0, since = 0;
        while (s < n && go) {
            const uint32_t k = n - s < blk ? n - s : blk;
            mw_random_bytes(buf, k * 512);
            if (disk_write(pdrv, buf, (LBA_t)s, (UINT)k) != RES_OK) {
                if (!r.write_errors) r.first_write_error = s;
                r.write_errors++;
            } else {
                r.random_written += k;
            }
            s += k;
            since += k;
            if (since >= MW_SD_RESEED_SECTORS) {
                since = 0;
                r.reseeds++;
                if (mw_random_reseed() != MW_RNG_OK) r.reseed_fails++;
            }
            go = sd_fmt_step(prog, &r, MW_SD_FMT_RANDOM, (int)((uint64_t)s * 1000 / n));
        }
        r.random_full = (s >= n) && r.write_errors == 0;
        mw_memzero(buf, blk * 512);
        r.ms_random = millis() - t0;
    }
    heap_caps_free(buf);
    (void)disk_ioctl(pdrv, CTRL_SYNC, NULL);

    // 4. A new FAT volume, always (also after Cancel).
    t0 = millis();
    (void)sd_fmt_step(prog, &r, MW_SD_FMT_MKFS, 0);
    {
        const char drv[3] = { (char)('0' + pdrv), ':', '\0' };
        const UINT wlen = 32768;
        void* work = malloc(wlen);
        if (!work) { r.ms_mkfs = millis() - t0; if (rep) *rep = r; return MW_ERR_MEMORY; }
        const MKFS_PARM opt = { FM_ANY, 0, 0, 0, 0 };
        const FRESULT fr = f_mkfs(drv, &opt, work, wlen);
        free(work);
        r.mkfs_fr = (int32_t)fr;
        if (fr != FR_OK) { r.ms_mkfs = millis() - t0; if (rep) *rep = r; return MW_ERR_IO; }
    }
    (void)sd_fmt_step(prog, &r, MW_SD_FMT_MKFS, 1000);

    // Mount afresh, so the Arduino side sees the new volume.
    mw_sd_release();
    const mw_err_t me = mw_sd_init();
    r.mount_err = (int32_t)me;
    if (me == MW_OK) {
        const uint8_t pd = sd_peek::pdrv(SDFS);
        if (pd < FF_VOLUMES) {
            const char drv[3] = { (char)('0' + pd), ':', '\0' };
            FATFS* fs = NULL;
            DWORD nfree = 0;
            if (f_getfree(drv, &nfree, &fs) == FR_OK && fs) {
                r.fs_type = (uint8_t)fs->fs_type;
                r.cluster_bytes = (uint32_t)fs->csize * 512u;
                r.free_bytes = (uint64_t)nfree * fs->csize * 512u;
            }
        }
    }
    r.ms_mkfs = millis() - t0;
    if (rep) *rep = r;
    return me;
}

mw_err_t mw_sd_format(void)
{
    return mw_sd_format_ex(NULL, NULL);
}

#endif  // HAS_SD
#endif  // ARDUINO && !MW_HOST_BUILD
