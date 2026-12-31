# Flash layouts (2026-11)

Five builds of the firmware, one per flash layout. A/B (two firmware slots,
needed for a safe update from the SD card) is the default for every size.

| layout | flash | firmware slots            | storage (wallets)         | most slots       | profile suffix |
|--------|-------|---------------------------|---------------------------|------------------|----------------|
| `16`   | 16 MB | app0 4 MB + app1 4 MB     | 0x410000, 8 MB (0x7F0000) | 24               | (none)         |
| `8ab`  | 8 MB  | app0 2 MB + app1 2 MB     | 0x410000, 3.9 MB          | 24               | `-8mb-ab`      |
| `8`    | 8 MB  | app0 4 MB                 | 0x410000, 3.9 MB          | 24               | `-8mb`         |
| `4ab`  | 4 MB  | app0 1.75 MB + app1 1.75 MB | 0x390000, 448 KB        | 2                | `-4mb-ab`      |
| `4`    | 4 MB  | app0 2 MB                 | 0x210000, 1.9 MB          | 12               | `-4mb`         |

NVS (0x9000, 20 KB: wallet directory, settings, password record) and otadata
(0xE000) are at the same place in all of them. In `16` the second slot is at
the very end of the flash; `8` is the table of firmware 0.3.x.

Sources of truth: `src/wallet/flash_layouts.c` (the device), `partitions*.csv`
(the Arduino build), `tools/flash/layouts.txt` (the flash scripts);
`tools/test/test_flash_layouts.c` checks that they agree. The binary tables
the code builds are byte for byte what gen_esp32part makes of the CSV files.

## How many accounts fit

An account slot (an account or a decoy, see security.md 4a) takes a 16 KB
directory file and a key image container of at least 64 KB: about 21 blocks
of 4 KB with the LittleFS overhead. Fixed: the key image reserve (192 KB =
48 blocks) and about 10 blocks of LittleFS metadata and settings files.

| layout            | storage blocks | slots | free blocks after the slots | key images in that room (234 B each) |
|-------------------|----------------|-------|-----------------------------|--------------------------------------|
| `16`              | 2032           | 16 (default) | ~1640                | ~27 000                              |
| `16`, USERS=24    | 2032           | 24    | ~1470                       | ~24 000                              |
| `16` from 0.3.x before the table update | 992 | 16 | ~600           | ~10 000                              |
| `8ab`, `8`        | 992            | 16 (default) | ~600                 | ~10 000                              |
| `8ab`, `8`, USERS=24 | 992         | 24    | ~430                        | ~7 000                               |
| `4`               | 496            | 12    | ~186                        | ~3 000                               |
| `4ab` (reserve 128 KB) | 112       | 2     | ~28                         | ~480 (+ ~280 in each 64 KB container) |

The number of accounts a device takes is MW_USERS_MIN..MW_USERS_SLOTS, fixed
per chip (src/config/app_config.h): 10..16 on 16 and 8 MB, 8..12 for `4`,
2 for `4ab` (two accounts, each with up to 64 seeds: the directory
file has a fixed size whatever the number of wallets; the key images of all
wallets of an account share its container). `8` and `8ab` have the same storage: as long as the firmware
fits 2 MB, `8` only gives up the safe update. If the firmware outgrows 2 MB,
`8ab` and `4` (and `4ab` above 1.75 MB) no longer build: the build stops with
"does not fit app0".

## What protects the wallets

On the device:
* A firmware built in the Arduino IDE with a smaller Tools > Flash Size
  than its layout (8 MB under the 16 MB table) stops at the start with a
  message naming the right setting: the image header (written by esptool
  from that menu) limits what ESP-IDF reads of the chip, the storage and
  app1 would be out of reach. build.bat sets it from the profile. If the
  bootloader itself refuses such an image, nothing in the firmware can show
  it: the serial log does.
* A firmware built for less flash than the board has stops at the start,
  before the settings or the storage are read or written, and names the
  layout to flash (ColdPunk.ino -> mw_shell_flash_check()).
* The storage is mounted with grow_on_mount: after the table update
  8 -> 16 the old LittleFS takes the whole new partition.
* When the storage does not mount, the storage areas of the other layouts
  are searched read only (above the running firmware's image, within the
  chip). Wallets found there are copied into this layout's storage, each
  file read back against its CRC; NVS "fsadopt" makes an interrupted copy
  start over, "fsadopted" marks the area as taken. The source is erased
  afterwards when no partition in use covers it (inside the running app0
  partition ESP-IDF refuses that: the copy stays until a firmware is written
  there). Found but not movable (the areas overlap, more slots than this
  build has, too big): nothing is formatted.
* The storage is never formatted while NVS holds a password record.
* Settings -> Update partition table: only from a known layout with the same
  nvs, otadata and storage start, the storage only growing, app0 running and
  fitting. A test write on a free sector first, then the table, read back
  (3 tries, else the old table written back). Off on devices with locked
  firmware updates (MW_PT_UPDATE_ON_LOCKED).
* Settings -> Firmware check: the image of each slot (checksum and hash) and
  the ELF SHA-256 to compare with elf_sha256.txt of the firmware folder.
* Before "Lock firmware updates": warnings for a build without the second
  slot, a smaller build, a table without the second slot.

In the flash scripts (layout.sh / layout.ps1):
* The board's flash size (esptool flash-id; typed in on a secured chip) must
  be the layout's: a bigger build does not boot, a smaller one is refused.
* The table on the board (read at 0x8000; typed in from Settings -> About on
  a secured chip) is compared with the new one: a storage moved over the
  wallets, shrunk at the same place, or under the new firmware is refused;
  any other change must be confirmed.
* Every image is checked by esptool after writing (MD5), except in Secure
  Download Mode, where Settings -> Firmware check does it after the restart.

## Key image storage: nearly full, full (2026-11)

The free space of the storage is shared: one account's container may grow
far beyond the others' (asymmetric). A container grows only while a reserve
stays free: at least MW_KI_STORE_RESERVE (192 KB, 128 KB on `4ab`), and at
least the largest container of ANOTHER slot plus 32 KB (MW_KI_DIR_MARGIN) -
a container is written to a temporary name first, so rewriting it needs its
whole size free. So no account can grow so far that another one could no
longer save. 2026-11: a container also grows only while, after the save,
the free space still holds a temporary copy of its NEW size (+32 KB): one
that grew by a lot in one save (a big import) can always save itself again.
A grown account therefore always saves at its size; what does not fit is a
growth, refused with the emergency mode (old file intact).

* Nearly full: fewer than MW_KI_LOW_LEFT (300) more key images fit
  (mw_ki_store_room). Shown once per opened wallet, after a sync or a
  signing, with the number left.
* Emergency mode (RAM only): ANY failed save - the storage is full
  (MW_ERR_TOO_MANY), no RAM for the buffers (MW_ERR_MEMORY), a write, rename
  or read fault (MW_ERR_IO) - leaves the old container as it was and the
  cache keeps working in RAM for the session (mw_ki_cache_ram_only,
  mw_ki_cache_ram_reason): the key images of the outputs export are there, a
  transaction can be signed - the way to move the funds out. Every failed
  save is shown on the screen with its reason (mw_ki_cache_ram_notice_take,
  "always notify"); the wallet menu says "Key images: RAM only"; closing asks
  first; what was not saved is gone at the close, the lock or power off (at
  a lock the message comes at the next open), so every session starts with a
  full export outputs again. The pending marks of what was signed in such a
  session are lost too: do not sign one transfer twice. The next sync tries
  the save again; once it works the mode ends.
* A container that cannot be READ at the open (a read fault, no RAM) - not
  one that is damaged or does not decrypt - opens the cache empty in the
  same mode, said at once, and this session never writes the file: its key
  images are all there after a reopen or a restart
  (mw_ki_cache_load_failed).
* At the wallet's open, a storage (or RAM) that takes no more key images is
  said before the first sync.

### Read and written in parts (2026-11)

The container is never held in RAM whole. It is decrypted and encrypted in
chunks of 4 KB (mw_gcm_stream_*, aes_gcm.h; the mbedTLS GCM of the device
when its stream gives the same bytes as the portable code at the first use)
and written to the temporary file of mw_fstore_wopen(); the seal header
(IV || tag) goes into its first 32 bytes at the end, then the file replaces
the old one by a rename. The format is unchanged (mw_unseal() opens it,
mw_seal() files open in parts). A save needs the section list first (the
header holds payload length and section count): it is kept from the open or
the last save (only while the file has the same size and seal header) and
read through again otherwise. The old container's tag must verify at the
end of the copy, or nothing is replaced. Entries read at the open count
only once the tag verified.

The synthetic IV of mw_seal() hashes the plaintext, which a stream cannot
know in advance: mw_seal_stream_begin() takes a commitment instead - SHA-256
over the old container's seal header, what is dropped or stripped, the
generation, the size and every byte of the open cache's sections.

RAM: the entries live in blocks of 256 (64 KB) that never move. The peak is
the open wallet's key images x 256 bytes plus about 16 KB (two chunks, the
GCM contexts, the section list); before, a save needed the entries plus the
old and new container twice (about 1 KB per key image). The room estimate
(mw_ki_store_room) counts RAM too: free PSRAM above MW_KI_RAM_MARGIN (512 KB,
for signing and the screen) in whole blocks plus the free slots of the last
block; `more` is the smaller of storage and RAM, and "nearly full" says which.

Capacity per account (one account using the whole storage, the others
empty): about half the free storage (a save writes the whole new container
before the old one goes; the 64 KB containers of the other slots stay), e.g.
16 MB: ~3 MB, ~13,000 key images. In RAM that is ~3.3 MB, ~5.8 MB with the
2 MB CryptoNight scratchpad and the margin: it fits 8 MB PSRAM.

## Passphrase remembered until the lock (2026-11)

A passphrase wallet opened with "Open passphrase" stays remembered until the
device locks (auto-lock, logout, user switch, power off): opening that
wallet again from the list goes straight to the passphrase wallet, without
the question. Only its private spend key is kept, in RAM
(mw_wallet_pp_ram_*, MW_PP_RAM_SLOTS = 4 wallets); nothing is written to
flash. In a passphrase session Back goes to the list (still remembered);
"Close Wallet" forgets the passphrase and opens the wallet without it - the
item is only there in a passphrase session. Deleting the wallet forgets it
too. A hint gives the passphrase wallet away: the hint warning says so.

## Assumptions not tested on hardware

* esp_littlefs of the core 3.3.11 has `grow_on_mount` and `read_only` and
  takes a hand-made `esp_partition_t` (conf.partition).
* The ROM SPI flash routines write the partition table sector (the test
  write checks it before the table is touched).
* esp_flash_get_physical_size() gives the real flash size (JEDEC ID).
* esptool `--after no-reset` leaves the chip in the ROM download mode after a
  stub session (the scripts call esptool several times).
* 4 / 8 MB boards have octal PSRAM (PSRAM=opi); quad PSRAM modules need
  PSRAM=enabled in sketch.yaml.
* The screens of the key image warnings and of the remembered passphrase
  (flows.cpp) are checked here only by a syntax pass against a stub of
  LVGL, not on a board.
* The key image container in parts: file_store_esp32.cpp (fopen "r+b" on
  the temporary LittleFS file for the seal header) and secure_storage.cpp
  are not compiled here; the mbedTLS stream is checked on the host against
  mbedTLS 2.28 only (the core's ESP-IDF has 3.x: the other #if branch). If
  the device's stream ever disagrees with the portable code, the portable
  code is used: correct, but slow for a large container.
