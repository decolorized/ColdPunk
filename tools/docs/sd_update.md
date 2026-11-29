# Firmware update from the SD card (2026-11-28)

The device updates itself from a file on the SD card: it checks the file in
full, shows what it is, asks for the password, writes it into the second
firmware slot, reads it back, checks it again and restarts into it. The new
firmware stays only after the first correct password; a restart before that
brings the old one back.

Only the layouts with two firmware slots can do this: 16, 8ab, 4ab
(flash_layouts.md; configure names them 16, 8 and 4).

## One slot: UNSAFE, only at your own risk (2026-11-29)

The one-slot layouts 8 and 4 (configure: 8-1slot, 4-1slot) have no second
slot to write into: an update from the card overwrites the firmware that is
running it. A power cut or a crash in the middle leaves nothing that starts,
and there is no old firmware to fall back to. Since 2026-11-29 (owner) it is
still possible, at the user's own risk:

* configure marks these layouts UNSAFE and keeps one only after YES
  (anything else: the two-slot layout); the build and build-update warn.
* The device says the danger first (Settings, with the two-slot variant)
  and goes on only with "At my own risk"; it needs 50 % battery or USB, and
  after the password it asks once more.
* The file is read from the card into PSRAM and checked there exactly like
  a slot (signature, info, rules, then read back and checked again). Until
  then nothing in flash is touched; an error says so and leaves it.
* Then fw_update_esp32.cpp (overwrite_running) writes the copy over the
  running slot from IRAM: interrupts and watchdogs off, the other core
  stalled, the flash driver without the OS (as the panic handler writes a
  core dump). Sector 0, the image header, is erased first and written last,
  so an interrupted copy is no image at all. Every sector is read back and
  written again on a mismatch (not with flash encryption: the raw read is
  ciphertext). Then the chip restarts by itself; the screen does not change
  during the write (about a minute for 2 MB).
* No trial start and no rollback: the new firmware runs at once ("Firmware
  updated" after the start). If it does not start, only a cable flash helps.

Not tried on hardware: the flash functions are assumed in IRAM (the IDF
default) and not to refuse the running region without the OS functions;
the update needs PSRAM for the whole file. With a secured (secure boot)
one-slot device a failed update leaves it dark until flashed again by cable
with your keys; secure-first-flash asks for YES before it locks such a
device. The default is always the two-slot layout for the board's flash.

## Quick start

    ./configure.sh            # or configure.bat: board, flash layout, plain/secure
    ./make-keys.sh            # once: keys/ (signing key + flash encryption key)
    ./build-update.sh         # firmware + SD file
    # first time by cable:    firmware/<folder>/flash.sh  (secure: secure-first-flash.sh)
    # every later update:
    firmware/<folder>/write-sd.sh [/media/<user>/<card>]    # or write-sd.bat [E:]
    # on the device: Settings -> Update firmware from SD

## configure finds the board

`configure.sh` / `configure.bat` (asking) first look for the board on
every serial port (Linux `/dev/ttyUSB*`, `/dev/ttyACM*`, macOS
`/dev/cu.usbserial*`, `cu.usbmodem*`, `cu.wchusbserial*`, `cu.SLAB*`;
Windows every COM port), or only on `--detect PORT`; `--no-detect` skips
it. Read only - nothing is written, each board found restarts. For every
ESP32-S3 it shows: secured or not, the flash size, the partition table,
the ColdPunk it runs (version and board, from the firmware info read off
the board) and whether the storage holds wallets. The defaults follow the
board taken: its `MW_BOARD_*` (by `BOARD_NAME`), the two-slot layout for its
flash, `secure` for a secured chip. When the board has the one-slot table 4
with wallets, the two-slot 4 would put its storage over them: configure
says so and proposes 4-1slot (two slots then only after the seeds are on
paper and the board is erased); 8-1slot -> 8 keeps the wallets in place.

## Before flashing by cable

`flash.sh` / `flash.bat` (and `secure-first-flash`) read from the board,
before anything is written (`layout.sh` / `layout.ps1`, functions `saf_*`):

1. The security state (`esptool get-security-info`, works on a locked chip
   too). Secure boot or flash encryption on: a plain firmware would not
   start (and the chip would decrypt the plain image into garbage) -
   refused, use the secure folder or the SD update. Secure Download Mode:
   refused (the flash cannot be checked).
2. The flash size and the partition table (as before, flash_layouts.md).
3. Which slot the board starts (otadata) and that slot's firmware: the
   image header, then its first segment (the constants, DROM) is read and
   scanned for the firmware info - version, board, security epoch, layout.
   Nothing found: ColdPunk 0.3.6 or older, or another firmware.
4. Whether the storage holds wallets: its first 8 KB erased = empty.
5. This folder's firmware info (scanned in `coldpunk.bin`).

Refused: everything that would overwrite the wallets (as before) - except
when the storage on the board is EMPTY, then the table change only needs
YES. Shown and needing YES: another board (wrong pins: screen or buttons
may stay dead, the wallets stay but cannot be unlocked until the right
firmware is back), an older version (it may not read what the newer one
wrote), a lower security epoch, two slots -> one slot. Noted: the same
version, the board running slot 2 (after an SD update; the cable flash
starts slot 1 again). Nothing of the wallets is copied to the computer.

Before writing they print what the board is now (flash, plain or secure,
table, version, board, account slots) and offer a FULL BACKUP of the flash
(asked, Enter = yes) into `backups/` of the project (`COLDPUNK_BACKUPS`
elsewhere): `coldpunk-<date>-<mac>-<MB>mb-<before-...>.bin` and its
`.sha256`; configure does the same for the board it found, before anything
is chosen. On a chip with flash encryption the dump is ciphertext, still the
exact copy to write back (`esptool write-flash --force 0x0 <file>`); in
Secure Download Mode the ROM reads nothing, so there is no backup. The dump
holds the wallets sealed with the chip's eFuse key: useless without the
chip, but keep it like the device. A failed dump stops the flash.

Fewer account slots (2026-11-28): configure says so plainly and asks YES
(anything else keeps the board's number), flash.sh/.bat ask two codes, and
secure/flash asks for the number shown on the device (Settings -> About,
"slots N"; older firmware does not show it, Enter skips). A board whose
firmware has no `users` byte gets a YES warning with the default of its
table. The scripts cannot count the accounts: that is exactly what the
decoys hide.

After the start the firmware deletes only slots that are surely empty
(`decoy_sure` in wallet_store.c, called right before every removal, never
from the cache): the "u" file has a decoy size and the decoy mark of this
chip's eFuse key, and the "c" file is missing or exactly the
`MW_KI_STORE_STEP` random bytes a decoy gets. An unreadable file, a failed
HMAC or a grown container: the slot stays. The device may then keep more
slots than the firmware has and takes no new account until there are fewer;
nothing is lost. Host test: `test_extra_slots_only_sure_decoys_go`.

On the device the card update needs no confirmation code: every case that
could lose data or stop the device is refused outright (another board,
layout or number of slots, an older version, a lower epoch, an unknown key,
a file larger than the slot), and a new firmware that does not start goes
back to the old one (trial start). On a secured device the key is the one
in eFuse - what the bootloader itself checks.

Two levels of confirmation (2026-11-28): what is risky but loses nothing
needs YES; what can cost the wallets or cannot be undone needs TWO random
codes shown on the screen typed back (`lay_confirm_code`, `ConfirmCode`):
a table change that moves the storage, an unknown table, an older firmware,
the firmware type plain -> secure (secure-first-flash: OTP, encryption in
place on the next start) and a one-slot layout on a chip about to be
locked. A wrong code stops with nothing written.

A secured chip (`secure/flash.sh`, `.bat`) cannot be read: its eFuses are
checked instead - secure boot on, flash encryption on, a signing key digest
that is not revoked; otherwise the encrypted images would not start and it
is refused. The version on the device is typed (Settings -> About) and an
older one needs YES; the board this folder is for is shown next to the key
digest to compare.

## Account slots (USERS)

configure asks for the number of account slots (`USERS=` in
`coldpunk.conf`, 1 up to what the layout holds: 24, 4-1slot 12, 4 two).
Every slot is an account or a decoy of the same size, so a dump does not
show how many accounts there are; fewer slots leave more storage for the
key images of each, 1 means one account and no decoys. The build writes
`src/config/users_config.h` (not in git) for the layout configure chose;
it defines nothing for any other layout, and up to 3 slots every slot can
hold an account (`MW_USERS_MIN` = slots). The firmware info carries the
number (`users`, the former reserved byte): the flash scripts show it and
ask two codes when it goes down (the firmware then deletes surely empty
decoys only, accounts stay). From the card (2026-11-29) any number of
slots is taken: more are added as decoys at the first start; with fewer
the confirmation says "slots N -> M, only surely empty ones are removed,
the rest stay", and at the next unlock decoys_ensure deletes only the
decoys `decoy_sure` passes. Accounts and anything it cannot check stay, so
the real count goes down only as far as that allows. The device never
refuses such a file: a refusal (or a "you need at least N") would tell how
many slots hold something.

## The scripts

| Script | What it does |
|---|---|
| `configure.sh` / `configure.bat` | Looks for the board on all serial ports (above), then asks for the board (rewrites `board_config.h`: one `#define MW_BOARD_*` uncommented, a `.bak` next to it), the flash layout (16, 8, 4 two slots; 8-1slot, 4-1slot UNSAFE, kept only after YES), the type (`plain` or `secure`) and the build kind; saves `coldpunk.conf`. `--show` prints it, `--detect PORT` asks only that port, `--no-detect` none. Non-interactive: `configure.sh ES3C28P 8 secure [release]`. |
| `build.sh` / `build.bat` | As before; without arguments the layout and kind come from `coldpunk.conf`. With `keys/` the firmware carries the update key and the folder gets `sd/` and the write-sd scripts. |
| `build-secure.sh` / `.bat` | As before, plus `sd/` (the same signed image as `first/coldpunk.bin`). |
| `build-update.sh` / `.bat` | Builds per `coldpunk.conf` (plain = build, secure = build-secure); refuses without `keys/` or on a one-slot layout. |
| `write-sd.sh` / `write-sd.bat` (in the firmware folder) | Checks `sd/*.bin` against `SHA256SUMS.txt`, copies it to `<card>/update/`, reads the copy back and compares, prints the SHA-256 in the groups the device shows. |

`coldpunk.conf`, `board_config.h.bak` and `src/config/update_key.h` are in
`.gitignore`.

## The file

`sd/coldpunk-<version>-<board><suffix>.bin` is the app image made by
`esptool elf2image --secure-pad-v2` and signed by
`espsecure sign-data --version 2` with `keys/secure_boot_signing_key.pem`:

    [0, L)        the app image, L a multiple of 4096
    [L, L+4096)   the signature sector: 1-3 Secure Boot V2 blocks of 1216 bytes, then 0xFF

The block (little-endian): magic E7 02, 2 reserved, SHA-256 of [0, L) (32),
RSA-3072 modulus (384), e (4), R^2 mod n (384), -n^-1 mod 2^32 (4),
RSA-PSS signature (384, SHA-256, MGF1, salt 32), CRC-32 of the first 1196
bytes, 16 zeros. The key digest is SHA-256 of the 776 key bytes (what
Secure Boot burns into eFuse). The device's check (`src/wallet/fw_update.c`)
is an own implementation (Montgomery multiplication with the block's R^2
and -n^-1, e = 65537 only), tested against files signed by espsecure 5.3.1
(`tools/test/fw_vectors.h`, made by `gen_fw_vectors.py`).

Somewhere in the image is one `mw_fw_info_t` (80 bytes, magic `CPFWINFO`+8):
info version, security epoch, flash MB and A/B of the build, version
string, `BOARD_NAME`, end mark. The scan must find it exactly once; the code
that looks for it keeps the magic inverted.

## Which key

* **Secure boot on** (build-secure, after secure-first-flash): the digests
  in eFuse (every non-revoked SECURE_BOOT_DIGEST block) - exactly what the
  bootloader itself checks.
* **Secure boot off** (plain): the digest the build put into the firmware
  (`src/config/update_key.h`, generated from `keys/` before every build).
  A firmware built without `keys/` has no key: Settings says so, and the
  lock of the flashing (Settings) warns that the device then cannot be
  updated at all.

## Admission

In this order: an ESP32-S3 app image (0xE9, chip id 9) of whole 4 KB
sectors that fits the other slot (the signature sector too); a signature
block with a key of this device whose image hash matches and whose
signature verifies; one valid info; the same `BOARD_NAME`; the same layout
(flash MB and A/B); epoch not below this firmware's (`MW_FW_SECURITY_EPOCH`,
app_config.h); version above this one (numbers: 0.3.10 > 0.3.9). The same
version only after "Reinstall"; an older one never.

## On the device

Settings -> Update firmware from SD (boards with a card slot):

1. Refusal with the reason when there is no second slot or no key.
2. The list: `*.bin` in `/` and `/update` whose start is an app image that fits.
3. Step 1 reads the whole file and checks it - the flash is not touched.
   Any refusal is shown with its reason.
4. Confirmation: version old -> new, board, key (first 4 bytes), the SHA-256
   of the file in 4 lines of 4 groups ("compare with SHA256SUMS").
5. Battery below 30 % without USB: refused.
6. The account password (with the usual failed-attempt counter).
7. Step 2: the file once more from the card into the other slot
   (`esp_ota_*`, sequential erase; on a device with flash encryption the
   flash API encrypts), `esp_ota_end` (ESP-IDF's own image check), the slot
   read back and checked again; it must be exactly the file of step 1
   (same SHA-256). Any failure: the slot's first sector is erased, the old
   firmware is untouched.
8. `esp_ota_set_boot_partition`, a note in NVS (`mw_fw/pend`: from, to,
   slot), restart.

## Trial start and rollback

Both bootloaders have `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`. The firmware
defines `verifyRollbackLater()` = true, so the Arduino core does not confirm
a new image by itself. After the first correct password the shell calls
`mw_fw_boot_confirm()` (`esp_ota_mark_app_valid_cancel_rollback`) and shows
"Firmware updated: a -> b". A restart before that (a crash, a hang, a
power cut, or simply no login): the bootloader marks the new slot aborted
and starts the old firmware, which shows after the login that the new one
was not confirmed.

## Not done / not tried on hardware

* Not compiled for the device here (no Arduino core in this environment):
  `fw_update_esp32.cpp`, the settings screen and the login hook were only
  syntax-checked against stub headers.
* `esp_ota_end` accepting the padded, signed image on a plain build, and
  `esp_ota_write` encrypting by itself on a device with flash encryption.
* Two passes over the card plus one over the flash, each with two SHA-256
  in software: an estimate of 15-30 s for 2 MB, not measured.
* The security epoch is only compared, not burned into eFuse: a cable
  flash can still go back to an older firmware on a plain device.
* The PowerShell and batch scripts were written without a Windows machine
  to run them; the sh versions were run here (configure, update key,
  write-sd against a folder; configure's board search, flash.sh,
  secure/flash.sh and secure-first-flash.sh up to the eFuse step against
  an esptool stand-in serving flash images of every layout).
* The board search and the checks before flashing were not run against a
  real board: the otadata CRC is not checked (the highest valid sequence
  wins), and the info is looked for in the first image segment only.
