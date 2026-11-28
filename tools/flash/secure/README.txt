ColdPunk firmware - SECURE BOOT + FLASH ENCRYPTION
=================================================

Built by build-secure for the keys in the project's keys/ folder:
  secure_boot_key_digest.txt       digest of the public signing key (what
                                   the chip holds after the first start)
  flash_encryption_key_sha256.txt  hash of the flash encryption key file
                                   (to recognise the right file)
  bootloader_sha256.txt, version.txt  recorded in keys/devices.txt

Files
  first/        signed images, NOT encrypted - only for secure-first-flash
  update/       signed AND encrypted images - for flash on a secured device
  esptool, espefuse (.exe)   Espressif's tools for the OS the build ran on
  secure-first-flash.bat/.sh  one time: burns the key, writes first/
  flash.bat/.sh               updates of an already secured device
  SHA256SUMS.txt              checksums of all images (checked by both)
  efuse-state.ps1, devices.ps1  helpers of the Windows scripts

Before the first time
  * The device must have been started with the NORMAL firmware once and
    gone through its first start: the wallet's own eFuse key (HMAC_UP) has
    to exist. After securing, the chip cannot read-protect a new key.
  * Write down the seed words of every wallet.
  * Keep copies of keys/ in two offline places. Lose them and the device
    can never be updated again; leak them and others can make firmware it
    will run.
  * The keys stay in the project's keys/ folder (or set COLDPUNK_KEYS);
    secure-first-flash needs flash_encryption_key.bin from there.

First time (IRREVERSIBLE)
  Windows:        secure-first-flash.bat COM5
  Linux / macOS:  ./secure-first-flash.sh /dev/ttyUSB0
  Type SECURE, then BURN when espefuse asks. After writing, the board
  restarts and its bootloader turns on secure boot and flash encryption:
  up to a minute with a dark screen - do NOT unplug it. Then it starts as
  usual. Wallets and settings are kept. The script asks for a name and
  records the device in keys/devices.txt.

Updates
  flash.bat COM5   /   ./flash.sh /dev/ttyUSB0          the firmware only
  flash.bat full COM5   /   ./flash.sh full /dev/ttyUSB0   + bootloader,
                                    partition table and otadata
  Always from a build-secure folder made with the same keys. Before writing
  the script checks that this folder's signing key digest and flash
  encryption key are the ones in keys/, shows the digest and asks you to
  compare it with Settings -> About -> "SB key" on the device. The
  bootloader is rewritten only with "full"; the script says when this
  folder's bootloader differs from the one recorded in keys/devices.txt.
  The secured chip refuses plain esptool writes ("flash encryption is
  enabled ... could brick"): the images in update/ are already encrypted,
  so the script writes them with --force after its own checks.
  A normal build (build.bat / build.sh) does not boot on a secured device.

What changes on the device
  * Only firmware signed with your key runs; the other two key digest
    slots are revoked.
  * Flash contents are encrypted (bootloader, partition table, otadata,
    firmware); the wallets stay sealed by the device's own eFuse key as
    before.
  * JTAG is off; the ROM download mode works only in its secure variant:
    writing is possible, reading the flash is not.
  * Settings -> Lock firmware updates still works; some of its eFuses
    are already burned or locked by the bootloader then.
  * The bootloader prints nothing (log level none): a device that does not
    start shows nothing on the serial port.

Flash layout (2026-11, tools/docs/flash_layouts.md)
  A secured chip cannot report its flash size or its partition table, so
  flash.sh / flash.bat ask for both: type them from Settings -> About on the
  device ("flash N MB, build X, table Y"; 0.3.6 and older: 16 and 8). A
  firmware for another flash size, one that does not fit the board's app0,
  and with "full" a table over the wallets are refused. The firmware-only
  update also writes otadata, so the device starts the new firmware even if
  it ran the second slot. esptool cannot verify in Secure Download Mode:
  check Settings -> Firmware check against elf_sha256.txt afterwards.
  secure-first-flash (chip not secured yet) reads both itself and records
  them in keys/devices.txt.

Update from the SD card (2026-11-28, tools/docs/sd_update.md)
  A folder built with keys\ (make-keys, then build-update) also holds
  sd\coldpunk-<version>-<board>.bin. write-sd.bat [E:] / write-sd.sh [card]
  checks it against SHA256SUMS.txt, copies it to <card>\update\ and
  compares the copy. On the device: Settings -> Update firmware from SD. It
  shows version, board, key and the SHA-256 the script printed, asks for the
  password, writes the second firmware slot and restarts; the new firmware
  stays after the first correct password, a restart before that brings the
  old one back. Only layouts with two slots (16, 8ab, 4ab).
  The one-slot layouts (8, 4) have no SD update (DANGEROUS: the firmware
  would overwrite itself); on a secured device every update is then a cable
  flash, and secure-first-flash asks for YES before it locks such a device.

Checks before flashing (2026-11-28, tools/docs/sd_update.md)
  flash.bat / flash.sh first read the chip's eFuses (works in Secure
  Download Mode): secure boot on, flash encryption on and a signing key
  digest not revoked, otherwise the encrypted images would not start -
  refused. The version on the device is typed (Settings -> About); an
  older one needs two codes. So are the account slots ("slots N" on the
  same page; Enter when an older firmware does not show them): fewer
  slots than on the device need two codes. secure-first-flash reads the not yet secured board
  like flash.sh of a plain build (firmware, version, board, storage) before
  it burns anything.
