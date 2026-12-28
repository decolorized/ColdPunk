ColdPunk firmware
================

Files
  bootloader.bin   0x0       second-stage bootloader
  partitions.bin   0x8000    partition table (partitions.csv)
  boot_app0.bin    0xe000    selects the app partition
  coldpunk.bin     0x10000   the wallet firmware
  chrome-extension.zip (only with a firmware that does not hold the Chrome
                   extension itself, layout 16): written to 0xc00000, the
                   second firmware slot, when the board has no wallets
  SHA256SUMS.txt   checksums of the images and layout files (checked before flashing)
  layout.txt       the flash layout of this folder (16, 8ab, 8, 4ab or 4)
  layouts.txt      the five layouts; layout.sh / layout.ps1 check the board
  elf_sha256.txt   what Settings -> Firmware check shows after flashing
  esptool(.exe)    Espressif's flashing tool, for the OS the build ran on
  flash.bat        flashing on Windows
  flash.sh         flashing on Linux / macOS

Flashing
  1. Connect the board through its USB-UART port (CH340 / CP210x chip,
     UART0) - not the native USB the wallet uses for its HID link.
  2. Windows:        flash.bat            (or: flash.bat COM5)
     Linux / macOS:  ./flash.sh           (or: ./flash.sh /dev/ttyUSB0)
     Without a port esptool tries the ports itself.
  3. If 921600 baud fails, pass a lower speed: flash.bat COM5 460800

  If the board does not enter the bootloader by itself, hold BOOT, press and
  release RESET, release BOOT, and run the script again.

The wallets are kept
  Only the images above are written. The NVS partition (wallets,
  settings, password record) and the storage partition are not touched,
  exactly as with an upload from the Arduino IDE. Do not flash a "merged"
  16 MB image or run "erase-flash": that wipes the wallets.

Flash size and partition table (2026-11, tools/docs/flash_layouts.md)
  Before writing, the scripts read the board's flash size and the partition
  table on it. A firmware for another flash size is refused (a bigger one
  would not start; a smaller one would stop at the start), and so is a
  table that would put the storage or the firmware over the wallets. Any
  other change of the table is shown and needs YES. Build the layout that
  fits the board: build.bat release 8ab (or 16, 8, 4ab, 4).

Without the bundled esptool (e.g. a folder built on another OS), install
esptool v5 (pip install esptool); the scripts use it from PATH.

Update from the SD card (2026-11-28, tools/docs/sd_update.md)
  A folder built with keys\ (make-keys, then build-update) also holds
  sd\coldpunk-<version>-<board>.bin. write-sd.bat [E:] / write-sd.sh [card]
  checks it against SHA256SUMS.txt, copies it to <card>\update\ and
  compares the copy. On the device: Settings -> Update firmware from SD. It
  shows version, board, key and the SHA-256 the script printed, asks for the
  password, writes the second firmware slot and restarts; the new firmware
  stays after the first correct password, a restart before that brings the
  old one back. Only layouts with two slots (16, 8ab, 4ab).
  The one-slot layouts (8, 4) have no SD update: there it would overwrite
  the running firmware, and a power cut would leave nothing that starts -
  DANGEROUS, so it is not offered; every update by cable.

Checks before flashing (2026-11-28, tools/docs/sd_update.md)
  Before anything is written, flash.bat / flash.sh read from the board:
  its security state (a secured chip is refused: a plain firmware would
  not start), its flash and table, the slot it starts and the firmware in
  it (version, board, security epoch), and whether its storage holds
  wallets. Another board, an older version, a lower epoch or two slots ->
  one slot are shown and need YES; a table change over the wallets is
  refused (allowed with YES when the storage is empty). Nothing of the
  wallets is copied to the computer.
  Fewer account slots than the firmware on the board has: two codes.
  After the start the firmware deletes only slots it checks again and
  finds surely empty (its decoy mark, an unused container); an account or
  a slot it cannot check is never deleted.
