#!/bin/sh
# Flashes the ColdPunk firmware in this folder (Linux / macOS).
#
#   ./flash.sh                  esptool finds the board's port itself
#   ./flash.sh /dev/ttyUSB0     this port
#   ./flash.sh /dev/ttyUSB0 460800    a lower speed, if 921600 fails
#
# The port: the board's USB-UART bridge (CH340 / CP210x) if it has one;
# otherwise the native USB in the ROM download mode - hold BOOT, plug in (or
# press RESET), release BOOT: "USB JTAG/serial debug unit" appears. Only the bootloader, the partition table and the
# program are written: the wallets (NVS) and the storage partition are kept,
# exactly as with an upload from the Arduino IDE.
#
# 2026-11, before anything is written (layout.sh, docs/flash_layouts.md): the
# board's real flash size (esptool flash-id) and the partition table on it
# are read and compared with the layout of this folder (layout.txt). A build
# for more or for less flash than the board has is refused; so is a table
# that would put the storage or the firmware over the wallets on the board.
# Any other change of the table is shown and must be confirmed. esptool
# checks every image after writing (MD5 of the flash against the file) and
# fails when one differs; after the restart Settings -> Firmware check
# shows the ELF SHA-256 to compare with elf_sha256.txt.
#
# 2026-11-28, also before anything is written: the chip's security state
# (a secured chip is refused: a plain firmware would not start on it), the
# slot the board starts and the firmware in it (read back: its version,
# board and security epoch), and whether the storage holds wallets. Another
# board, an older version or a lower epoch is shown and needs YES; a table
# change over an EMPTY storage is allowed (nothing to lose). The wallets are
# never copied to this computer.
#
# Uses ./esptool from this folder, or esptool (v5) from PATH.
set -eu
cd "$(dirname "$0")"
SCRIPT=flash.sh
. ./layout.sh
lay_load

if [ -x ./esptool ] && ./esptool version >/dev/null 2>&1; then
    ESPTOOL=./esptool
elif command -v esptool >/dev/null 2>&1; then
    ESPTOOL=esptool
elif command -v esptool.py >/dev/null 2>&1; then
    ESPTOOL=esptool.py
else
    echo "flash.sh: no esptool here or in PATH (pip install esptool)" >&2
    exit 1
fi

# The images must be the ones the build wrote.
if [ -f SHA256SUMS.txt ]; then
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c --quiet SHA256SUMS.txt
    else
        shasum -a 256 -c --quiet SHA256SUMS.txt
    fi || { echo "flash.sh: the firmware files are damaged (SHA256SUMS.txt)" >&2; exit 1; }
fi

PORT_ARGS=""
[ -n "${1:-}" ] && PORT_ARGS="--port $1"
BAUD=${2:-921600}

# 0.3.6: a board without a USB-UART bridge is put into the ROM download mode
# by hand: hold BOOT, plug in or press RESET, release BOOT. The chip then
# already waits, and esptool must not reset it first - after "Flash only with
# BOOT" (DIS_FORCE_DOWNLOAD) a reset from the host may not bring it back into
# the download mode. So: talk to it as it is; only if nothing answers, let
# esptool reset it the usual way (USB-UART auto-reset).
BEFORE=no-reset
if ! saf_secinfo no-reset 2; then
    echo "Not in the download mode yet: esptool resets the board (or hold BOOT and press RESET, then run this again)."
    saf_secinfo default-reset 3 || lay_die "cannot talk to the board (port? hold BOOT and press RESET)"
fi

# 2026-11-28 (layout.sh, saf_*): a secured chip takes no plain firmware; then
# what the board has - its flash, its partition table, which slot it starts,
# the firmware there (version, board, security epoch from its info) and
# whether its storage holds wallets - against this folder. Anything that can
# cost the wallets is refused; anything risky is shown and needs YES.
saf_plain_chip
lay_probe
saf_running
saf_now
saf_new coldpunk.bin
saf_judge
lay_decide full "$BOARD_MB" coldpunk.bin
saf_warn
saf_one_slot

# 0.3.58: the Chrome extension, when this firmware does not hold it itself:
# only on a board without wallets, into the second firmware slot (what was
# there is lost). The device takes it into its storage after the first login.
EXT_ARGS=""
if [ -f chrome-extension.zip ] && [ "$LAYOUT" = 16 ] && [ "${ST_EMPTY:-}" = 1 ]; then
    EXT_ARGS="$(printf '0x%x' "$(lay_col "$LAYOUT" 6)") chrome-extension.zip"
    echo "The storage is empty: the Chrome extension is written too."
fi

# shellcheck disable=SC2086
"$ESPTOOL" --chip esp32s3 $PORT_ARGS --baud "$BAUD" \
    --before "$BEFORE" --after hard-reset \
    write-flash -z --flash-mode keep --flash-freq keep --flash-size keep \
    0x0 bootloader.bin \
    0x8000 partitions.bin \
    0xe000 boot_app0.bin \
    0x10000 coldpunk.bin $EXT_ARGS

echo "Written and verified (esptool compared every image with the flash)."
echo "Done. The board restarts with the new firmware; Settings -> Firmware check"
echo "shows the ELF SHA-256 to compare with elf_sha256.txt."
