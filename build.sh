#!/bin/sh
# ColdPunk: builds the firmware on Linux / macOS. Everything the build needs
# is downloaded into ./toolchain next to this script - arduino-cli, the ESP32
# core with its compilers, the libraries and esptool - nothing is installed
# into the system or the home folder. The first build downloads about 1.5 GB;
# later builds reuse it.
#
#   ./build.sh            release build (sketch.yaml profile "coldpunk")
#   ./build.sh debug      core log at Info level ("coldpunk-debug")
#   ./build.sh hid,sd     the wallet's links with the PC (2026-11-28): any of
#                         serial, hid, sd, camera, audio, ble; default hid,sd,camera,audio (no serial, no ble)
#   ./build.sh logo=lz4   the Monero logo (2026-11-30): auto (default: the
#                         uncompressed sticker if the slot has room, else lz4, else svg),
#                         raw, lz4, svg or none; also LOGO= in coldpunk.conf
#
# The flash layout (2026-11, docs/flash_layouts.md) is one more argument:
#   16 (default)  16 MB, two firmware slots      8ab  8 MB, two slots
#   8             8 MB, one slot                 4ab  4 MB, two slots
#   4             4 MB, one slot
# e.g. "./build.sh release 8ab", "./build.sh 8ab" or "./build.sh debug 4ab serial,hid". The build checks that the
# firmware fits the layout; the flash scripts of the result refuse a board
# with another flash size and any table that would overwrite the wallets.
#
# The board is the one selected in board_config.h. The result goes to
# firmware/ColdPunk-<version>-<board>[-debug][-hid+sd...][-8mb-ab|...]/: the images, esptool and
# flash.sh / flash.bat, which flash the board without touching the wallets.
#
# With keys/ (make-keys.sh) the folder also holds sd/coldpunk-<version>-
# <board>.bin, the signed file for an update from the SD card, and
# write-sd.sh / write-sd.bat, which copy it to a card (docs/sd_update.md).
# Without arguments the board, layout and build of configure.sh are used.
#
# See also build-idf-bootloader.sh, build-secure.sh and build-update.sh.
# Needs: curl (or wget), tar, sha256sum (or shasum).
set -eu
cd "$(dirname "$0")"
case "${1:-}" in -h|--help) sed -n '2,34p' "$0"; exit 0 ;; esac
. tools/build/lib.sh
cp_init build.sh "$@"

cp_arduino_cli
cp_esptool
cp_commit
cp_board_version
NAME="ColdPunk-$VERSION-$BOARD$SUFFIX"
echo "Building $NAME (profile $PROFILE, flash layout $LAYOUT)"
cp_arduino_build

cp_out "$NAME"
cp "$BUILD/ColdPunk.ino.bootloader.bin" "$OUT/bootloader.bin"
cp "$BUILD/ColdPunk.ino.partitions.bin" "$OUT/partitions.bin"
cp "$BUILD/boot_app0.bin"               "$OUT/boot_app0.bin"
cp "$BUILD/ColdPunk.ino.bin"            "$OUT/coldpunk.bin"
cp "$ESPTOOL"                           "$OUT/esptool"
cp "$ET_DIR/LICENSE"                    "$OUT/esptool-LICENSE.txt"
cp tools/flash/flash.sh tools/flash/flash.bat tools/flash/README.txt "$OUT/"
cp_layout_files
cp_ext_zip
chmod +x "$OUT/flash.sh" "$OUT/esptool"
# 2026-11-28: with keys/ the file for an update from the SD card as well
# (signed; the firmware above carries the key that checks it).
SD_FILE=
if [ "$UPDATE_KEY" = 1 ] && [ "$AB" = 1 ]; then
    W="$TC/sd/$PROFILE"; rm -rf "$W"; mkdir -p "$W"
    cp_sign_app "$W"
    cp_sd_package "$W/coldpunk.bin"
fi
cp_sums "$OUT" bootloader.bin partitions.bin boot_app0.bin coldpunk.bin layout.txt layouts.txt layout.sh layout.ps1 $SD_FILE $EXT_ZIP

echo
echo "Done: firmware/$NAME"
echo "Flash: firmware/$NAME/flash.sh [port]   (wallets are kept)"
[ -n "$SD_FILE" ] && echo "SD update: firmware/$NAME/write-sd.sh [card folder]   ($SD_FILE)"
[ "$CONF_TYPE" = secure ] && echo "NOTE: coldpunk.conf says 'secure': build-secure.sh (or build-update.sh) builds that type."
exit 0
