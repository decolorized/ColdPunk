#!/bin/sh
# Updates a SECURED ColdPunk device (secure boot + flash encryption already on)
# with the signed and encrypted images in update/ (Linux / macOS).
#
#   ./flash.sh                    the firmware only (0x10000, and otadata so that
#                                 the device starts it), port found by esptool
#   ./flash.sh /dev/ttyUSB0       this port
#   ./flash.sh /dev/ttyUSB0 460800    a lower speed, if 921600 fails
#   ./flash.sh full [port] [baud] also the bootloader, partition table and
#                                 otadata - only when this folder's bootloader
#                                 must replace the one on the device
#
# Before writing it checks, and stops on any mismatch:
#   * the images against SHA256SUMS.txt;
#   * that the keys this folder was built with are YOUR keys: the signing key
#     digest against keys/secure_boot_key_digest.txt and the flash
#     encryption key file against flash_encryption_key_sha256.txt
#     (keys folder: $COLDPUNK_KEYS, else keys/ next to this script, ../keys or
#     ../../keys; a key ZIP from the website has no digest file: then only the
#     flash key is checked and you confirm the digest on the device);
#   * keys/devices.txt (written by secure-first-flash): which bootloader the
#     device got, so "full" is suggested only when it changed;
#   * you confirm that the digest shown matches Settings -> About -> "SB key"
#     on the device.
# The chip is in Secure Download Mode: esptool runs without its stub, cannot
# read the flash and cannot tell an encrypted image from a plain one, so it
# refuses to write unless forced; the checks above are why --force is safe
# here. The wallets (NVS) and the storage partition are never touched.
#
# 2026-11-28, first of all the chip's eFuses (get-security-info): secure boot
# and flash encryption must be on and a signing key digest must be left,
# otherwise these images would not start - refused. The version on the
# device is typed (Settings -> About) and an older firmware needs YES; a
# one-slot layout is marked (no SD update).
#
# 2026-11, the flash layout (layout.sh, docs/flash_layouts.md): a secured
# chip cannot tell its flash size or show its partition table, so you type
# both from Settings -> About on the device ("flash N MB ... table X";
# 0.3.6 and older show neither: 16 MB, table 8). A build for more or less
# flash than the board, a firmware that does not fit the board's app0, and
# with 'full' a table over the wallets are refused; any other table change
# is shown and must be confirmed. esptool cannot check what it wrote here:
# after the restart Settings -> Firmware check shows the ELF SHA-256 to
# compare with elf_sha256.txt.
set -eu
cd "$(dirname "$0")"
here=$(pwd)
die() { echo "flash.sh: $*" >&2; exit 1; }
SCRIPT=flash.sh
. ./layout.sh
lay_load

FULL=0; PORT=""; BAUD=921600; n=0
for a in "$@"; do
    case "$a" in
        full) FULL=1 ;;
        *) n=$((n + 1)); if [ $n = 1 ]; then PORT=$a; else BAUD=$a; fi ;;
    esac
done

if [ -x ./esptool ] && ./esptool version >/dev/null 2>&1; then
    ESPTOOL=./esptool
elif command -v esptool >/dev/null 2>&1; then
    ESPTOOL=esptool
else
    die "no esptool here or in PATH (pip install esptool)"
fi

if command -v sha256sum >/dev/null 2>&1; then
    sha() { sha256sum "$1" | cut -d' ' -f1; }
    sha256sum -c --quiet SHA256SUMS.txt || die "the firmware files are damaged (SHA256SUMS.txt)"
else
    sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
    shasum -a 256 -c --quiet SHA256SUMS.txt || die "the firmware files are damaged (SHA256SUMS.txt)"
fi

# ---- the keys ----------------------------------------------------------------
if [ -n "${COLDPUNK_KEYS:-}" ]; then KEYS=$COLDPUNK_KEYS
elif [ -f "$here/keys/flash_encryption_key.bin" ]; then KEYS=$here/keys
elif [ -f "$here/../keys/flash_encryption_key.bin" ]; then KEYS=$here/../keys
else KEYS=$here/../../keys; fi
DIGEST=$(tr -d ' \r\n' < secure_boot_key_digest.txt)
[ -f "$KEYS/flash_encryption_key.bin" ] ||
    die "no flash_encryption_key.bin in $KEYS: put your key files into keys/ next to this script or set COLDPUNK_KEYS (the images are already signed; the keys only prove they are yours)"
if [ -f "$KEYS/secure_boot_key_digest.txt" ]; then
    [ "$(tr -d ' \r\n' < "$KEYS/secure_boot_key_digest.txt")" = "$DIGEST" ] ||
        die "this folder is signed with a DIFFERENT key than $KEYS - the device would not boot it"
else
    echo "Note: no secure_boot_key_digest.txt in $KEYS - the signing key is not checked here;"
    echo "      compare the digest with the device below."
fi
[ -f "$KEYS/flash_encryption_key.bin" ] || die "no $KEYS/flash_encryption_key.bin"
[ "$(sha "$KEYS/flash_encryption_key.bin")" = "$(tr -d ' \r\n' < flash_encryption_key_sha256.txt)" ] ||
    die "this folder is encrypted with a DIFFERENT flash encryption key than $KEYS"

# ---- the chip ---------------------------------------------------------------------
PORT_ARGS=""
[ -n "$PORT" ] && PORT_ARGS="--port $PORT"

# 0.3.6: a board without a USB-UART bridge is put into the ROM download mode
# by hand: hold BOOT, plug in or press RESET, release BOOT. The chip then
# already waits, and esptool must not reset it first - after "Flash only with
# BOOT" (DIS_FORCE_DOWNLOAD) a reset from the host may not bring it back into
# the download mode. So: talk to it as it is; only if nothing answers, let
# esptool reset it the usual way (USB-UART auto-reset).
BEFORE=no-reset
if ! saf_secinfo no-reset 2; then
    echo "Not in the download mode yet: esptool resets the board (or hold BOOT and press RESET, then run this again)."
    saf_secinfo default-reset 3 || die "cannot talk to the board (port? hold BOOT and press RESET)"
fi
# 2026-11-28: the images of update/ are signed AND encrypted for a chip with
# both on; on any other chip they would not start (the device stays dark).
# The flash of a secured chip cannot be read, so the eFuses are what is
# checked here (get-security-info works in Secure Download Mode too).
[ "$SI_SB" = 1 ] || die "secure boot is OFF on this chip: it is not a secured ColdPunk. These
images are encrypted for a secured chip and would not start here. Nothing
was written. First time: ./secure-first-flash.sh (burns eFuses, OTP);
or the flash.sh of a plain build."
[ "$SI_FE" = 1 ] || die "flash encryption is OFF on this chip (secure boot is on): these images are
encrypted and would not start. Nothing was written."
[ "$SI_DIGESTS" -ge 1 ] || die "no secure boot key digest that is not revoked: the chip would start no
signed image. Nothing was written."
echo "Chip: secure boot on, flash encryption on, $SI_DIGESTS signing key digest(s)$( [ "$SI_SDM" = 1 ] && echo ', Secure Download Mode (flash not readable)')."
BOARD_MB=""
if [ "$SI_SDM" = 0 ]; then lay_read_board || true; fi

# ---- the device registry -------------------------------------------------------
BL_SHA=$(tr -d ' \r\n' < bootloader_sha256.txt)
REG="$KEYS/devices.txt"
known_bl=""
if [ -f "$REG" ]; then
    known_bl=$(awk -F '\t' -v d="$DIGEST" '$1 !~ /^#/ && $3 == d { b = $4 } END { print b }' "$REG")
    [ -n "$known_bl" ] || echo "keys/devices.txt lists no device secured with these keys."
fi
if [ "$FULL" = 0 ] && [ -n "$known_bl" ] && [ "$known_bl" != "$BL_SHA" ]; then
    echo "Note: this folder's bootloader differs from the one recorded for your device."
    echo "      Only the firmware is written; the bootloader on the device keeps working."
    echo "      Run with 'full' only if the new bootloader is needed."
fi

# ---- the board's flash size and partition table -----------------------------------
lay_board_ask
printf 'Partition table on the device (Settings -> About: "table ..."; Enter: 8, as 0.3.6 and older): '
read -r CUR
CUR=${CUR:-8}
[ -n "$(lay_row "$CUR")" ] || die "unknown table '$CUR' (16, 8ab, 8, 4ab or 4)"
CUR_ST_OFF=$(lay_col "$CUR" 8); CUR_ST_SIZE=$(lay_col "$CUR" 9)
if [ "$FULL" = 1 ]; then lay_decide full "$BOARD_MB" first/coldpunk.bin
else lay_decide app "$BOARD_MB" first/coldpunk.bin; fi
saf_one_slot "On a secured chip a cut while writing leaves it dark until flashed again."

# ---- the version (the encrypted flash cannot be read: typed from the device) ------
saf_new first/coldpunk.bin
if [ "$NEW_N" = 1 ] && [ "$NEW_OK" = 1 ]; then
    echo "This folder: ColdPunk $NEW_VER for $NEW_BOARD (security epoch $NEW_EPOCH$( [ "$NEW_USERS" -gt 0 ] && echo ", $NEW_USERS account slots"))."
    printf 'Firmware version on the device (Settings -> About; Enter: skip the check): '
    read -r RUN_VER
    if [ -n "$RUN_VER" ]; then
        nv=$(saf_vnum "$NEW_VER"); rv=$(saf_vnum "$RUN_VER")
        [ "$rv" -gt 0 ] || die "'$RUN_VER' is not a version like 0.3.7"
        if [ "$nv" -lt "$rv" ]; then
            lay_confirm_code "DANGER: OLDER FIRMWARE: $RUN_VER -> $NEW_VER. An older firmware may not read
the wallets and settings the newer one wrote (it can refuse them or offer
to start over), and it lacks the newer one's fixes. Have the seed of every
wallet on paper."
        fi
    fi
    # 2026-11-28: the account slots, typed from the device as well (About
    # shows "slots N" since this version; Enter: an older one, not shown).
    if [ "$NEW_USERS" -gt 0 ]; then
        printf 'Account slots on the device (Settings -> About, "slots N"; Enter: not shown): '
        read -r RUN_USERS
        case "$RUN_USERS" in
            '') echo "Not compared: the device decides (it keeps every slot it cannot check)." ;;
            *[!0-9]*) die "'$RUN_USERS' is not a number" ;;
            *)
                if [ "$NEW_USERS" -lt "$RUN_USERS" ]; then
                    lay_confirm_code "DANGER: FEWER ACCOUNT SLOTS THAN IN THE FIRMWARE ON THE DEVICE: the
device's firmware has $RUN_USERS account slots, this one $NEW_USERS. After the start
the device deletes only slots it checks again and finds surely empty (its
own decoy mark, an unused container). An account, or a slot it cannot
check, is never deleted: the device then keeps more than $NEW_USERS slots and
takes no new account until there are fewer."
                elif [ "$NEW_USERS" -gt "$RUN_USERS" ]; then
                    echo "Account slots: $RUN_USERS -> $NEW_USERS (decoys are added at the first start)."
                fi ;;
        esac
    fi
fi

# ---- confirm ---------------------------------------------------------------------
echo
echo "  Signing key digest: $(printf %s "$DIGEST" | cut -c1-8)...$(printf %s "$DIGEST" | cut -c57-64)"
echo "  On the device: Settings -> About -> \"SB key\" must show the same."
[ "$NEW_N" = 1 ] && echo "  This firmware is for the board $NEW_BOARD: Settings -> About must name the same."
if [ "$FULL" = 1 ]; then
    echo "  Writing: bootloader, partition table, otadata and firmware."
else
    echo "  Writing: firmware and otadata (the device starts the new firmware)."
fi
printf 'Same digest (and board) on the device? Type y to write: '
read -r answer
[ "$answer" = "y" ] || [ "$answer" = "Y" ] || die "cancelled, nothing was written"

if [ "$FULL" = 1 ]; then
    set -- 0x0 update/bootloader.bin 0x8000 update/partitions.bin \
           0xe000 update/boot_app0.bin 0x10000 update/coldpunk.bin
else
    # otadata too: after an update from the SD card the device may run app1,
    # and would go on starting that one.
    set -- 0xe000 update/boot_app0.bin 0x10000 update/coldpunk.bin
fi
# shellcheck disable=SC2086
"$ESPTOOL" --chip esp32s3 $PORT_ARGS --baud "$BAUD" --no-stub \
    --before "$BEFORE" --after hard-reset \
    write-flash --force -u --flash-mode keep --flash-freq keep --flash-size keep "$@"

if [ "$FULL" = 1 ] && [ -f "$REG" ]; then
    # Remember the bootloader now on the device(s) with these keys.
    awk -F '\t' -v d="$DIGEST" -v b="$BL_SHA" 'BEGIN { OFS = "\t" } $1 !~ /^#/ && $3 == d { $4 = b } { print }' \
        "$REG" > "$REG.new" && mv "$REG.new" "$REG"
fi
echo "Done. The board restarts with the new firmware. Check it there:"
echo "Settings -> Firmware check, ELF SHA-256 = $(cut -c1-16 elf_sha256.txt 2>/dev/null)... (elf_sha256.txt)."
