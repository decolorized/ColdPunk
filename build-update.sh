#!/bin/sh
# ColdPunk: builds the firmware together with the file for an update from the
# SD card (2026-11-28, docs/sd_update.md), of the type configure.sh chose.
#
#   ./build-update.sh                      as in coldpunk.conf (configure.sh)
#   ./build-update.sh [release|debug] [16|8ab|4ab] [plain|secure] [serial,hid,sd,camera]
#
# plain  = build.sh, secure = build-secure.sh (Secure Boot V2 and flash
# encryption). Both put sd/coldpunk-<version>-<board>.bin and write-sd.sh /
# write-sd.bat into the firmware folder. Needs keys/ (make-keys.sh, once):
# the file is signed with keys/secure_boot_signing_key.pem and the firmware
# carries that key's digest, so a device takes only files signed with it.
# The first install is always by cable (flash.sh, or secure-first-flash.sh);
# every later one can come from the card. Only layouts with two firmware
# slots (16, 8ab, 4ab) can be updated from the card.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in -h|--help) sed -n '2,17p' "$0"; exit 0 ;; esac
. tools/build/lib.sh
SCRIPT=build-update.sh
ROOT=$(pwd)
cp_conf
cp_keys_dir
kind=; layout=; type=; links=
for a in "$@"; do
    case "$a" in
        release|debug)     kind=$a ;;
        16|8ab|8|4ab|4)    layout=$a ;;
        plain|secure)      type=$a ;;
        *) n=$(cp_links_norm "$a") && [ -n "$n" ] ||
               die "unknown argument '$a' (release|debug, 16|8ab|4ab, plain|secure, links serial,hid,sd,camera)"
           links="${links:+$links,}$n" ;;
    esac
done
kind=${kind:-${CONF_KIND:-release}}
layout=${layout:-${CONF_LAYOUT:-16}}
type=${type:-${CONF_TYPE:-plain}}
case "$layout" in
    # 2026-11-29 (owner): one slot - built, at the user's own risk; the
    # device says the danger and asks twice before it writes.
    8|4) echo "WARNING: UNSAFE - layout $layout has ONE firmware slot: the device writes this update"
         echo "         OVER the running firmware. A power cut then (about a minute) and nothing"
         echo "         starts: cable flash only. No way back. Safe: ${layout}ab (two slots)." ;;
esac
[ -f "$SB_KEY" ] || die "no $SB_KEY - run ./make-keys.sh once first (the SD update needs the signing key)"
echo "SD update build: $type, layout $layout, $kind${links:+, links $links}"
if [ "$type" = secure ]; then
    exec ./build-secure.sh "$kind" "$layout" ${links:+"$links"}
fi
exec ./build.sh "$kind" "$layout" ${links:+"$links"}
