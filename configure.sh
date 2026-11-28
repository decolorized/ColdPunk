#!/bin/sh
# ColdPunk: chooses what the build scripts build (2026-11-28) - the board,
# the flash layout and the firmware type - and remembers it in coldpunk.conf.
#
#   ./configure.sh                          asks (Enter keeps the current value)
#   ./configure.sh BOARD LAYOUT TYPE [KIND] e.g. ./configure.sh ES3C28P 16 secure
#   ./configure.sh --show                   prints the current choice
#   ./configure.sh --detect [PORT]          reads the flash size of a board on
#                                           USB (esptool flash-id) and asks
#
# BOARD   one of the MW_BOARD_* of board_config.h (written into that file:
#         exactly one #define stays uncommented)
# LAYOUT  16 (16 MB, two firmware slots)   8ab (8 MB, two slots)
#         8  (8 MB, one slot)               4ab (4 MB, two slots)
#         4  (4 MB, one slot)
#         Two slots (A/B) are needed for the update from the SD card and a
#         safe update at all once flashing is locked. The layout must match
#         the flash chip of the board; a smaller one runs but wastes flash.
# TYPE    plain   the usual firmware (build.sh); flashing by cable keeps
#                 working, nothing is burned into the chip
#         secure  Secure Boot V2 + flash encryption (build-secure.sh): the
#                 first flash (secure-first-flash) burns eFuses - OTP,
#                 IRREVERSIBLE - and from then on the chip runs only firmware
#                 signed with keys/ and keeps the flash encrypted
# KIND    release (default), debug or hid
#
# build.sh, build-secure.sh and build-update.sh take the layout and the kind
# from coldpunk.conf when they are not given on the command line;
# build-update.sh also the type.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in -h|--help) sed -n '2,29p' "$0"; exit 0 ;; esac
. tools/build/lib.sh
SCRIPT=configure.sh
ROOT=$(pwd)
CONF="$ROOT/coldpunk.conf"
BC="$ROOT/board_config.h"

# The boards: "NAME|header file|comment" from the selector of board_config.h.
boards() {
    awk '
        /^[[:space:]]*(\/\/)?[[:space:]]*#define[[:space:]]+MW_BOARD_/ {
            line = $0; sub(/^[[:space:]]*(\/\/)?[[:space:]]*#define[[:space:]]+MW_BOARD_/, "", line)
            name = line; sub(/[^A-Za-z0-9_].*$/, "", name)
            cmt = ""; if (index(line, "//")) { cmt = substr(line, index(line, "//") + 2); sub(/^[[:space:]]+/, "", cmt) }
            if (!(name in seen)) { seen[name] = 1; order[++n] = name; comment[name] = cmt }
            next
        }
        /defined\(MW_BOARD_/ {
            s = $0; sub(/.*defined\(MW_BOARD_/, "", s); sub(/\).*/, "", s); want = s; next
        }
        /#[[:space:]]*include[[:space:]]+"boards\// {
            if (want != "") { f = $0; sub(/.*"boards\//, "", f); sub(/".*/, "", f); file[want] = f; want = "" }
        }
        END { for (i = 1; i <= n; i++) print order[i] "|" file[order[i]] "|" comment[order[i]] }
    ' "$BC"
}

board_current() {
    sed -n 's/^[[:space:]]*#define[[:space:]]\{1,\}MW_BOARD_\([A-Za-z0-9_]*\).*/\1/p' "$BC" | head -n 1
}

board_desc() {  # board_desc HEADER: BOARD_NAME of boards/HEADER
    [ -n "$1" ] && [ -f "$ROOT/boards/$1" ] &&
        sed -n 's/^#define[[:space:]]\{1,\}BOARD_NAME[[:space:]]\{1,\}"\([^"]*\)".*/\1/p' "$ROOT/boards/$1" | head -n 1
}

# Writes board_config.h with only BOARD uncommented (a backup next to it).
board_set() {
    boards | cut -d'|' -f1 | grep -qx "$1" || die "unknown board '$1' (see ./configure.sh --show)"
    awk -v want="$1" '
        /^[[:space:]]*(\/\/)?[[:space:]]*#define[[:space:]]+MW_BOARD_/ {
            line = $0; sub(/^[[:space:]]*(\/\/)?[[:space:]]*/, "", line)
            name = line; sub(/^#define[[:space:]]+MW_BOARD_/, "", name); sub(/[^A-Za-z0-9_].*$/, "", name)
            print (name == want ? "" : "// ") line
            next
        }
        { print }
    ' "$BC" > "$BC.new"
    cmp -s "$BC.new" "$BC" && { rm -f "$BC.new"; return 0; }
    cp "$BC" "$BC.bak"
    mv "$BC.new" "$BC"
}

show() {
    cp_conf
    echo "Board:  $(board_current) (board_config.h)"
    echo "Layout: ${CONF_LAYOUT:-16 (default)}"
    echo "Type:   ${CONF_TYPE:-plain (default)}"
    echo "Build:  ${CONF_KIND:-release (default)}"
    echo
    echo "Boards in board_config.h:"
    boards | while IFS='|' read -r n f c; do
        d=$(board_desc "$f" || true)
        printf '  %-22s %s%s\n' "$n" "${d:-$f}" "${c:+  ($c)}"
    done
}

write_conf() {  # write_conf BOARD LAYOUT TYPE KIND
    case "$2" in 16|8ab|8|4ab|4) ;; *) die "unknown layout '$2' (16, 8ab, 8, 4ab, 4)" ;; esac
    case "$3" in plain|secure) ;; *) die "unknown type '$3' (plain or secure)" ;; esac
    case "$4" in release|debug|hid) ;; *) die "unknown build '$4' (release, debug, hid)" ;; esac
    board_set "$1"
    {
        echo "# Written by configure.sh / configure.bat. The board itself is the"
        echo "# uncommented #define of board_config.h; BOARD here is for reference."
        echo "BOARD=$1"
        echo "LAYOUT=$2"
        echo "TYPE=$3"
        echo "KIND=$4"
    } > "$CONF"
    echo
    echo "Saved: board $1, layout $2, type $3, build $4 (coldpunk.conf, board_config.h)."
    case "$2" in 8|4) echo "NOTE: layout $2 has one firmware slot: no update from the SD card." ;; esac
    echo
    echo "Next:"
    [ -f "$ROOT/keys/secure_boot_signing_key.pem" ] || [ -n "${COLDPUNK_KEYS:-}" ] ||
        echo "  ./make-keys.sh          once: the signing key (SD update) and the flash encryption key"
    if [ "$3" = secure ]; then
        echo "  ./build-update.sh       firmware + SD file (= build-secure.sh)"
        echo "  first time: firmware/<folder>/secure-first-flash.sh   (burns eFuses, IRREVERSIBLE)"
    else
        echo "  ./build-update.sh       firmware + SD file (= build.sh with keys/)"
        echo "  first time: firmware/<folder>/flash.sh   (by cable)"
    fi
    echo "  later: firmware/<folder>/write-sd.sh [card folder], then on the device"
    echo "         Settings -> Update firmware from SD"
}

# ask PROMPT DEFAULT: the answer (DEFAULT on Enter).
ask() {
    printf '%s [%s]: ' "$1" "$2" >&2
    read -r a || a=
    echo "${a:-$2}"
}

detect_mb() {  # detect_mb [PORT]: DETECTED_MB from esptool flash-id
    cp_init configure.sh release >/dev/null
    cp_esptool
    echo "Reading the flash chip (hold BOOT and press RESET if it does not connect)..."
    if [ -n "${1:-}" ]; then out=$("$ESPTOOL" --chip esp32s3 --port "$1" flash-id 2>&1) || true
    else out=$("$ESPTOOL" --chip esp32s3 flash-id 2>&1) || true; fi
    DETECTED_MB=$(echo "$out" | sed -n 's/.*[Ff]lash size: *\([0-9]*\)MB.*/\1/p' | head -n 1)
    if [ -n "$DETECTED_MB" ]; then echo "The board has $DETECTED_MB MB of flash."
    else echo "Could not read the flash size:"; echo "$out" | tail -n 5; fi
}

DETECTED_MB=
case "${1:-}" in
    --show) show; exit 0 ;;
    --detect) detect_mb "${2:-}"; shift $# ;;
esac

if [ $# -ge 3 ]; then
    write_conf "$1" "$2" "$3" "${4:-release}"
    exit 0
fi
[ $# -eq 0 ] || die "give BOARD LAYOUT TYPE [KIND], or nothing to be asked (--help)"

# ---- interactive -----------------------------------------------------------------
cp_conf
cur=$(board_current)
echo "1. Board"
i=0
boards > "$ROOT/.configure.boards"
while IFS='|' read -r n f c; do
    i=$((i + 1))
    d=$(board_desc "$f" || true)
    mark=" "; [ "$n" = "$cur" ] && mark="*"
    printf ' %s %2d  %-22s %s%s\n' "$mark" "$i" "$n" "${d:-$f}" "${c:+  ($c)}"
done < "$ROOT/.configure.boards"
a=$(ask "Number or name" "$cur")
case "$a" in
    *[!0-9]*|'') board=$a ;;
    *) board=$(sed -n "${a}p" "$ROOT/.configure.boards" | cut -d'|' -f1) ;;
esac
rm -f "$ROOT/.configure.boards"
[ -n "$board" ] || die "no board $a"

echo
echo "2. Flash layout (the size of the flash chip; two slots = SD update)"
echo "   16   16 MB, two firmware slots      8ab  8 MB, two slots"
echo "   8     8 MB, one slot                4ab  4 MB, two slots"
echo "   4     4 MB, one slot"
def=${CONF_LAYOUT:-16}
case "$DETECTED_MB" in 16) def=16 ;; 8) def=8ab ;; 4) def=4ab ;; esac
[ -z "$DETECTED_MB" ] && echo "   (./configure.sh --detect [PORT] reads the size from a board on USB)"
layout=$(ask "Layout" "$def")
if [ -n "$DETECTED_MB" ]; then
    case "$layout" in 16) m=16 ;; 8|8ab) m=8 ;; *) m=4 ;; esac
    [ "$m" = "$DETECTED_MB" ] || echo "NOTE: the board has $DETECTED_MB MB, the layout is for $m MB."
fi

echo
echo "3. Firmware type"
echo "   plain    usual firmware; the chip stays as it is (flashing by cable keeps working)"
echo "   secure   Secure Boot V2 + flash encryption: the first flash burns eFuses"
echo "            (one-time, IRREVERSIBLE); then only firmware signed with keys/ runs"
type=$(ask "Type" "${CONF_TYPE:-plain}")
if [ "$type" = secure ] && [ "${CONF_TYPE:-}" != secure ]; then
    echo "NOTE: lose keys/ and a secured device can never be updated again. Keep two offline copies."
fi

echo
kind=$(ask "4. Build (release, debug, hid)" "${CONF_KIND:-release}")
write_conf "$board" "$layout" "$type" "$kind"
