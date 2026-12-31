#!/bin/sh
# ColdPunk: chooses what the build scripts build (2026-11-28) - the board,
# the flash layout and the firmware type - and remembers it in coldpunk.conf.
#
#   ./configure.sh                          asks (Enter keeps the current value)
#   ./configure.sh BOARD LAYOUT TYPE [KIND [USERS [LINKS]]]  e.g. ./configure.sh ES3C28P 8 secure
#   ./configure.sh --show                   prints the current choice
#   ./configure.sh --detect [PORT]          only this port is asked for the board
#   ./configure.sh --no-detect              asks without looking for the board
#
# 2026-11-28: when asking, configure first looks for the board on every
# serial port (/dev/ttyUSB*, ttyACM*, cu.usbserial*, cu.usbmodem*, ...): its
# flash size, its partition table, the ColdPunk it runs (version, board) and
# whether its storage holds wallets. Nothing is written; each board found
# restarts. The defaults follow it: that board, and the TWO-SLOT layout for
# its flash - unless that layout would cover the wallets of a one-slot table
# on the board (then it says so and proposes the one-slot layout it has).
#
# BOARD   one of the MW_BOARD_* of board_config.h (written into that file:
#         exactly one #define stays uncommented)
# LAYOUT  16       16 MB, two firmware slots
#         8        8 MB, two slots (the build scripts call it 8ab)
#         4        4 MB, two slots (4ab)
#         8-1slot  8 MB, one slot  (8 in the build scripts)  DANGEROUS
#         4-1slot  4 MB, one slot  (4)                       DANGEROUS
#         Two slots (A/B) are needed for the update from the SD card and a
#         safe update at all once flashing is locked. With one slot an
#         update from the card would overwrite the running firmware - a
#         power cut leaves nothing that starts - so it is not offered there:
#         every update by cable. The layout must match the flash chip.
# TYPE    plain   the usual firmware (build.sh); flashing by cable keeps
#                 working, nothing is burned into the chip
#         secure  Secure Boot V2 + flash encryption (build-secure.sh): the
#                 first flash (secure-first-flash) burns eFuses - OTP,
#                 IRREVERSIBLE - and from then on the chip runs only firmware
#                 signed with keys/ and keeps the flash encrypted
# KIND    release (default) or debug (the core log)
# LINKS   (2026-11-28) the wallet's links with the PC, each on or off:
#         serial (mwlink over a USB COM port), hid (USB HID, MoneroPunkSigner),
#         sd (files on the microSD card), camera (animated QR scanned with
#         the camera, Feather; the address / view key QR codes stay). A list like hid,sd,camera,audio (the default: all
#         but serial). sd and camera need a board with the card slot / camera.
#         "qr" is the old name of camera. audio (0.3.38): the sound exchange
#         (speaker + microphone, only boards with a codec, ES3C28P); default on.
#         ble (0.3.39): the Bluetooth LE exchange, no cable and no pairing,
#         code check on both screens (tools/docs/ble_link.md); default OFF.
#         The old KIND=hid is release with the default links.
# USERS   account slots (2026-11-28): 1 up to what the layout holds (16, 8,
#         8-1slot: 24; 4-1slot: 12; 4: 2), default 16 (4 MB: the maximum). Every
#         slot is an account or a decoy of the same size, so a flash dump
#         does not show how many accounts there are; fewer slots leave more
#         room for the key images of each (1: one account, no decoys).
#         Changes only by cable: flash.sh shows what it does to the board.
#
# build.sh, build-secure.sh and build-update.sh take the layout, the kind
# and the links from coldpunk.conf when they are not given on the command line;
# build-update.sh also the type.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in -h|--help) sed -n '2,47p' "$0"; exit 0 ;; esac
. tools/build/lib.sh
SCRIPT=configure.sh
ROOT=$(pwd)
cp_no_antirollback                      # 0.3.28, docs/efuse_counter.md
CONF="$ROOT/coldpunk.conf"
BC="$ROOT/board_config.h"

# The names configure shows (two slots are the plain sizes) <-> the layout
# names of the build scripts (sketch.yaml, layouts.txt, firmware folders).
layout_in() {
    case "$1" in
        16) echo 16 ;; 8|8ab) echo 8ab ;; 4|4ab) echo 4ab ;;
        8-1slot|8-1) echo 8 ;; 4-1slot|4-1) echo 4 ;;
        *) echo "?$1" ;;
    esac
}
layout_out() {
    case "$1" in 8ab) echo 8 ;; 4ab) echo 4 ;; 8) echo 8-1slot ;; 4) echo 4-1slot ;; *) echo "$1" ;; esac
}
layout_menu() {
    echo "   16        16 MB, two firmware slots (SD update)"
    echo "   8          8 MB, two firmware slots (SD update)"
    echo "   4          4 MB, two firmware slots (SD update)"
    echo "   8-1slot    8 MB, ONE OTA slot - UNSAFE: SD update only at your own risk (it overwrites"
    echo "              the running firmware; a power cut then and nothing starts)"
    echo "   4-1slot    4 MB, ONE OTA slot - UNSAFE: the same"
}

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
    echo "Layout: $(layout_out "${CONF_LAYOUT:-16}")${CONF_LAYOUT:+ (build scripts: $CONF_LAYOUT)}"
    echo "Type:   ${CONF_TYPE:-plain (default)}"
    echo "Build:  ${CONF_KIND:-release (default)}"
    echo "Links:  ${CONF_LINKS:-$CP_LINKS_DEFAULT (default)}"
    echo "Slots:  ${CONF_USERS:-16, on 4 MB the layout maximum (default)}"
    echo
    echo "Boards in board_config.h:"
    boards | while IFS='|' read -r n f c; do
        d=$(board_desc "$f" || true)
        printf '  %-18s %s\n' "$n" "${d:-$f}"
    done
}

write_conf() {  # write_conf BOARD LAYOUT TYPE KIND [USERS [LINKS]] (LAYOUT as configure shows it)
    L=$(layout_in "$2")
    case "$L" in \?*) die "unknown layout '$2' (16, 8, 4, 8-1slot, 4-1slot)" ;; esac
    umax=$(cp_users_max "$L"); users=${5:-$(cp_users_def "$L")}
    case "$users" in ''|*[!0-9]*) die "account slots '$users': a number 1..$umax" ;; esac
    [ "$users" -ge 1 ] && [ "$users" -le "$umax" ] || die "layout $2 holds 1 to $umax account slots, not $users"
    links=${6:-$CP_LINKS_DEFAULT}
    k=$4; [ "$k" != hid ] || k=release        # the old kind: release, the default links
    links=$(cp_links_norm "$links") && [ -n "$links" ] ||
        die "unknown links '${6:-}' (a list of serial, hid, sd, camera, audio, ble; e.g. hid,sd,camera,audio)"
    set -- "$1" "$L" "$3" "$k"
    case "$3" in plain|secure) ;; *) die "unknown type '$3' (plain or secure)" ;; esac
    case "$4" in release|debug) ;; *) die "unknown build '$4' (release or debug)" ;; esac
    board_set "$1"
    # LOGO= (2026-11-30, src/ui/logo_select.h) is not asked: a value written
    # into coldpunk.conf by hand is kept, else auto.
    logo=$( { sed -n 's/^LOGO=//p' "$CONF" 2>/dev/null || true; } | head -n 1 | tr -d ' \t\r')
    case "$logo" in auto|raw|lz4|svg|none) ;; *) logo=auto ;; esac
    {
        echo "# Written by configure.sh / configure.bat. The board itself is the"
        echo "# uncommented #define of board_config.h; BOARD here is for reference."
        echo "BOARD=$1"
        echo "LAYOUT=$2"
        echo "TYPE=$3"
        echo "KIND=$4"
        echo "USERS=$users"
        echo "LINKS=$links"
        echo "# 0.3.38: LINKS above already had the audio choice (y/n)"
        echo "AUDIO_ASKED=1"
        echo "# 0.3.39: LINKS above already had the Bluetooth choice (y/n, default n)"
        echo "BLE_ASKED=1"
        echo "# Monero logo: auto (raw sticker if the slot has room, else lz4, else svg), raw, lz4, svg, none"
        echo "LOGO=$logo"
    } > "$CONF"
    echo
    echo "Saved: board $1, layout $(layout_out "$2") (build scripts: $2), type $3, build $4, links $links."
    board_links_note "$1" "$links"
    case ",$links,:$2" in *,ble,*:4ab)
        echo "WARNING: 'ble' adds about 150-250 KB to the firmware; the 4 MB two-slot layout"
        echo "         may have no room for it. If the build says the slot is too small,"
        echo "         configure again without ble." ;;
    esac
    case "$2" in 8|4)
        echo "WARNING: UNSAFE - ONE OTA (firmware) slot ($(layout_out "$2")): an update from the SD card"
        echo "         is possible only at your own risk - it overwrites the running firmware,"
        echo "         and a power cut then leaves nothing that starts (cable flash only, no way"
        echo "         back; the device asks twice). Once locked (secure), a failed update leaves"
        echo "         the device dark until flashed again. Two slots: $(layout_out "${2}ab")." ;;
    esac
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

# board_links_note BOARD LINKS (2026-11-28): sd / camera on a board without the
# card slot / camera, and a build with no usable link (it would not compile).
board_links_note() {
    f=$(boards | awk -F'|' -v n="$1" '$1 == n { print $2 }')
    [ -n "$f" ] && [ -f "$ROOT/boards/$f" ] || return 0
    hv() { v=$(sed -n "s/^#define[[:space:]]\{1,\}$1[[:space:]]\{1,\}\([0-9]\).*/\1/p" "$ROOT/boards/$f" | head -n 1); echo "${v:-0}"; }
    sd=$(hv HAS_SD); cam=$(hv HAS_CAMERA); au=$(hv HAS_AUDIO); use=0; q=
    [ "$2" != "$CP_LINKS_DEFAULT" ] || q=1    # the default: no notes
    case ",$2," in *,serial,*|*,hid,*|*,ble,*) use=1 ;; esac
    case ",$2," in *,sd,*) if [ "$sd" = 1 ]; then use=1; elif [ -z "$q" ]; then echo "NOTE: board $1 has no microSD slot: 'sd' does nothing there."; fi ;; esac
    case ",$2," in *,camera,*) if [ "$cam" = 1 ]; then use=1; elif [ -z "$q" ]; then echo "NOTE: board $1 has no camera: 'camera' does nothing there."; fi ;; esac
    case ",$2," in *,audio,*) if [ "$au" = 1 ]; then use=1; elif [ -z "$q" ]; then echo "NOTE: board $1 has no audio codec: 'audio' does nothing there."; fi ;; esac
    [ "$use" = 1 ] || echo "WARNING: board $1 gets no working link with these: the build stops (add hid or serial)."
    return 0
}

# ask PROMPT DEFAULT: the answer (DEFAULT on Enter).
ask() {
    printf '%s [%s]: ' "$1" "$2" >&2
    read -r a || a=
    echo "${a:-$2}"
}

# 2026-11-28: the board on USB. Every serial port (or the one given) is asked
# for an ESP32-S3 (layout.sh: saf_secinfo, lay_read_board, saf_running);
# nothing is written, each board found restarts. For the one taken: DET_PORT,
# DET_SECURE, DET_MB, DET_CUR (its partition table), DET_STATE, DET_VER,
# DET_BOARD (the ColdPunk on it), DET_STEMPTY (1: its storage is empty).
serial_ports() {
    for p in /dev/ttyUSB* /dev/ttyACM* /dev/cu.usbserial* /dev/cu.usbmodem* \
             /dev/cu.wchusbserial* /dev/cu.SLAB_USBtoUART*; do
        [ -e "$p" ] && echo "$p"
    done
    return 0
}

det_print() {  # det_print "PORT|SEC|MB|TABLE|STATE|VER|BOARD|AB|STEMPTY"
    echo "$1" | awk -F'|' '{
        if ($2 == 1) { print "  " $1 ": ESP32-S3, SECURED (secure boot / flash encryption): flash and firmware not readable"; next }
        t = ($4 == "blank") ? "erased" : ($4 == "unknown" ? "not ColdPunk" : $4)
        r = ($5 == "info") ? "ColdPunk " $6 " for " $7 : ($5 == "noinfo" ? "firmware without version info (ColdPunk 0.3.6 or older?)" : ($5 == "blank" ? "nothing" : "-"))
        s = ($9 == 1) ? "empty" : "wallets"
        if ($4 == "blank" || $4 == "unknown") s = "-"
        print "  " $1 ": ESP32-S3, " $3 " MB flash, table " t ", runs " r ", storage " s
    }' | sed -e 's/table 8ab/table 8 (two slots)/' -e 's/table 4ab/table 4 (two slots)/' \
             -e 's/table 8,/table 8-1slot,/' -e 's/table 4,/table 4-1slot,/' -e 's/table 16,/table 16 (two slots),/'
}

detect_all() {
    if ! ( cp_init configure.sh release && cp_esptool ) >/dev/null 2>&1; then
        echo "(esptool could not be fetched: the board is not looked for)"
        return 0
    fi
    cp_init configure.sh release >/dev/null 2>&1
    cp_esptool
    if [ -n "${1:-}" ]; then ports=$1; else ports=$(serial_ports); fi
    if [ -z "$ports" ]; then
        echo "No serial port: the board is not plugged in? (Without a USB-UART bridge:"
        echo "hold BOOT, plug it in, release BOOT; then ./configure.sh again.)"
        echo
        return 0
    fi
    echo "Looking for the board on: $(echo $ports)"
    echo "(read only, nothing is written; each board found restarts)"
    found=""
    for p in $ports; do
        PORT_ARGS="--port $p"; BEFORE=default-reset; BAUD=921600
        saf_secinfo default-reset 1 || continue
        sec=0
        if [ "$SI_SB" = 1 ] || [ "$SI_FE" = 1 ] || [ "$SI_SDM" = 1 ]; then sec=1; fi
        BOARD_MB=""; CUR="?"; RUN_STATE=-; RUN_VER=-; RUN_BOARD=-; RUN_AB=-; ST_EMPTY=""
        if [ "$sec" = 0 ] && lay_read_board; then saf_running; fi
        # shellcheck disable=SC2086
        "$ESPTOOL" --chip esp32s3 $PORT_ARGS --before no-reset --after hard-reset chip-id >/dev/null 2>&1 || true
        line="$p|$sec|${BOARD_MB:-?}|$CUR|$RUN_STATE|$RUN_VER|$RUN_BOARD|$RUN_AB|${ST_EMPTY:-0}|${RUN_USERS:-0}"
        found="$found$line
"
        det_print "$line"
    done
    n=$(printf %s "$found" | grep -c . || true)
    if [ "$n" = 0 ]; then
        echo "No ESP32-S3 answered (busy port? hold BOOT and press RESET, then again)."
        echo
        return 0
    fi
    pick=1
    if [ "$n" -gt 1 ]; then
        printf %s "$found" | awk -F'|' '{ print "   " NR "  " $1 }'
        pick=$(ask "Which board" 1)
        case "$pick" in ''|*[!0-9]*) pick=1 ;; esac
        [ "$pick" -ge 1 ] && [ "$pick" -le "$n" ] || pick=1
    fi
    IFS='|' read -r DET_PORT DET_SECURE DET_MB DET_CUR DET_STATE DET_VER DET_BOARD DET_AB DET_STEMPTY DET_USERS <<EOF
$(printf %s "$found" | sed -n "${pick}p")
EOF
    [ "$DET_MB" = "?" ] && DET_MB=""
    case "$DET_CUR" in '?'|blank|unknown) DET_CUR="" ;; esac
    echo
}

# board_by_name BOARD_NAME: the MW_BOARD_* whose header has that BOARD_NAME.
board_by_name() {
    boards | while IFS='|' read -r n f c; do
        [ "$(board_desc "$f" || true)" = "$1" ] && { echo "$n"; break; }
    done
    return 0
}

# lay_change_safe CUR NEW (build script names): 0 when the table NEW keeps the
# wallets of the table CUR (the rule of lay_decide, with all of app0).
lay_change_safe() {
    [ "$1" = "$2" ] && return 0
    co=$(lay_col "$1" 8); cs=$(lay_col "$1" 9)
    no=$(lay_col "$2" 8); ns=$(lay_col "$2" 9)
    if [ "$co" = "$no" ]; then [ "$ns" -ge "$cs" ]; return; fi
    lay_overlap "$co" "$cs" "$no" "$ns" && return 1
    lay_overlap "$co" "$cs" "$(lay_col "$2" 4)" "$(lay_col "$2" 5)" && return 1
    return 0
}

# layout_default: def = the TWO-SLOT layout for the flash of the board (or of
# coldpunk.conf), unless it would cover the wallets on the board.
layout_default() {
    def=$(layout_out "${CONF_LAYOUT:-16}")
    case "$def" in 8-1slot) def=8 ;; 4-1slot) def=4 ;; esac
    case "$DET_MB" in 16) def=16 ;; 8) def=8 ;; 4) def=4 ;; esac
    if [ -n "$DET_CUR" ] && [ -n "$(lay_row "$DET_CUR")" ] && ! lay_change_safe "$DET_CUR" "$(layout_in "$def")"; then
        if [ "$DET_STEMPTY" = 1 ]; then
            echo "   The board has table $(layout_out "$DET_CUR") with an EMPTY storage: layout $def can replace it."
        else
            echo "   WARNING: the board has the one-slot table $(layout_out "$DET_CUR") WITH WALLETS. The two-slot"
            echo "   layout $def would put its storage over them (flash.sh refuses it), so the"
            echo "   default stays $(layout_out "$DET_CUR"). For two slots: seeds on paper, erase the board"
            echo "   (esptool erase-flash), then flash $def and restore the wallets from the seeds."
            def=$(layout_out "$DET_CUR")
        fi
    elif [ -n "$DET_CUR" ] && [ "$(layout_in "$def")" != "$DET_CUR" ] && [ -n "$(lay_row "$DET_CUR")" ]; then
        echo "   The board has table $(layout_out "$DET_CUR"); layout $def keeps its wallets."
    fi
    [ -z "$DET_MB" ] && echo "   (no board read: the size of its flash chip decides; flash.sh checks it again)"
    return 0
}

DET_MB=""; DET_PORT=""; DET_BOARD=-; DET_CUR=""; DET_SECURE=0; DET_STEMPTY=0; DET_USERS=0
DETECT=1; DETECT_PORT=""
case "${1:-}" in
    --show) show; exit 0 ;;
    --detect) DETECT_PORT=${2:-}; shift $# ;;
    --no-detect) DETECT=0; shift ;;
esac

if [ $# -ge 3 ]; then
    write_conf "$1" "$2" "$3" "${4:-release}" "${5:-}" "${6:-}"
    exit 0
fi
[ $# -eq 0 ] || die "give BOARD LAYOUT TYPE [KIND [USERS [LINKS]]], or nothing to be asked (--help)"

# ---- interactive -----------------------------------------------------------------
cp_conf
LAY_DIR="$ROOT/tools/flash"
. "$LAY_DIR/layout.sh"
[ "$DETECT" = 1 ] && detect_all "$DETECT_PORT"
cur=$(board_current)
if [ "$DET_BOARD" != - ]; then
    b=$(board_by_name "$DET_BOARD")
    if [ -n "$b" ]; then
        [ "$b" != "$cur" ] && echo "The board runs the firmware for $DET_BOARD: proposed $b."
        cur=$b
    else
        echo "The board runs the firmware for $DET_BOARD - no such board in board_config.h."
    fi
fi
echo "1. Board"
i=0
boards > "$ROOT/.configure.boards"
while IFS='|' read -r n f c; do
    i=$((i + 1))
    d=$(board_desc "$f" || true)
    mark=" "; [ "$n" = "$cur" ] && mark="*"
    printf ' %s %2d  %-18s %s\n' "$mark" "$i" "$n" "${d:-$f}"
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
layout_menu
layout_default
layout=$(ask "Layout" "$def")
# 2026-11-29 (owner): one OTA slot only with YES (anything else: two slots).
case "$(layout_in "$layout")" in 8|4)
    echo "   UNSAFE: ONE OTA slot. An SD update writes OVER the running firmware: a power"
    echo "   cut then and nothing starts (cable flash only, no way back). At your own risk."
    printf "   Type YES to keep %s (anything else: %s): " "$layout" "${layout%-1slot}" >&2
    read -r a || a=
    if [ "$a" = YES ]; then echo "   $layout, at your own risk."
    else layout=${layout%-1slot}; layout=${layout%-1}; echo "   Layout $layout (two slots)."; fi ;;
esac
if [ -n "$DET_MB" ]; then
    case "$(layout_in "$layout")" in 16) m=16 ;; 8|8ab) m=8 ;; *) m=4 ;; esac
    [ "$m" = "$DET_MB" ] || echo "WARNING: the board has $DET_MB MB, the layout is for $m MB: flash.sh will refuse it."
    if [ -n "$DET_CUR" ] && [ -n "$(lay_row "$DET_CUR")" ] && [ "$DET_STEMPTY" != 1 ] &&
       ! lay_change_safe "$DET_CUR" "$(layout_in "$layout")"; then
        echo "WARNING: layout $layout covers the wallets of the board's table $(layout_out "$DET_CUR"):"
        echo "         flash.sh will refuse it. Seeds on paper and an erased board first."
    fi
fi

echo
umax=$(cp_users_max "$(layout_in "$layout")")
echo "3. Account slots (1..$umax): every slot is an account or a decoy of the same size,"
echo "   so a flash dump does not tell how many accounts there are. Fewer slots:"
echo "   more room for each account's key images. 1: one account, no decoys."
udef=$(cp_users_def "$(layout_in "$layout")")
[ -n "${CONF_USERS:-}" ] && [ "$CONF_USERS" -le "$umax" ] && udef=$CONF_USERS
if [ "${DET_USERS:-0}" -gt 0 ] && [ "$DET_USERS" -le "$umax" ]; then
    udef=$DET_USERS
    echo "   (the board has $DET_USERS now)"
fi
users=$(ask "Account slots" "$udef")
case "$users" in ''|*[!0-9]*) die "account slots '$users': a number 1..$umax" ;; esac
[ "$users" -ge 1 ] && [ "$users" -le "$umax" ] || die "account slots $users: layout $layout holds 1..$umax"
# 2026-11-28: fewer slots than the firmware on the board has - said plainly
# and asked; anything but YES keeps the count of the board (or the most
# this layout holds).
if [ "${DET_USERS:-0}" -gt 0 ] && [ "$users" -lt "$DET_USERS" ]; then
    keep=$DET_USERS; [ "$keep" -le "$umax" ] || keep=$umax
    echo
    echo "WARNING: FEWER ACCOUNT SLOTS THAN IN THE FIRMWARE ON THE BOARD"
    echo "   The board runs a firmware with $DET_USERS account slots; this one would have $users."
    echo "   After the flash the device deletes only slots it checks again and finds"
    echo "   surely empty (its own decoy mark, an unused container). An account, or a"
    echo "   slot it cannot check, is never deleted: then the device keeps more slots"
    echo "   than $users, and no new account fits until there are fewer."
    echo "   If the board holds more than $users accounts, the extra ones keep working."
    [ "$users" -le 3 ] && echo "   With $users slots a flash dump can show how many accounts there are."
    if [ "$users" = "$keep" ]; then
        echo "   Layout $layout holds at most $umax slots; flash.sh asks again (two codes)."
    else
        printf '   Type YES for %s slots (anything else: %s): ' "$users" "$keep"
        read -r a
    fi
    if [ "$users" = "$keep" ]; then :
    elif [ "$a" = YES ]; then
        echo "   $users slots: flash.sh asks again (two codes)."
    else
        users=$keep
        echo "   $users slots."
    fi
elif [ "${DET_USERS:-0}" = 0 ] && { [ "${DET_STATE:-}" = info ] || [ "${DET_STATE:-}" = noinfo ]; } &&
     [ -n "${DET_CUR:-}" ]; then
    ou=$(cp_users_max "$DET_CUR")
    if [ "$users" -lt "$ou" ]; then
        echo "WARNING: the firmware on the board does not record its slot count (it is older);"
        echo "         for its table that is $ou slots, this one has $users. Only surely empty"
        echo "         slots are deleted after the flash; accounts stay."
    fi
fi

echo
echo "4. Firmware type"
echo "   plain    usual firmware, nothing burned into the chip"
echo "   secure   Secure Boot + flash encryption: burns eFuses, IRREVERSIBLE"
tdef=${CONF_TYPE:-plain}
if [ "$DET_SECURE" = 1 ]; then
    tdef=secure
    echo "   (the board on $DET_PORT is secured: only a secure build starts on it)"
fi
type=$(ask "Type" "$tdef")
[ "$DET_SECURE" = 1 ] && [ "$type" != secure ] &&
    echo "WARNING: the board is secured: a plain firmware will not start on it (flash.sh refuses)."
if [ "$type" = secure ] && [ "${CONF_TYPE:-}" != secure ]; then
    echo "NOTE: lose keys/ and a secured device can never be updated again. Keep two offline copies."
fi

echo
echo "5. Build"
echo "   release  the usual one"
echo "   debug    with the core log"
kind=$(ask "Build" "${CONF_KIND:-release}")
[ "$kind" != hid ] || kind=release

echo
echo "6. Links with the PC (each on or off; at least one)"
echo "   serial   mwlink over a USB COM port (tools/mwlink --serial)"
echo "   hid      USB HID, for MoneroPunkSigner (no COM port)"
echo "   sd       files on the microSD card"
echo "   camera   animated QR with the camera (Feather offline signing)"
echo "   audio    sound exchange, speaker + microphone (boards with a codec)"
echo "   ble      Bluetooth LE: exchange with the PC without a cable and without"
echo "            pairing (6-digit code on both screens). A radio: off unless you"
echo "            want it."
cur=${CONF_LINKS:-$CP_LINKS_DEFAULT}
links=
for x in serial hid sd camera audio ble; do
    d=n; case ",$cur," in *",$x,"*) d=y ;; esac
    case "$(ask "   $x (y/n)" "$d")" in
        y|Y|yes|YES|Yes|1) links="${links:+$links,}$x" ;;
        n|N|no|NO|No|0) ;;
        *) die "answer y or n" ;;
    esac
done
[ -n "$links" ] || die "no link at all: the wallet could not exchange anything with the PC"
write_conf "$board" "$layout" "$type" "$kind" "$users" "$links"
