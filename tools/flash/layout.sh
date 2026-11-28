# ColdPunk flash layout checks (2026-11), sourced by flash.sh,
# secure/flash.sh and secure/secure-first-flash.sh of a firmware folder.
# Needs in the folder: layouts.txt (the five layouts) and layout.txt (the
# one this folder is built for, written by the build).
#
# The rules (docs/flash_layouts.md):
#   * a build for MORE flash than the board has: refused (it does not boot);
#   * a build for LESS flash than the board has: refused (it would stop at
#     the start anyway; build the layout for this board);
#   * a partition table that moves or shrinks the storage over the wallets of
#     the table on the board, or puts the firmware over them: refused;
#   * any other change of the table: shown and confirmed (YES);
#   * wallets of a smaller layout at a place the new one does not use:
#     allowed, the firmware moves them at its first start.
# Not meant to be run by itself.

lay_die() { echo "${SCRIPT:-flash.sh}: $*" >&2; exit 1; }

# layout.txt of this folder: LAYOUT, FLASH_MB, AB.
lay_load() {
    [ -f layout.txt ] && [ -f layouts.txt ] || lay_die "layout.txt or layouts.txt missing from this folder"
    LAYOUT=$(sed -n 's/^LAYOUT=\([0-9a-z]*\).*/\1/p' layout.txt | head -n 1)
    [ -n "$(lay_row "$LAYOUT")" ] || lay_die "layout.txt names no known layout ('$LAYOUT')"
    FLASH_MB=$(lay_col "$LAYOUT" 2)
    AB=$(lay_col "$LAYOUT" 3)
}

lay_row() { awk -v n="$1" '$1 !~ /^#/ && $1 == n { print; exit }' layouts.txt; }
# lay_col NAME N: column N of the layout NAME (hex columns as decimal; "-" stays).
lay_col() {
    v=$(lay_row "$1" | awk -v c="$2" '{ print $c }')
    case "$v" in 0x*|0X*) echo $((v)) ;; *) echo "$v" ;; esac
}

# lay_parse FILE: the partition table in FILE (0xC00 bytes from 0x8000) as
# lines "label offset size" (decimal); "blank" for an erased sector;
# nothing when it is no partition table.
lay_parse() {
    od -An -tx1 -v "$1" | awk '
        function hx(s,   i, c, v) { v = 0; for (i = 1; i <= length(s); i++) {
            c = index("0123456789abcdef", substr(s, i, 1)) - 1; v = v * 16 + c } return v }
        { for (i = 1; i <= NF; i++) b[n++] = $i }
        END {
            if (b[0] == "ff" && b[1] == "ff") { print "blank"; exit }
            for (e = 0; e + 32 <= n; e += 32) {
                if (b[e] != "aa" || b[e + 1] != "50") break
                off = hx(b[e+7] b[e+6] b[e+5] b[e+4]); sz = hx(b[e+11] b[e+10] b[e+9] b[e+8])
                lbl = ""
                for (k = 12; k < 28; k++) { c = hx(b[e + k]); if (c == 0) break; lbl = lbl sprintf("%c", c) }
                print lbl, off, sz
            }
        }'
}

# lay_identify FILE: CUR (a layout name, "blank" or "unknown"), CUR_ST_OFF,
# CUR_ST_SIZE (the storage partition of that table; empty when none).
lay_identify() {
    parsed=$(lay_parse "$1")
    CUR=unknown; CUR_ST_OFF=""; CUR_ST_SIZE=""
    [ "$parsed" = blank ] && { CUR=blank; return 0; }
    [ -n "$parsed" ] || return 0
    CUR_ST_OFF=$(echo "$parsed" | awk '$1 == "storage" { print $2; exit }')
    CUR_ST_SIZE=$(echo "$parsed" | awk '$1 == "storage" { print $3; exit }')
    for name in $(awk '$1 !~ /^#/ && NF >= 9 { print $1 }' layouts.txt); do
        want="nvs 36864 20480
otadata 57344 8192
app0 $(lay_col "$name" 4) $(lay_col "$name" 5)"
        [ "$(lay_col "$name" 6)" = "-" ] || want="$want
app1 $(lay_col "$name" 6) $(lay_col "$name" 7)"
        want="$want
storage $(lay_col "$name" 8) $(lay_col "$name" 9)"
        if [ "$(echo "$parsed" | sort)" = "$(echo "$want" | sort)" ]; then CUR=$name; return 0; fi
    done
}

lay_confirm() {
    echo
    echo "$1"
    printf 'Type YES to go on: '
    read -r answer
    [ "$answer" = "YES" ] || lay_die "cancelled, nothing was written"
}

lay_overlap() { [ "$1" -lt $(($3 + $4)) ] && [ "$3" -lt $(($1 + $2)) ]; }

# lay_decide MODE BOARD_MB APP_BIN: MODE full (the table is written too) or
# app (only the firmware); CUR / CUR_ST_* from lay_identify (or asked).
lay_decide() {
    mode=$1; board=$2; app_size=$(wc -c < "$3" | tr -d ' ')
    new_a0=$(lay_col "$LAYOUT" 5)
    new_so=$(lay_col "$LAYOUT" 8); new_ss=$(lay_col "$LAYOUT" 9)
    echo "Board: $board MB flash. This folder: layout $LAYOUT ($FLASH_MB MB$( [ "$AB" = 1 ] && echo ', two firmware slots')). On the board: table $CUR."
    [ "$FLASH_MB" -le "$board" ] ||
        lay_die "this firmware is built for $FLASH_MB MB, the board has $board MB: it would not start. Build the layout for $board MB (e.g. build.sh release $( [ "$board" -ge 8 ] && echo 8ab || echo 4ab))."
    [ "$FLASH_MB" -ge "$board" ] ||
        lay_die "this firmware is built for $FLASH_MB MB, the board has $board MB. Not written: on this board build the $board MB layout ($( [ "$board" -ge 16 ] && echo 16 || echo 8ab)); it also moves wallets of a smaller layout."
    [ "$app_size" -le "$new_a0" ] || lay_die "the firmware ($app_size bytes) does not fit app0 of layout $LAYOUT"
    if [ "$mode" = app ]; then
        case "$CUR" in blank|unknown) lay_die "the table on the board is not a known layout: write it with 'full'" ;; esac
        cur_a0=$(lay_col "$CUR" 5)
        [ "$app_size" -le "$cur_a0" ] ||
            lay_die "the firmware ($app_size bytes) does not fit app0 of the board's table $CUR: use 'full'"
        [ "$CUR" = "$LAYOUT" ] ||
            echo "Note: the table on the board stays $CUR (this folder: $LAYOUT). 'full' writes the new one."
        return 0
    fi
    case "$CUR" in
        blank) echo "Empty board: everything is written."; return 0 ;;
        "$LAYOUT") return 0 ;;
    esac
    if [ -z "$CUR_ST_OFF" ]; then
        lay_confirm "The table on the board is unknown and has no 'storage' partition.
Whatever the board holds outside NVS may be overwritten."
        return 0
    fi
    if [ "$CUR_ST_OFF" = "$new_so" ]; then
        [ "$new_ss" -ge "$CUR_ST_SIZE" ] ||
            lay_die "layout $LAYOUT has a SMALLER storage than the board's table $CUR at the same place: the wallets would not mount. Not written."
        lay_confirm "The partition table changes: $CUR -> $LAYOUT. The wallets stay where they are
(the storage keeps its place; it only grows). If the power fails while
writing, flash again by cable."
        return 0
    fi
    lay_overlap "$CUR_ST_OFF" "$CUR_ST_SIZE" "$new_so" "$new_ss" &&
        lay_die "layout $LAYOUT puts its storage over the wallets of the board's table $CUR. Not written: flash layout $CUR, or move the seeds to paper and erase the board consciously."
    lay_overlap "$CUR_ST_OFF" "$CUR_ST_SIZE" 65536 "$app_size" &&
        lay_die "the firmware would be written over the wallets of the board's table $CUR. Not written."
    lay_confirm "The partition table changes: $CUR -> $LAYOUT and the storage moves.
The firmware copies the wallets to the new place at its first start and
checks them (if they fit this layout's accounts; otherwise it stops and
formats nothing). Have the seeds of every wallet on paper."
}

# lay_board_ask: BOARD_MB from the user (secured chips cannot tell).
lay_board_ask() {
    printf 'Flash size of the board in MB (Settings -> About: "flash N MB"; 16, 8 or 4): '
    read -r BOARD_MB
    case "$BOARD_MB" in 16|8|4) ;; *) lay_die "unknown flash size '$BOARD_MB'" ;; esac
}

# lay_probe: BOARD_MB and CUR from a chip in the normal download mode (not
# Secure Download Mode): flash-id and the table at 0x8000. Uses ESPTOOL,
# PORT_ARGS, BEFORE; leaves the chip in the download mode (BEFORE=no-reset).
lay_probe() {
    out=$("$ESPTOOL" --chip esp32s3 $PORT_ARGS --before "$BEFORE" --after no-reset flash-id 2>&1) ||
        lay_die "cannot talk to the board (port? BOOT button?)"
    BEFORE=no-reset
    BOARD_MB=$(echo "$out" | sed -n 's/.*Detected flash size: *\([0-9]*\) *MB.*/\1/p' | head -n 1)
    [ -n "$BOARD_MB" ] || { echo "esptool did not report the flash size."; lay_board_ask; }
    pt=$(mktemp)
    "$ESPTOOL" --chip esp32s3 $PORT_ARGS --before no-reset --after no-reset \
        read-flash 0x8000 0xC00 "$pt" >/dev/null 2>&1 || { rm -f "$pt"; lay_die "cannot read the partition table"; }
    lay_identify "$pt"
    rm -f "$pt"
}
