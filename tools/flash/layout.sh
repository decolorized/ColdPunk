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

LAY_DIR=${LAY_DIR:-.}   # where layouts.txt is (configure.sh: tools/flash)
lay_row() { awk -v n="$1" '$1 !~ /^#/ && $1 == n { print; exit }' "$LAY_DIR/layouts.txt"; }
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
    LAY_PARSED=$parsed
    CUR=unknown; CUR_ST_OFF=""; CUR_ST_SIZE=""
    [ "$parsed" = blank ] && { CUR=blank; return 0; }
    [ -n "$parsed" ] || return 0
    CUR_ST_OFF=$(echo "$parsed" | awk '$1 == "storage" { print $2; exit }')
    CUR_ST_SIZE=$(echo "$parsed" | awk '$1 == "storage" { print $3; exit }')
    for name in $(awk '$1 !~ /^#/ && NF >= 9 { print $1 }' "$LAY_DIR/layouts.txt"); do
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

# lay_confirm_code TEXT (2026-11-28): for what can overwrite or lose data, or
# cannot be undone: twice a random code shown here must be typed back.
lay_code() { echo $(( $(od -An -N2 -tu2 /dev/urandom | tr -d ' \n') % 9000 + 1000 )); }
lay_confirm_code() {
    echo
    echo "$1"
    for round in 1 2; do
        code=$(lay_code)
        printf 'This can cost data or cannot be undone. Type the code %s to go on (%s of 2): ' "$code" "$round"
        read -r answer
        [ "$answer" = "$code" ] || lay_die "wrong code: cancelled, nothing was written"
    done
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
        lay_confirm_code "The table on the board is unknown and has no 'storage' partition.
Whatever the board holds outside NVS may be overwritten."
        return 0
    fi
    if [ "$CUR_ST_OFF" = "$new_so" ]; then
        [ "$new_ss" -ge "$CUR_ST_SIZE" ] || [ "${ST_EMPTY:-}" = 1 ] ||
            lay_die "layout $LAYOUT has a SMALLER storage than the board's table $CUR at the same place: the wallets would not mount. Not written."
        lay_confirm "The partition table changes: $CUR -> $LAYOUT. The wallets stay where they are
(the storage keeps its place; it only grows). If the power fails while
writing, flash again by cable."
        return 0
    fi
    if lay_overlap "$CUR_ST_OFF" "$CUR_ST_SIZE" "$new_so" "$new_ss" ||
       lay_overlap "$CUR_ST_OFF" "$CUR_ST_SIZE" 65536 "$app_size"; then
        # 2026-11-28, read from the board (saf_storage): an erased storage
        # holds no wallets, so nothing can be lost there.
        if [ "${ST_EMPTY:-}" = 1 ]; then
            lay_confirm "The partition table changes: $CUR -> $LAYOUT, and the new layout puts its
storage or the firmware where the board's storage is. That storage is
EMPTY on this board (its first sectors are erased): no wallets are lost."
            return 0
        fi
        lay_overlap "$CUR_ST_OFF" "$CUR_ST_SIZE" "$new_so" "$new_ss" &&
            lay_die "layout $LAYOUT puts its storage over the wallets of the board's table $CUR. Not written: flash layout $CUR, or move the seeds to paper and erase the board consciously."
        lay_die "the firmware would be written over the wallets of the board's table $CUR. Not written."
    fi
    lay_confirm_code "The partition table changes: $CUR -> $LAYOUT and the storage moves.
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

# lay_read_board: BOARD_MB (empty when esptool does not say), CUR, CUR_ST_*,
# LAY_PARSED from a chip in the normal download mode (not Secure Download
# Mode): flash-id and the table at 0x8000. Returns 1 when the chip does not
# answer. Uses ESPTOOL, PORT_ARGS, BEFORE; leaves the chip in the download
# mode (BEFORE=no-reset).
lay_read_board() {
    # shellcheck disable=SC2086
    out=$("$ESPTOOL" --chip esp32s3 $PORT_ARGS --before "$BEFORE" --after no-reset flash-id 2>&1) || return 1
    BEFORE=no-reset
    BOARD_MB=$(echo "$out" | sed -n 's/.*Detected flash size: *\([0-9]*\) *MB.*/\1/p' | head -n 1)
    CHIP_MAC=$(echo "$out" | sed -n 's/^MAC: *\([0-9a-fA-F:]*\).*/\1/p' | head -n 1 | tr -d ':')
    pt=$(mktemp)
    # shellcheck disable=SC2086
    "$ESPTOOL" --chip esp32s3 $PORT_ARGS --before no-reset --after no-reset \
        read-flash 0x8000 0xC00 "$pt" >/dev/null 2>&1 || { rm -f "$pt"; return 1; }
    lay_identify "$pt"
    rm -f "$pt"
}

# lay_probe: lay_read_board, or stop.
lay_probe() {
    lay_read_board || lay_die "cannot talk to the board or read its partition table (port? BOOT button?)"
    [ -n "$BOARD_MB" ] || { echo "esptool did not report the flash size."; lay_board_ask; }
}

# ============================================================================
# 2026-11-28: what the board is and runs, before anything is written
# (docs/sd_update.md, "Before flashing by cable"). Nothing here writes to the
# chip; nothing of the wallets is copied to the computer.
# ============================================================================

# saf_secinfo BEFORE ATTEMPTS: the security state from the ROM
# (get-security-info: works in every download mode, also on a locked chip).
# SI_SB 1 = secure boot on, SI_FE 1 = flash encryption on, SI_SDM 1 = Secure
# Download Mode (the flash cannot be read), SI_DIGESTS = digest key blocks
# not revoked, SI_XTS = flash encryption key blocks. Returns 1 when nothing
# answers; on success BEFORE=no-reset (the chip waits in the download mode).
saf_secinfo() {
    # shellcheck disable=SC2086
    si=$("$ESPTOOL" --chip esp32s3 $PORT_ARGS --no-stub --connect-attempts "$2" --before "$1" \
            --after no-reset get-security-info 2>&1) || return 1
    BEFORE=no-reset
    fl=$(echo "$si" | sed -n 's/^Flags: *\(0x[0-9a-fA-F]*\).*/\1/p' | head -n 1)
    fl=$((${fl:-0}))
    SI_SB=$((fl & 1)); SI_SDM=$(((fl >> 2) & 1))
    SI_FE=0; echo "$si" | grep -q '^Flash Encryption: Enabled' && SI_FE=1
    SI_DIGESTS=0
    for k in 0 1 2; do
        if echo "$si" | grep -q "BLOCK_KEY[0-9] - SECURE_BOOT_DIGEST$k" && [ $(((fl >> (3 + k)) & 1)) = 0 ]; then
            SI_DIGESTS=$((SI_DIGESTS + 1))
        fi
    done
    SI_XTS=$(echo "$si" | grep -c 'BLOCK_KEY[0-9] - XTS_AES' || true)
    return 0
}

# saf_info FILE: the firmware info (mw_fw_info_t, src/wallet/fw_update.h) in
# FILE, as "COUNT OK EPOCH MB AB USERS VERSION BOARD" (COUNT 0: none; OK 1 =
# info version 1 and end mark right; USERS 0 = not in the info (before
# 2026-11-28); "-" for an empty string).
saf_info() {
    od -An -v -tx1 "$1" | awk '
        function hv(s) { return (index("0123456789abcdef", substr(s, 1, 1)) - 1) * 16 + index("0123456789abcdef", substr(s, 2, 1)) - 1 }
        function u32(o) { return hv(c[o]) + hv(c[o+1]) * 256 + hv(c[o+2]) * 65536 + hv(c[o+3]) * 16777216 }
        function str(o, n,   i, v, r) { r = ""; for (i = 0; i < n; i++) { v = hv(c[o+i]); if (v == 0) break
                r = r ((v > 32 && v < 127) ? sprintf("%c", v) : "_") } return r == "" ? "-" : r }
        BEGIN { split("43 50 46 57 49 4e 46 4f a5 ec 3b d8 71 9e 0f c2", m, " "); k = 0; n = 0; cap = 0 }
        {
            for (i = 1; i <= NF; i++) {
                x = $i
                if (cap > 0) { c[64 - cap] = x; cap-- }
                if (x == m[k + 1]) { k++; if (k == 16) { n++; k = 0; if (n == 1) cap = 64 } }
                else k = (x == m[1]) ? 1 : 0
            }
        }
        END {
            if (n == 0) { print "0 0 0 0 0 0 - -"; exit }
            ok = (u32(0) == 1 && c[60] c[61] c[62] c[63] == "46454e44") ? 1 : 0
            print n, ok, u32(4), hv(c[8]), hv(c[9]), hv(c[11]), str(12, 16), str(28, 32)
        }'
}

# saf_vnum "a.b.c": a*65536 + b*256 + c (as mw_fw_version_num); 0 otherwise.
saf_vnum() {
    echo "$1" | awk -F. 'NF == 3 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $2 < 256 && $3 < 256 {
        print $1 * 65536 + $2 * 256 + $3; exit } { print 0 }'
}

saf_u8()  { od -An -tu1 -j "$2" -N 1 "$1" | tr -d ' \n'; }
saf_u32() { h=$(od -An -tx1 -j "$2" -N 4 "$1" | awk '{ print $4 $3 $2 $1 }'); echo $((0x${h:-0})); }
saf_read() {  # saf_read OFF LEN FILE: read-flash (stub, BAUD)
    # shellcheck disable=SC2086
    "$ESPTOOL" --chip esp32s3 $PORT_ARGS ${BAUD:+--baud $BAUD} --before no-reset --after no-reset \
        read-flash "$1" "$2" "$3" >/dev/null 2>&1
}
saf_blank() { [ -z "$(od -An -v -tx1 "$1" | tr -d ' \nf')" ]; }   # all 0xFF

# saf_storage TMP: ST_EMPTY=1 when the first 8 KB of the board's storage are
# erased (LittleFS keeps its superblocks there, the old FAT its boot sector):
# then the board holds no wallets in it.
saf_storage() {
    ST_EMPTY=""
    [ -n "$CUR_ST_OFF" ] || return 0
    if saf_read "$CUR_ST_OFF" 0x2000 "$1" && saf_blank "$1"; then ST_EMPTY=1; fi
    return 0
}

# saf_running: what the board runs (after lay_read_board, plain chip only).
# RUN_STATE: info (RUN_* below are valid) | noinfo (an image without the
# info: ColdPunk 0.3.6 and older, or another firmware) | noimage | blank |
# unknown (no table to go by). RUN_SLOT 0/1, RUN_N RUN_OK RUN_EPOCH RUN_MB
# RUN_AB RUN_VER RUN_BOARD; ST_EMPTY via saf_storage.
saf_running() {
    RUN_STATE=unknown; RUN_SLOT=0; RUN_N=0; RUN_OK=0; RUN_VER=-; RUN_BOARD=-
    RUN_EPOCH=0; RUN_MB=0; RUN_AB=0; RUN_USERS=0; ST_EMPTY=""
    if [ "$CUR" = blank ]; then RUN_STATE=blank; ST_EMPTY=1; return 0; fi
    a0=$(echo "$LAY_PARSED" | awk '$1 == "app0" { print $2; exit }')
    a1=$(echo "$LAY_PARSED" | awk '$1 == "app1" { print $2; exit }')
    [ -n "$a0" ] || return 0
    tmp=$(mktemp)
    saf_storage "$tmp"
    off=$a0
    if [ -n "$a1" ] && saf_read 0xE000 0x2000 "$tmp"; then
        # otadata: two entries (0x0, 0x1000): ota_seq u32 ... ota_state u32 at
        # 28. The bootloader starts the highest valid seq: slot (seq-1) % 2.
        # States 3 (invalid) and 4 (aborted) do not count; the CRC is not
        # checked here.
        best=0
        for e in 0 4096; do
            q=$(saf_u32 "$tmp" "$e"); st=$(saf_u32 "$tmp" $((e + 28)))
            if [ "$q" != 4294967295 ] && [ "$q" -gt "$best" ] && [ "$st" != 3 ] && [ "$st" != 4 ]; then best=$q; fi
        done
        [ "$best" -gt 0 ] && RUN_SLOT=$(((best - 1) % 2))
        [ "$RUN_SLOT" = 1 ] && off=$a1
    fi
    RUN_STATE=noimage
    if saf_read "$off" 0x1000 "$tmp" && [ "$(saf_u8 "$tmp" 0)" = 233 ] && [ "$(saf_u8 "$tmp" 12)" = 9 ]; then
        RUN_STATE=noinfo
        # The first segment is the flash rodata (DROM, 0x3C000000..): the
        # info is a const there.
        la=$(saf_u32 "$tmp" 24); ln=$(saf_u32 "$tmp" 28)
        if [ "$la" -ge $((0x3C000000)) ] && [ "$la" -lt $((0x3E000000)) ] && [ "$ln" -gt 0 ] && [ "$ln" -le $((0x400000)) ]; then
            echo "Reading the firmware on the board ($((ln / 1024)) KB of its constants) to see what it is..."
            if saf_read $((off + 32)) "$ln" "$tmp"; then
                r=$(saf_info "$tmp")
                read -r RUN_N RUN_OK RUN_EPOCH RUN_MB RUN_AB RUN_USERS RUN_VER RUN_BOARD <<EOF
$r
EOF
                if [ "$RUN_N" = 1 ] && [ "$RUN_OK" = 1 ]; then RUN_STATE=info; fi
            fi
        fi
    fi
    rm -f "$tmp"
    return 0
}

# saf_new FILE: NEW_* from this folder's firmware.
saf_new() {
    r=$(saf_info "$1")
    read -r NEW_N NEW_OK NEW_EPOCH NEW_MB NEW_AB NEW_USERS NEW_VER NEW_BOARD <<EOF
$r
EOF
}

# saf_plain_chip: stops when the chip cannot take a plain firmware.
saf_plain_chip() {
    if [ "$SI_SB" = 1 ] || [ "$SI_FE" = 1 ]; then
        sb=off; [ "$SI_SB" = 1 ] && sb=on
        fe=off; [ "$SI_FE" = 1 ] && fe=on
        lay_die "this chip is SECURED (secure boot $sb, flash encryption $fe).
A plain firmware would not start on it: the bootloader takes only images
signed with your key, and the chip decrypts everything it reads, so a plain
image is garbage to it - the device would stay dark. Nothing was written.
Use the folder of a secure build (secure/flash.sh) or the SD card update."
    fi
    if [ "$SI_SDM" = 1 ]; then
        lay_die "the chip is in Secure Download Mode: its flash cannot be read, so it cannot
be checked that the wallets stay. Nothing was written."
    fi
    return 0
}

# saf_judge: this folder (NEW_*) against what the board runs (RUN_*): shows
# both; SAF_W collects what is risky (saf_warn: YES), SAF_WD what can cost
# the wallets (saf_warn: two codes).
saf_judge() {
    w=""; wd=""
    if [ "$NEW_N" = 1 ] && [ "$NEW_OK" = 1 ]; then
        echo "This folder: ColdPunk $NEW_VER for $NEW_BOARD (security epoch $NEW_EPOCH$( [ "$NEW_USERS" -gt 0 ] && echo ", $NEW_USERS account slots"))."
    else
        echo "This folder's firmware has no version info (an older build): nothing to compare."
    fi
    case "$RUN_STATE" in
        blank)   echo "On the board: nothing (erased flash)." ;;
        noimage) echo "On the board: no valid firmware in slot $((RUN_SLOT + 1))." ;;
        unknown) echo "On the board: not a ColdPunk partition table; its firmware is not examined." ;;
        noinfo)  echo "On the board: a firmware without version info (ColdPunk 0.3.6 or older, or another firmware)." ;;
        info)    echo "On the board: ColdPunk $RUN_VER for $RUN_BOARD (security epoch $RUN_EPOCH$( [ "$RUN_USERS" -gt 0 ] && echo ", $RUN_USERS account slots"), slot $((RUN_SLOT + 1)))." ;;
    esac
    if [ "$ST_EMPTY" = 1 ]; then echo "Storage on the board: empty (no wallets)."
    elif [ -n "$CUR_ST_OFF" ]; then echo "Storage on the board: in use (wallets); it is not written."; fi
    if [ "$RUN_STATE" = info ] && [ "$NEW_N" = 1 ] && [ "$NEW_OK" = 1 ]; then
        if [ "$RUN_BOARD" != "$NEW_BOARD" ]; then
            w="$w
  * OTHER BOARD: the board runs the firmware for $RUN_BOARD, this folder is
    for $NEW_BOARD. With the wrong pins the screen or the buttons may stay
    dead: the wallets could not be unlocked until the right firmware is
    flashed again (they stay in the storage)."
        fi
        nv=$(saf_vnum "$NEW_VER"); rv=$(saf_vnum "$RUN_VER")
        if [ "$nv" -gt 0 ] && [ "$rv" -gt 0 ] && [ "$nv" -lt "$rv" ]; then
            wd="$wd
  * OLDER FIRMWARE: $RUN_VER -> $NEW_VER. An older firmware may not read the
    wallets and settings the newer one wrote (it can refuse them or offer to
    start over). Have the seed of every wallet on paper."
        elif [ "$nv" -gt 0 ] && [ "$nv" = "$rv" ]; then
            echo "Same version $NEW_VER: it is written again."
        fi
        if [ "$NEW_EPOCH" -lt "$RUN_EPOCH" ]; then
            w="$w
  * SECURITY EPOCH GOES BACK ($RUN_EPOCH -> $NEW_EPOCH): this firmware lacks
    security fixes of the one on the board."
        fi
        # 2026-11-28: the account slots (0: an image from before). Fewer
        # than the firmware on the board: two codes.
        if [ "$RUN_USERS" -gt 0 ] && [ "$NEW_USERS" -gt 0 ] && [ "$NEW_USERS" -lt "$RUN_USERS" ]; then
            wd="$wd
  * FEWER ACCOUNT SLOTS THAN IN THE FIRMWARE ON THE BOARD: the board's firmware
    has $RUN_USERS account slots, this one $NEW_USERS. After the start the device
    deletes only slots it checks again and finds surely empty (its own decoy
    mark, an unused container). An account, or a slot it cannot check, is
    never deleted: the device then keeps more than $NEW_USERS slots and takes no
    new account until there are fewer. Accounts beyond $NEW_USERS keep working.$( [ "$NEW_USERS" -le 3 ] && echo "
    With $NEW_USERS slots a flash dump can show how many accounts there are." || true)"
        elif [ "$RUN_USERS" = 0 ] && [ "$NEW_USERS" -gt 0 ] && [ -n "${CUR:-}" ] &&
             [ "$NEW_USERS" -lt "$(saf_users_old "$CUR")" ]; then
            w="$w
  * FEWER ACCOUNT SLOTS (probably): the board's firmware does not record its
    slot count (it is older); for table $CUR that is $(saf_users_old "$CUR"), this one has
    $NEW_USERS. Only surely empty slots are deleted after the start."
        elif [ "$RUN_USERS" -gt 0 ] && [ "$NEW_USERS" -gt "$RUN_USERS" ]; then
            echo "Account slots: $RUN_USERS -> $NEW_USERS (decoys are added at the first start)."
        fi
        if [ "$RUN_AB" = 1 ] && [ "$AB" = 0 ]; then
            w="$w
  * ONE SLOT: the board has two firmware slots now, this layout has one.
    Afterwards there is no update from the SD card and nothing to fall back
    to when an update fails: every update by cable."
        fi
    fi
    [ "$RUN_SLOT" = 1 ] && echo "Note: the board runs slot 2 (an SD update); afterwards it starts slot 1 with this firmware."
    SAF_W=$w; SAF_WD=$wd
    return 0
}

# saf_users_old TABLE: the account slots of a firmware from before the
# users byte (the default of app_config.h for that table).
saf_users_old() { case "$1" in 4ab) echo 2 ;; 4) echo 12 ;; *) echo 24 ;; esac; }

# saf_warn: YES for the warnings of saf_judge, two codes for the dangerous
# ones (nothing when there are none).
saf_warn() {
    [ -z "${SAF_WD:-}" ] || lay_confirm_code "DANGER:$SAF_WD${SAF_W:+

WARNING:$SAF_W}"
    [ -n "${SAF_WD:-}" ] || [ -z "${SAF_W:-}" ] || lay_confirm "WARNING:$SAF_W"
    return 0
}

# saf_one_slot [TEXT]: the note for the one-slot layouts.
saf_one_slot() {
    [ "$AB" = 0 ] || return 0
    echo "NOTE: layout $LAYOUT has ONE firmware slot: no update from the SD card"
    echo "      (it is DANGEROUS there: the firmware would overwrite itself, and a"
    echo "      power cut would leave nothing that starts). Updates only by cable.${1:+
      $1}"
}

# saf_piece OFF LEN BEFORE FILE (2026-11-30): one piece of the backup; fails
# unless esptool succeeds and FILE has exactly LEN bytes.
saf_piece() {
    rm -f "$4"
    # shellcheck disable=SC2086
    "$ESPTOOL" --chip esp32s3 $PORT_ARGS ${BAUD:+--baud $BAUD} --before "$3" --after no-reset \
        read-flash "$1" "$2" "$4" >/dev/null 2>&1 || return 1
    [ -f "$4" ] && [ "$(wc -c < "$4" | tr -d ' ')" = "$2" ]
}

# saf_grab OFF LEN FILE (2026-11-30): saf_piece; after a failure the next
# read resets the chip into the download mode first.
saf_grab() {
    b=no-reset; [ "${SAF_BAD:-0}" = 1 ] && b=default-reset
    if saf_piece "$1" "$2" "$b" "$3"; then SAF_BAD=0; return 0; fi
    if [ "$b" = no-reset ] && saf_piece "$1" "$2" default-reset "$3"; then SAF_BAD=0; return 0; fi
    SAF_BAD=1; return 1
}

# saf_sector OFF PART TMP: one 4 KB sector onto PART; when it does not read
# after a fresh start: 0xFF and listed in SAF_HOLES. 1: the board does not
# answer at all and the user stopped.
saf_sector() {
    saf_grab "$1" 4096 "$3" && { cat "$3" >> "$2"; return 0; }
    until saf_grab 0 4096 "$3"; do
        printf '\n  The board does not answer any more. Hold BOOT, press and release RESET, release BOOT, then Enter to go on (n: stop): '
        read -r a
        case "$a" in n|N|no|NO|No) return 1 ;; esac
    done
    saf_grab "$1" 4096 "$3" && { cat "$3" >> "$2"; return 0; }
    printf '  SKIPPED 0x%X..0x%X (4 KB): it does not read; 0xFF in the copy\n' "$1" $(($1 + 4095))
    head -c 4096 /dev/zero | tr '\000' '\377' >> "$2"
    SAF_HOLES="$SAF_HOLES$(printf '0x%06X 0x1000' "$1")
"
}

# saf_dump DIR [NOTE] (2026-11-28): the whole flash of the board (BOARD_MB)
# into DIR before anything is written - asked, Enter = yes. On a chip with
# flash encryption the dump is ciphertext (still the exact copy to write
# back); in Secure Download Mode the ROM reads nothing (say so, go on).
# The dump holds the wallets sealed with this chip's eFuse key: useless
# without the chip, but keep it like the device. A failed dump stops.
saf_dump() {
    if [ "${SI_SDM:-0}" = 1 ]; then
        echo "No backup possible: the chip is in Secure Download Mode (its flash cannot be read)."
        return 0
    fi
    [ -n "${BOARD_MB:-}" ] || return 0
    printf 'Save a full backup of the board first (%s MB, about %s min)? [Y/n]: ' "$BOARD_MB" "$((BOARD_MB / 4 + 1))"
    read -r a
    case "$a" in n|N|no|NO|No) echo "No backup."; return 0 ;; esac
    mkdir -p "$1" || lay_die "cannot create $1"
    f="$1/coldpunk-$(date +%Y%m%d-%H%M%S)-${CHIP_MAC:-board}-${BOARD_MB}mb${2:+-$2}.bin"
    echo "Reading the whole flash into $f ..."
    # 2026-11-30: in 512 KB pieces (as layout.ps1): over the native USB
    # (USB-Serial/JTAG) the read broke off at the same place of the flash
    # every time, also right after a reset. A piece that does not read is
    # split (64 KB, then 4 KB); a sector that still does not read after a
    # fresh start is SKIPPED (0xFF, listed in FILE.holes.txt, the file is
    # named ...-INCOMPLETE.bin). When the board answers nothing any more,
    # BOOT + RESET by hand, and it goes on from there.
    total=$((BOARD_MB * 1048576)); piece=$((0x80000)); off=0; SAF_BAD=0; SAF_HOLES=""
    : > "$f.part" || lay_die "cannot write $f.part"
    while [ "$off" -lt "$total" ]; do
        len=$piece; [ $((total - off)) -lt "$len" ] && len=$((total - off))
        printf '\r  %3d%%  0x%07X of 0x%07X   ' $((off * 100 / total)) "$off" "$total"
        if saf_grab "$off" "$len" "$f.piece"; then cat "$f.piece" >> "$f.part"
        else
            printf '\n  0x%X..0x%X does not read: in 64 KB steps\n' "$off" $((off + len - 1))
            o=$off
            while [ "$o" -lt $((off + len)) ]; do
                l2=65536; [ $((off + len - o)) -lt "$l2" ] && l2=$((off + len - o))
                if saf_grab "$o" "$l2" "$f.piece"; then cat "$f.piece" >> "$f.part"
                else
                    printf '  0x%X..0x%X does not read: in 4 KB steps\n' "$o" $((o + l2 - 1))
                    s4=$o
                    while [ "$s4" -lt $((o + l2)) ]; do
                        saf_sector "$s4" "$f.part" "$f.piece" ||
                            { rm -f "$f.part" "$f.piece"; lay_die "the backup failed (nothing was written): run again, or answer n"; }
                        s4=$((s4 + 4096))
                    done
                fi
                o=$((o + l2))
            done
        fi
        off=$((off + len))
    done
    rm -f "$f.piece"; echo; echo "  100%"
    if [ -n "$SAF_HOLES" ]; then
        fi_=${f%.bin}-INCOMPLETE.bin; mv "$f.part" "$fi_"; f=$fi_
        { echo "# offset length: sectors that did not read, 0xFF in the copy"; printf '%s' "$SAF_HOLES"; } > "$f.holes.txt"
    else
        mv "$f.part" "$f"
    fi
    if command -v sha256sum >/dev/null 2>&1; then h=$(sha256sum "$f" | cut -d' ' -f1); else h=$(shasum -a 256 "$f" | cut -d' ' -f1); fi
    echo "$h  $(basename "$f")" > "$f.sha256"
    echo "Backup: $f"
    echo "  SHA-256 $h"
    echo "  It holds the wallets sealed with this chip's key: keep it like the device."
    if [ -n "$SAF_HOLES" ]; then
        echo
        echo "WARNING: $(printf '%s' "$SAF_HOLES" | grep -c .) sector(s) of 4 KB did not read and are 0xFF in this copy"
        echo "  (listed in $(basename "$f").holes.txt):"
        printf '%s' "$SAF_HOLES" | sed 's/^/    /'
        if [ -n "${CUR_ST_OFF:-}" ]; then
            in_st=""
            for h in $(printf '%s' "$SAF_HOLES" | awk '{ print $1 }'); do
                [ $((h)) -lt $((CUR_ST_OFF + CUR_ST_SIZE)) ] && [ $((h + 4096)) -gt "$CUR_ST_OFF" ] && in_st=1
            done
            if [ -n "$in_st" ]; then echo "  Some are in the STORAGE (the wallets): this copy does not hold all of them."
            else echo "  None is in the storage: the wallets are whole in this copy."; fi
        fi
        echo "  Do not write this copy back as a whole: the skipped sectors would become 0xFF."
        printf 'Go on without a complete backup? [y/N]: '
        read -r a
        case "$a" in y|Y|yes|YES|Yes) return 0 ;; esac
        lay_die "stopped: nothing was written to the board. The incomplete copy is kept."
    fi
    echo "  Back onto this same board, by cable$( [ "${SI_FE:-0}" = 1 ] && echo ' (as it is: encrypted)'):"
    echo "  esptool --chip esp32s3 write-flash$( [ "${SI_FE:-0}" = 1 ] && echo ' --force') 0x0 \"$f\""
}

# saf_now: one line on what the board is now (after saf_secinfo, lay_read_board, saf_running).
saf_now() {
    t=plain; [ "${SI_SB:-0}" = 1 ] || [ "${SI_FE:-0}" = 1 ] && t="secure (OTP)"
    l=$CUR; case "$CUR" in 8ab) l="8 (two slots)" ;; 4ab) l="4 (two slots)" ;; 16) l="16 (two slots)" ;; 8) l=8-1slot ;; 4) l=4-1slot ;; esac
    v=""; [ "${RUN_STATE:-}" = info ] && v=", ColdPunk $RUN_VER for $RUN_BOARD$( [ "${RUN_USERS:-0}" -gt 0 ] && echo ", $RUN_USERS account slots" || true)"
    echo "The board now: ${BOARD_MB:-?} MB, $t, table $l$v."
}
