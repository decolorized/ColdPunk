# ColdPunk build helpers for Linux / macOS, sourced by build.sh,
# build-idf-bootloader.sh, build-secure.sh and make-keys.sh in the project
# folder. Everything is downloaded into toolchain/ there; nothing goes into
# the system or the home folder. Not meant to be run by itself.
#
# Pinned versions (with the SHA-256 of every archive this file downloads):
#   arduino-cli 1.5.1            the Arduino build (core and libraries: sketch.yaml)
#   esptool 5.3.1                esptool, espsecure, espefuse (standalone)
#   ESP-IDF 5.5.5                the version the Arduino core 3.3.11 is built from
#   Python 3.12.13               python-build-standalone 20260610, for ESP-IDF

CLI_VERSION=1.5.1
ESPTOOL_VERSION=5.3.1
IDF_VERSION=5.5.5
IDF_SHA=48fffe90304573ef366bda06e38c92fd65c6f3636d785ce103ff82e4647964c8
PY_RELEASE=20260610
PY_VERSION=3.12.13
# ESP-IDF 5.5.5 tools (tools/tools.json) the bootloader build needs.
IDF_GCC=esp-14.2.0_20260121
IDF_CMAKE=3.30.2
IDF_NINJA=1.12.1

die() { echo "$SCRIPT: $*" >&2; exit 1; }

# cp_no_antirollback [SDKCONFIG...] (0.3.28, docs/efuse_counter.md): ESP-IDF
# anti-rollback uses eFuse SECURE_VERSION, which holds the wrong-password
# counter; a bootloader with it would refuse the firmware once bits are
# burned. Refused in tools/bootloader/sdkconfig* and in the files given.
cp_no_antirollback() {
    for f in "$ROOT"/tools/bootloader/sdkconfig* "$@"; do
        [ -f "$f" ] || continue
        if grep -Eq '^[[:space:]]*CONFIG_(BOOTLOADER_)?APP_ANTI_ROLLBACK[[:space:]]*=[[:space:]]*y' "$f"; then
            die "$f turns on anti-rollback (CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK). It shares eFuse SECURE_VERSION with the wrong-password counter (tools/docs/efuse_counter.md): remove that line."
        fi
    done
}

# cp_init SCRIPT [release|debug] [16|8ab|8|4ab|4] [LINKS]: ROOT, TC,
# PROFILE, SUFFIX, LINKS, the flash layout (LAYOUT, FLASH_MB, AB, PT_CSV;
# 2026-11, docs/flash_layouts.md), host packages. Any order, any left out
# (coldpunk.conf, then the defaults fill them): "build.sh 8ab" is
# "build.sh release 8ab hid,sd,camera". LINKS (2026-11-28): the wallet's links
# with the PC, serial, hid, sd and camera, as one list (hid,sd or hid+sd) or as
# separate words; default hid,sd,camera,audio ("qr" is the old name of camera).
# 0.3.38: audio = the sound exchange (speaker + microphone, boards with a
# codec only). A coldpunk.conf with the old default hid,sd,camera (written
# before audio existed) is read as the new default.
# 0.3.39: ble = the Bluetooth LE exchange (ble_link.md), never in the default
# (owner 2026-12-12: a radio on a cold wallet only when asked for).
# The old kind "hid" alone is the links
# list "hid" now.
CP_LINKS_DEFAULT=hid,sd,camera,audio
CP_LINKS_OLD_DEFAULT=hid,sd,camera
cp_links_norm() {
    # $1: a list with , or + -> the known names in a fixed order, or empty.
    m=
    for x in $(printf '%s' "$1" | tr '+A-Z,' ' a-z '); do
        [ "$x" != qr ] || x=camera                # the old name
        m="${m:+$m,}$x"
    done
    l=$m
    for x in $(printf '%s' "$l" | tr ',' ' '); do
        case "$x" in serial|hid|sd|camera|audio|ble) ;; *) return 1 ;; esac
    done
    o=
    for x in serial hid sd camera audio ble; do
        case ",$l," in *",$x,"*) o="${o:+$o,}$x" ;; esac
    done
    printf '%s' "$o"
}
cp_init() {
    SCRIPT=$1
    shift
    ROOT=$(pwd)
    TC="$ROOT/toolchain"
    cp_no_antirollback
    # What configure.sh chose (coldpunk.conf) fills what the arguments leave out.
    cp_conf
    kind=; LAYOUT=; LINKS=; la=; LOGO=
    for a in "$@"; do
        [ -n "$a" ] || continue
        case "$a" in
            release|debug) kind=$a ;;
            16|8ab|8|4ab|4) LAYOUT=$a ;;
            logo=auto|logo=raw|logo=lz4|logo=svg|logo=none) LOGO=${a#logo=} ;;
            *) n=$(cp_links_norm "$a") && [ -n "$n" ] ||
                   die "unknown argument '$a' (release|debug, 16|8ab|8|4ab|4, links: serial,hid,sd,camera,audio,ble, logo=auto|raw|lz4|svg|none)"
               la="${la:+$la,}$n" ;;
        esac
    done
    [ -z "$la" ] || LINKS=$(cp_links_norm "$la")
    kind=${kind:-${CONF_KIND:-release}}; LAYOUT=${LAYOUT:-${CONF_LAYOUT:-16}}
    LINKS=${LINKS:-${CONF_LINKS:-$CP_LINKS_DEFAULT}}
    LOGO=${LOGO:-${CONF_LOGO:-auto}}
    [ -n "$CONF_LAYOUT" ] && echo "coldpunk.conf: board $CONF_BOARD, layout $CONF_LAYOUT, type $CONF_TYPE, build $CONF_KIND, links ${CONF_LINKS:-$CP_LINKS_DEFAULT}"
    case "$kind" in
        release) PROFILE=coldpunk;       SUFFIX="" ;;
        debug)   PROFILE=coldpunk-debug; SUFFIX="-debug" ;;
        *) die "unknown build '$kind' (release or debug)" ;;
    esac
    # Links other than the default show in the folder name.
    [ "$LINKS" = "$CP_LINKS_DEFAULT" ] || SUFFIX="$SUFFIX-$(printf '%s' "$LINKS" | tr ',' '+')"
    echo "Links with the PC: $LINKS"
    # The layout: profile suffix, partition table, flash size, A/B.
    case "$LAYOUT" in
        16)  VSUF="";        PT_CSV=partitions.csv;        FLASH_MB=16; AB=1 ;;
        8ab) VSUF="-8mb-ab"; PT_CSV=partitions-8mb-ab.csv; FLASH_MB=8;  AB=1 ;;
        8)   VSUF="-8mb";    PT_CSV=partitions-8mb.csv;    FLASH_MB=8;  AB=0 ;;
        4ab) VSUF="-4mb-ab"; PT_CSV=partitions-4mb-ab.csv; FLASH_MB=4;  AB=1 ;;
        4)   VSUF="-4mb";    PT_CSV=partitions-4mb.csv;    FLASH_MB=4;  AB=0 ;;
        *) die "unknown flash layout '$LAYOUT' (16, 8ab, 8, 4ab or 4)" ;;
    esac
    PROFILE="$PROFILE$VSUF"; SUFFIX="$SUFFIX$VSUF"
    [ "$AB" = 1 ] || echo "WARNING: layout $LAYOUT has ONE firmware slot - UNSAFE: an SD update overwrites the running firmware (own risk: a power cut during it and nothing starts), and once locked never a safe update by cable either. ${FLASH_MB}ab is the A/B layout for $FLASH_MB MB."
    # arduino-cli wants the sketch folder named after the .ino file.
    [ "$(basename "$ROOT")" = "ColdPunk" ] ||
        die "the project folder must be named ColdPunk (it is $(basename "$ROOT"))"

    os=$(uname -s); arch=$(uname -m)
    case "$os/$arch" in
        Linux/x86_64)
            CLI_PKG=Linux_64bit.tar.gz;  CLI_SHA=28a8e119c498a25607821c36cb2dc49e8463941b261a0d99091baa7bc692dd2b
            ET_PKG=linux-amd64.tar.gz;   ET_SHA=e9cc641f8e4a0b644b52836d7a6b59f3c6d3261213c5ccc41f8f3c3035d06aa4
            PY_PKG=x86_64-unknown-linux-gnu; PY_SHA=c218f50baeb2c06a30c2f03db5986b2bad6ab7c8a52faad2d5a59bda0677b93a ;;
        Linux/aarch64|Linux/arm64)
            CLI_PKG=Linux_ARM64.tar.gz;  CLI_SHA=1e69e077479f300614d4551334e0a33f08ee40b04315d83b8e7e0e94f0d0ee62
            ET_PKG=linux-aarch64.tar.gz; ET_SHA=dd2613cdc8e73d1200a3daff2025ff51daa5bbdb3a352fe35d6b7377891aecc8
            PY_PKG=aarch64-unknown-linux-gnu; PY_SHA=bc74cf1bb517651868342b0619b21eaaf9f94a2022c9c61886dd980e16fb091b ;;
        Darwin/x86_64)
            CLI_PKG=macOS_64bit.tar.gz;  CLI_SHA=c982e940027996bea9901050e95fae99c59c1dcfee54beedecaf28141e7bf2e7
            ET_PKG=macos-amd64.tar.gz;   ET_SHA=f8ec4fcaf7d79845a0e8ad60b24be9f584d8fe03f341b5ad4ec0df0ec855e670
            PY_PKG=x86_64-apple-darwin; PY_SHA=ba02164e4db381af8c288c0bc1657584a835e9121a0fa2836b0f2e712ff8cdf5 ;;
        Darwin/arm64)
            CLI_PKG=macOS_ARM64.tar.gz;  CLI_SHA=cb952e8c1621c95ef5f1d17831c945e3d0ec5973f89c557a7ec8feb9c4f7d4c9
            ET_PKG=macos-arm64.tar.gz;   ET_SHA=f63f7203d88cfe4c17aea34d6cf82769458ce204e49a05816c6384c2d299e6ca
            PY_PKG=aarch64-apple-darwin; PY_SHA=e18ddd4c1e8f4a1d6c4590b37f423d76aec734447edc20ed08e93983d95f2132 ;;
        *) die "no prebuilt tools for $os/$arch" ;;
    esac
    mkdir -p "$TC/downloads"
}

# ---- coldpunk.conf (configure.sh) ---------------------------------------------
# CONF_BOARD, CONF_LAYOUT, CONF_TYPE (plain|secure), CONF_KIND; empty without
# the file. Read line by line, never run as a script.
cp_conf() {
    CONF_BOARD=; CONF_LAYOUT=; CONF_TYPE=; CONF_KIND=; CONF_USERS=; CONF_LINKS=; CONF_LOGO=; CONF_PMS=; CONF_EXT=
    f="$ROOT/coldpunk.conf"
    [ -f "$f" ] || return 0
    conf_get() { sed -n "s/^$1=//p" "$f" | head -n 1 | tr -d ' \t\r'; }
    CONF_BOARD=$(conf_get BOARD | tr -cd 'A-Za-z0-9_')
    v=$(conf_get LAYOUT); case "$v" in 16|8ab|8|4ab|4) CONF_LAYOUT=$v ;; esac
    v=$(conf_get TYPE);   case "$v" in plain|secure) CONF_TYPE=$v ;; esac
    v=$(conf_get KIND);   case "$v" in release|debug) CONF_KIND=$v ;; hid) CONF_KIND=release ;; esac
    # LINKS (2026-11-28); KIND=hid of before: release, the default links.
    v=$(conf_get LINKS);  [ -z "$v" ] || CONF_LINKS=$(cp_links_norm "$v") || CONF_LINKS=
    # 0.3.38: written before the audio link existed (no AUDIO_ASKED=1): the
    # old default meant "the default", which now includes audio.
    [ "$(conf_get AUDIO_ASKED)" = 1 ] || [ "$CONF_LINKS" != "$CP_LINKS_OLD_DEFAULT" ] ||
        CONF_LINKS=$CP_LINKS_DEFAULT
    v=$(conf_get USERS);  case "$v" in ''|*[!0-9]*) ;; *) CONF_USERS=$v ;; esac
    v=$(conf_get LOGO);   case "$v" in auto|raw|lz4|svg|none) CONF_LOGO=$v ;; esac
    v=$(conf_get PMS);    case "$v" in on|off) CONF_PMS=$v ;; esac
    v=$(conf_get EXT);    case "$v" in auto|on|off) CONF_EXT=$v ;; esac
}

# ---- the Monero logo (2026-11-30, src/ui/logo_select.h) -----------------------
# LOGO= of coldpunk.conf or the argument logo=...:
#   raw   the sticker (res/sticker.webp) uncompressed, read straight from flash
#   lz4   the sticker LZ4-packed, unpacked into PSRAM when shown
#   svg   no sticker: only the two vector logos (~4 KB)
#   none  no logo
# raw and lz4 carry the vector logos too (heart from res/sticker.svg, round
# symbol); Settings > Logo picks one of what the build has (0.3.20).
#   auto  (default) raw if the firmware then still leaves CP_LOGO_SPARE bytes
#         of its slot (app0) free, else lz4 if that does, else svg: built in
#         that order, a rebuild only recompiles the logo and links again.
# The sticker's size follows the board's panel (96/160/256 px wide; raw
# 26/73/187 KB, lz4 7.6/15/27 KB).
CP_LOGO_SPARE=65536
# cp_logo KIND: src/config/logo_config.h (rewritten only on a change).
cp_logo() {
    lg="$ROOT/src/config/logo_config.h"
    K=$(printf '%s' "$1" | tr a-z A-Z)
    {
        echo "// Generated by the build scripts (tools/build/lib.sh) from LOGO= of"
        echo "// coldpunk.conf or the build arguments. Not in git. See src/ui/logo_select.h."
        echo "#define MW_LOGO_KIND MW_LOGO_$K"
    } > "$lg.new"
    if cmp -s "$lg.new" "$lg"; then rm -f "$lg.new"; else mv "$lg.new" "$lg"; fi
}

# cp_users_max LAYOUT: the most account slots a layout holds; cp_users_def
# LAYOUT: the default of app_config.h (0.3.79: 16 on 16 and 8 MB).
cp_users_max() { case "$1" in 4ab) echo 2 ;; 4) echo 12 ;; *) echo 24 ;; esac; }
cp_users_def() { case "$1" in 4ab) echo 2 ;; 4) echo 12 ;; *) echo 16 ;; esac; }

# cp_links: src/config/links_config.h for this build (2026-11-28): the
# MW_USE_* of app_config.h for LINKS; the default writes nothing.
cp_links() {
    lf="$ROOT/src/config/links_config.h"
    {
        echo "// Generated by the build scripts (tools/build/lib.sh) from LINKS= of"
        echo "// coldpunk.conf (configure) or the build arguments. Not in git."
        echo "// See src/config/app_config.h."
        if [ "$LINKS" != "$CP_LINKS_DEFAULT" ]; then
            for x in serial hid sd camera audio ble; do
                X=$(printf '%s' "$x" | tr a-z A-Z); v=0
                case ",$LINKS," in *",$x,"*) v=1 ;; esac
                echo "#define MW_USE_$X $v"
            done
        fi
    } > "$lf.tmp" && mv "$lf.tmp" "$lf"
}

# cp_users: src/config/users_config.h for this build (2026-11-28). USERS of
# coldpunk.conf counts only for the layout configure chose; a number other
# than the default of the layout is written, the default writes nothing.
cp_users() {
    uf="$ROOT/src/config/users_config.h"
    max=$(cp_users_max "$LAYOUT"); def=$(cp_users_def "$LAYOUT"); USERS=$def
    {
        echo "// Generated by the build scripts (tools/build/lib.sh) from USERS= of"
        echo "// coldpunk.conf (configure). Not in git. See src/config/app_config.h."
        if [ -n "${CONF_USERS:-}" ] && [ "$CONF_LAYOUT" = "$LAYOUT" ] && [ "$CONF_USERS" != "$def" ]; then
            [ "$CONF_USERS" -ge 1 ] && [ "$CONF_USERS" -le "$max" ] ||
                die "USERS=$CONF_USERS in coldpunk.conf: layout $LAYOUT holds 1 to $max account slots (configure)"
            USERS=$CONF_USERS
            # MW_USERS_MIN: up to 3 slots every one can be an account; more
            # keep the 2/3 of app_config.h (the capacity hides the count).
            mn=$USERS; [ "$USERS" -le 3 ] || mn=$((USERS * 2 / 3))
            echo "#if defined(MW_FLASH_MB) && MW_FLASH_MB == $FLASH_MB"
            echo "#if defined(MW_FLASH_AB) && MW_FLASH_AB == $AB"
            echo "#define MW_USERS_SLOTS $USERS"
            echo "#define MW_USERS_MIN $mn"
            echo "#endif"
            echo "#endif"
        elif [ -n "${CONF_USERS:-}" ] && [ "$CONF_LAYOUT" != "$LAYOUT" ]; then
            echo "NOTE: USERS=$CONF_USERS of coldpunk.conf is for layout $CONF_LAYOUT: this $LAYOUT build gets $def account slots." >&2
        fi
    } > "$uf.new"
    if cmp -s "$uf.new" "$uf"; then rm -f "$uf.new"; else mv "$uf.new" "$uf"; fi
    echo "Account slots in this build: $USERS (this ${FLASH_MB} MB flash layout allows 1..$max). Each slot is an account or an empty decoy of the same size."
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# fetch URL FILE SHA256: downloads once, checks the checksum every time.
fetch() {
    if [ ! -f "$2" ]; then
        echo "Downloading $1"
        if command -v curl >/dev/null 2>&1; then
            curl -fL --retry 3 -o "$2.part" "$1" || die "download failed: $1"
        else
            wget -O "$2.part" "$1" || die "download failed: $1"
        fi
        mv "$2.part" "$2"
    fi
    if [ "$(sha256 "$2")" != "$3" ]; then
        rm -f "$2"
        die "checksum mismatch for $(basename "$2") (removed; run again)"
    fi
}

# ---- esptool, espsecure, espefuse ---------------------------------------------
cp_esptool() {
    ET_DIR="$TC/esptool-$ESPTOOL_VERSION"
    if [ ! -x "$ET_DIR/esptool" ]; then
        f="$TC/downloads/esptool-v$ESPTOOL_VERSION-$ET_PKG"
        fetch "https://github.com/espressif/esptool/releases/download/v$ESPTOOL_VERSION/esptool-v$ESPTOOL_VERSION-$ET_PKG" "$f" "$ET_SHA"
        rm -rf "$ET_DIR.tmp"; mkdir -p "$ET_DIR.tmp"
        tar -xzf "$f" -C "$ET_DIR.tmp"
        rm -rf "$ET_DIR"; mv "$ET_DIR.tmp"/esptool-* "$ET_DIR"; rm -rf "$ET_DIR.tmp"
    fi
    ESPTOOL="$ET_DIR/esptool"; ESPSECURE="$ET_DIR/espsecure"; ESPEFUSE="$ET_DIR/espefuse"
}

# ---- arduino-cli and the Arduino build -----------------------------------------
cp_arduino_cli() {
    CLI="$TC/arduino-cli-$CLI_VERSION/arduino-cli"
    if [ ! -x "$CLI" ]; then
        f="$TC/downloads/arduino-cli_${CLI_VERSION}_$CLI_PKG"
        fetch "https://github.com/arduino/arduino-cli/releases/download/v$CLI_VERSION/arduino-cli_${CLI_VERSION}_$CLI_PKG" "$f" "$CLI_SHA"
        mkdir -p "$TC/arduino-cli-$CLI_VERSION"
        tar -xzf "$f" -C "$TC/arduino-cli-$CLI_VERSION"
    fi
    # Every folder arduino-cli uses lies inside toolchain/.
    CFG="$TC/arduino-cli.yaml"
    cat > "$CFG" <<EOF
# Written by the build scripts: arduino-cli keeps everything inside the project.
directories:
  data: '$TC/data'
  downloads: '$TC/downloads'
  user: '$TC/user'
build_cache:
  path: '$TC/cache'
updater:
  enable_notification: false
EOF
}

# The commit shown in About (src/config/build_commit.h).
cp_commit() {
    if command -v git >/dev/null 2>&1 && [ -d .git ]; then
        sh .githooks/update-build-commit || true
    fi
}

# BOARD (from board_config.h) and VERSION (MW_FIRMWARE_VERSION).
cp_board_version() {
    BOARD=$(sed -n 's/^[[:space:]]*#define[[:space:]]\{1,\}MW_BOARD_\([A-Za-z0-9_]*\).*/\1/p' board_config.h | head -n 1)
    [ -n "$BOARD" ] || die "no board selected in board_config.h"
    VERSION=$(sed -n 's/^#define[[:space:]]\{1,\}MW_FIRMWARE_VERSION[[:space:]]\{1,\}"\([^"]*\)".*/\1/p' src/config/app_config.h)
}

# ---- the core libraries with PMS (0.3.46, tools/core_pms/README.md) ----------
# The Arduino core 3.3.11 ships its ESP-IDF libraries with the ESP32-S3 memory
# protection (PMS) compiled out. Before every build the S3 libraries of the
# core in toolchain/data are swapped for the ColdPunk build with PMS
# (tools/core_pms, the stock ones kept as *.stock) - or put back with PMS=off
# in coldpunk.conf or COLDPUNK_PMS=off. Nothing happens when they already are
# what is wanted; after a swap toolchain/build and toolchain/cache are removed.
cp_pms_dirs() {   # the core's S3 library folders (with sdkconfig) under toolchain/data
    for sub in packages/esp32/tools internal; do
        [ -d "$TC/data/$sub" ] || continue
        find "$TC/data/$sub" -maxdepth 4 -type f -name sdkconfig 2>/dev/null
    done | sed 's|/sdkconfig$||' | grep 'esp32s3-libs' | grep '3\.3\.11' |
        grep -v -E '\.(stock|new-|pms)' | sort -u
}
cp_is_pms() { grep -q '^CONFIG_ESP_SYSTEM_MEMPROT_FEATURE=y' "$1/sdkconfig"; }
cp_pms() {
    mode=${COLDPUNK_PMS:-${CONF_PMS:-on}}
    kit="$ROOT/tools/core_pms"
    if [ ! -d "$kit" ]; then
        [ "$mode" = off ] || echo "PMS: tools/core_pms is missing - building with the stock core (no PMS)."
        return 0
    fi
    dirs=$(cp_pms_dirs)
    if [ -z "$dirs" ] && [ "$mode" != off ]; then
        # First build: arduino-cli downloads the core for the profile; the
        # compilation database alone is enough for that.
        echo "PMS: downloading the ESP32 core first..."
        "$CLI" --config-file "$CFG" compile --profile "$PROFILE" --build-path "$BUILD" \
            --only-compilation-database "$ROOT" >/dev/null || die "arduino-cli could not set up the core"
        dirs=$(cp_pms_dirs)
        if [ -z "$dirs" ]; then
            echo "PMS: WARNING: the core's esp32s3-libs 3.3.11 not found under $TC/data - building without PMS"
            return 0
        fi
    fi
    changed=
    for d in $dirs; do
        if [ "$mode" = off ]; then
            cp_is_pms "$d" || continue
            [ -d "$d.stock" ] || { echo "PMS: $d has PMS but no stock copy - left as it is"; continue; }
            rm -rf "$d.pms"
            mv "$d" "$d.pms" && mv "$d.stock" "$d" || die "PMS: could not restore $d"
            echo "PMS off: stock libraries back in $d"; changed=1
            continue
        fi
        cp_is_pms "$d" && continue
        if [ -d "$d.pms" ] && cp_is_pms "$d.pms"; then      # kept by PMS=off before
            if [ -d "$d.stock" ]; then rm -rf "$d"; else mv "$d" "$d.stock"; fi
            mv "$d.pms" "$d"
            echo "PMS on: core libraries with PMS back in $d"; changed=1
            continue
        fi
        zip="$kit/esp32s3-libs-3.3.11-pms.zip"
        if [ ! -f "$zip" ]; then
            ls "$kit"/esp32s3-libs-3.3.11-pms.zip.part* >/dev/null 2>&1 || die "PMS: no archive in $kit"
            cat "$kit"/esp32s3-libs-3.3.11-pms.zip.part* > "$zip.tmp" && mv "$zip.tmp" "$zip"
        fi
        [ "$(sha256 "$zip")" = "$CP_PMS_ZIP_SHA" ] || die "PMS: $zip checksum mismatch"
        tmp="$d.new-$$"
        rm -rf "$tmp"; mkdir -p "$tmp"
        echo "PMS: unpacking the core libraries with PMS (about 230 MB)..."
        unzip -q "$zip" -d "$tmp" || die "PMS: could not unpack $zip (unzip installed?)"
        cp_is_pms "$tmp/esp32s3-libs" || die "PMS: the archive is not the PMS build"
        if [ -d "$d.stock" ]; then rm -rf "$d"; else mv "$d" "$d.stock"; fi
        mv "$tmp/esp32s3-libs" "$d" && rm -rf "$tmp"
        echo "PMS on: core libraries with PMS in $d (stock kept as $d.stock)"; changed=1
    done
    if [ -n "$changed" ]; then
        rm -rf "$TC/build" "$TC/cache"
        echo "PMS: toolchain/build and toolchain/cache removed (rebuilt from scratch)"
    else
        [ "$mode" = off ] && echo "PMS: off (stock core libraries)" || echo "PMS: core libraries with PMS already in place"
    fi
}
CP_PMS_ZIP_SHA=f86a4ea92a0cbf45a8342eb29e2524235061cce7d11fa01fa9d0ca0ac5e3e849

# 0.3.58: src/config/ext_config.h, whether the firmware holds the Chrome
# extension (src/wallet/ext_pack.h). EXT= of coldpunk.conf: auto (default):
# when the firmware then fits its slot, with a smaller logo if need be; on;
# off. Layouts with a slot under 4 MB never do.
cp_ext() {
    xf="$ROOT/src/config/ext_config.h"
    {
        echo "// Generated by the build scripts (tools/build/lib.sh) from EXT= of"
        echo "// coldpunk.conf. Not in git. See src/wallet/ext_pack.h."
        echo "#define MW_EXT_EMBED $1"
    } > "$xf.new"
    if cmp -s "$xf.new" "$xf"; then rm -f "$xf.new"; else mv "$xf.new" "$xf"; fi
}
# A firmware without the extension for layout 16: its zip goes into the
# folder, flash.sh / flash.bat write it to a device with an empty storage.
cp_ext_zip() {
    EXT_ZIP=
    [ "$EXT_USED" = 0 ] && [ "$LAYOUT" = 16 ] || return 0
    v=$(sed -n 's/^#define MW_EXT_VERSION *"\([0-9.]*\)".*/\1/p' src/config/ext_archive.h)
    n=$(sed -n 's/^#define MW_EXT_SIZE *\([0-9]*\)u.*/\1/p' src/config/ext_archive.h)
    z="res/chrome-extension/ColdPunk-Wallet-$v.zip"
    if [ -f "$z" ] && [ "$(wc -c < "$z" | tr -d ' ')" = "$n" ]; then
        cp "$z" "$OUT/chrome-extension.zip"
        EXT_ZIP=chrome-extension.zip
    else
        echo "NOTE: $z is missing or not the one of ext_archive.h (tools/build/pack_ext.py): the extension has to come on an SD card."
    fi
}

# The logo: one build for raw/lz4/svg/none; auto tries raw, lz4, svg and
# keeps the first that leaves CP_LOGO_SPARE bytes of app0 free. Sets lk, fw.
cp_logo_build() {
    cp_ext "$EXT_USED"
    fw=0
    case "$LOGO" in auto) tries="raw lz4 svg" ;; *) tries=$LOGO ;; esac
    for lk in $tries; do
        cp_logo "$lk"
        if "$CLI" --config-file "$CFG" compile --profile "$PROFILE" \
            --build-path "$BUILD" --warnings default "$ROOT"; then
            fw=$(wc -c < "$BUILD/ColdPunk.ino.bin" | tr -d ' ')
            [ "$LOGO" = auto ] && [ "$lk" != svg ] && [ $((fw + CP_LOGO_SPARE)) -gt $((a0)) ] || break
            echo "Logo $lk: the firmware ($fw bytes) leaves less than $CP_LOGO_SPARE bytes of app0 ($((a0)) bytes) free - next: a smaller logo."
        else
            # Too big for the slot (arduino-cli checks it) or a real error:
            # the smaller logo builds or shows the error again.
            [ "$LOGO" = auto ] && [ "$lk" != svg ] || return 1
            echo "Logo $lk: the build failed - trying a smaller logo."
        fi
    done
    return 0
}
# Builds the sketch; BUILD: the folder with ColdPunk.ino.{bin,elf,...}.
# Then checks that the build took the layout's partition table and that the
# firmware fits its app0 (and app1).
cp_arduino_build() {
    BUILD="$TC/build/$PROFILE"
    cp_pms
    cp_update_key
    cp_users
    cp_links
    a0=$(awk -F, '$1 ~ /^app0/ { gsub(/[ \t]/, "", $5); print $5 }' "$ROOT/$PT_CSV")
    [ -n "$a0" ] || die "no app0 in $PT_CSV"
    EXT_USED=1
    [ "${CONF_EXT:-auto}" != off ] && [ $((a0)) -ge 4194304 ] || EXT_USED=0
    cp_logo_build && [ "$fw" -le $((a0)) ] || {
        [ "$EXT_USED" = 1 ] && [ "${CONF_EXT:-auto}" = auto ] || die "the build failed, or the firmware does not fit app0 of layout $LAYOUT ($((a0)) bytes)"
        echo "Next: the firmware without the Chrome extension."
        EXT_USED=0
        cp_logo_build || die "the build failed"
    }
    LOGO_USED=$lk
    echo "Logo: $LOGO_USED${LOGO:+ (LOGO=$LOGO)}"
    [ "$EXT_USED" = 1 ] && echo "Chrome extension: inside the firmware" || echo "Chrome extension: not in the firmware"
    cmp -s "$BUILD/partitions.csv" "$ROOT/$PT_CSV" ||
        die "the build did not take $PT_CSV as its partition table (sketch.yaml profile $PROFILE)"
    [ "$fw" -le $((a0)) ] ||
        die "the firmware ($fw bytes) does not fit app0 of layout $LAYOUT ($((a0)) bytes)"
    echo "Layout $LAYOUT: the firmware takes $fw of $((a0)) bytes of app0 ($((fw * 100 / a0))%)."
    cp_check_version "$BUILD/ColdPunk.ino.bin"
}

# cp_check_version BIN (2026-12-21, 0.3.52): the image's app description (esp_app_desc_t
# right after the first segment header, src/hal/app_desc_esp32.c) carries
# MW_FIRMWARE_VERSION as its version - what the web flasher and esptool show.
cp_check_version() {
    want=$(sed -n 's/^[[:space:]]*#define[[:space:]]\{1,\}MW_FIRMWARE_VERSION[[:space:]]\{1,\}"\([^"]*\)".*/\1/p' "$ROOT/src/config/app_config.h" | head -n 1)
    [ -n "$want" ] || die "no MW_FIRMWARE_VERSION in src/config/app_config.h"
    magic=$(od -An -tx1 -j 32 -N 4 "$1" | tr -d ' \n')
    [ "$magic" = 3254cdab ] || die "no app description at the start of $1"
    got=$(dd if="$1" bs=1 skip=48 count=32 2>/dev/null | tr -d '\000')
    [ "$got" = "$want" ] ||
        die "the image says version '$got', app_config.h says '$want' (src/hal/app_desc_esp32.c not linked first?)"
    echo "Version in the image: $got"
}

# cp_layout_files: layout.txt (this folder's layout), elf_sha256.txt (what
# Settings -> Firmware check shows) and the layout checks of the flash
# scripts into OUT.
cp_layout_files() {
    printf 'LAYOUT=%s\nFLASH_MB=%s\nAB=%s\n' "$LAYOUT" "$FLASH_MB" "$AB" > "$OUT/layout.txt"
    sha256 "$BUILD/ColdPunk.ino.elf" > "$OUT/elf_sha256.txt"
    cp tools/flash/layouts.txt tools/flash/layout.sh tools/flash/layout.ps1 "$OUT/"
}

# ---- ESP-IDF, only for its bootloader ------------------------------------------
# A portable Python, ESP-IDF 5.5.5 (the release archive, with submodules),
# its compiler, cmake and ninja, and its Python environment - about 3 GB
# downloaded on first use, 6 GB on disk.
cp_idf() {
    case "$TC" in *" "*) die "ESP-IDF does not work in a path with spaces: $TC" ;; esac
    PY_DIR="$TC/python-$PY_VERSION"
    PY="$PY_DIR/bin/python3"
    if [ ! -x "$PY" ]; then
        name="cpython-$PY_VERSION+$PY_RELEASE-$PY_PKG-install_only.tar.gz"
        f="$TC/downloads/$name"
        fetch "https://github.com/astral-sh/python-build-standalone/releases/download/$PY_RELEASE/cpython-$PY_VERSION+$PY_RELEASE-$PY_PKG-install_only.tar.gz" "$f" "$PY_SHA"
        rm -rf "$PY_DIR.tmp"; mkdir -p "$PY_DIR.tmp"
        tar -xzf "$f" -C "$PY_DIR.tmp"
        rm -rf "$PY_DIR"; mv "$PY_DIR.tmp/python" "$PY_DIR"; rm -rf "$PY_DIR.tmp"
    fi

    IDF_PATH="$TC/esp-idf-v$IDF_VERSION"
    if [ ! -f "$IDF_PATH/tools/idf.py" ]; then
        f="$TC/downloads/esp-idf-v$IDF_VERSION.zip"
        echo "ESP-IDF $IDF_VERSION is a 2 GB download (once)."
        fetch "https://github.com/espressif/esp-idf/releases/download/v$IDF_VERSION/esp-idf-v$IDF_VERSION.zip" "$f" "$IDF_SHA"
        rm -rf "$IDF_PATH.tmp"; mkdir -p "$IDF_PATH.tmp"
        echo "Unpacking ESP-IDF..."
        if command -v unzip >/dev/null 2>&1; then
            unzip -q "$f" -d "$IDF_PATH.tmp" || die "unpacking ESP-IDF failed"
        else
            "$PY" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$f" "$IDF_PATH.tmp" ||
                die "unpacking ESP-IDF failed"
        fi
        rm -rf "$IDF_PATH"; mv "$IDF_PATH.tmp/esp-idf-v$IDF_VERSION" "$IDF_PATH"; rm -rf "$IDF_PATH.tmp"
    fi

    IDF_TOOLS_PATH="$TC/idf-tools"
    export IDF_PATH IDF_TOOLS_PATH
    export PIP_CACHE_DIR="$TC/pip-cache"
    export IDF_COMPONENT_MANAGER=0 IDF_CCACHE_ENABLE=0
    export IDF_COMPONENT_CACHE_PATH="$TC/idf-component-cache"
    stamp="$IDF_TOOLS_PATH/.coldpunk-$IDF_VERSION-py$PY_VERSION"
    if [ ! -f "$stamp" ]; then
        "$PY" "$IDF_PATH/tools/idf_tools.py" --non-interactive install \
            "xtensa-esp-elf@$IDF_GCC" "cmake@$IDF_CMAKE" "ninja@$IDF_NINJA" ||
            die "installing the ESP-IDF tools failed"
        "$PY" "$IDF_PATH/tools/idf_tools.py" --non-interactive install-python-env ||
            die "installing the ESP-IDF Python environment failed"
        touch "$stamp"
    fi
    IDF_PYTHON_ENV_PATH=$(ls -d "$IDF_TOOLS_PATH"/python_env/idf5.5_py*_env 2>/dev/null | head -n 1)
    [ -n "$IDF_PYTHON_ENV_PATH" ] || die "no ESP-IDF Python environment in $IDF_TOOLS_PATH"
    export IDF_PYTHON_ENV_PATH
    VENV_PY="$IDF_PYTHON_ENV_PATH/bin/python"
    cmake_bin=$(dirname "$(find "$IDF_TOOLS_PATH/tools/cmake/$IDF_CMAKE" -type f -name cmake -perm -u+x | head -n 1)")
    IDF_PATHS="$IDF_TOOLS_PATH/tools/xtensa-esp-elf/$IDF_GCC/xtensa-esp-elf/bin:$cmake_bin:$IDF_TOOLS_PATH/tools/ninja/$IDF_NINJA"
}

# cp_idf_bootloader plain|secure: builds tools/bootloader with ESP-IDF;
# BL_BIN: the (unsigned) bootloader.bin.
cp_idf_bootloader() {
    cp_idf
    proj="$TC/bootloader/project"
    rm -rf "$proj"; mkdir -p "$TC/bootloader"; cp -R "$ROOT/tools/bootloader" "$proj"
    defaults="$proj/sdkconfig.defaults"
    [ "$1" = secure ] && defaults="$defaults;$proj/sdkconfig.secure"
    # The flash size in the bootloader's header: the layout's (2026-11).
    if [ "$FLASH_MB" != 16 ]; then
        printf '# CONFIG_ESPTOOLPY_FLASHSIZE_16MB is not set\nCONFIG_ESPTOOLPY_FLASHSIZE_%sMB=y\n' \
            "$FLASH_MB" > "$proj/sdkconfig.flash"
        defaults="$defaults;$proj/sdkconfig.flash"
    fi
    out="$TC/bootloader/$1-${FLASH_MB}mb"
    rm -rf "$out"
    echo "Building the ESP-IDF $IDF_VERSION bootloader ($1)"
    PATH="$IDF_PATHS:$IDF_PYTHON_ENV_PATH/bin:$PATH" \
        "$VENV_PY" "$IDF_PATH/tools/idf.py" -C "$proj" -B "$out" \
        -D "SDKCONFIG=$out/sdkconfig" -D "SDKCONFIG_DEFAULTS=$defaults" bootloader ||
        die "the bootloader build failed"
    BL_BIN="$out/bootloader/bootloader.bin"
    [ -f "$BL_BIN" ] || die "no bootloader.bin after the build"
    # 0.3.28: what the build really used, and the mark the firmware looks for
    # before it offers the eFuse counter (bootloader_components/cp_mark).
    cp_no_antirollback "$out/sdkconfig"
    grep -aq 'CPBLMARK:ARB=0;' "$BL_BIN" ||
        die "the bootloader has no ColdPunk mark (tools/bootloader/bootloader_components/cp_mark missing?)"
}

# ---- keys -----------------------------------------------------------------------
cp_keys_dir() {
    KEYS="${COLDPUNK_KEYS:-$ROOT/keys}"
    SB_KEY="$KEYS/secure_boot_signing_key.pem"
    FE_KEY="$KEYS/flash_encryption_key.bin"
}

# ---- the firmware update from the SD card (2026-11-28, docs/sd_update.md) ----------
# cp_update_key: src/config/update_key.h, the digest of the signing key's
# public part, built into the firmware: the device takes from the card only
# files signed with this key. Without keys/ the file says "no key" and the
# firmware has no SD update. Rewritten only when it changes (no rebuild).
cp_update_key() {
    cp_keys_dir
    uk="$ROOT/src/config/update_key.h"
    {
        echo "// Generated by the build scripts (tools/build/lib.sh): the SD update key."
        echo "// Not in git. See docs/sd_update.md."
        if [ -f "$SB_KEY" ]; then
            "$ESPSECURE" digest-sbv2-public-key --keyfile "$SB_KEY" --output "$TC/update_key.bin" >/dev/null ||
                die "cannot read $SB_KEY"
            bytes=$(od -An -tx1 -v "$TC/update_key.bin" | tr -s ' \n' '  ' | sed 's/^ *//; s/ *$//')
            echo "// Key digest $(echo "$bytes" | tr -d ' ')"
            echo "#define MW_UPDATE_KEY_N 1"
            echo "#define MW_UPDATE_KEY_DIGESTS { { $(echo "$bytes" | sed 's/\([0-9a-f][0-9a-f]\)/0x\1,/g; s/,$//') } }"
            rm -f "$TC/update_key.bin"
        else
            echo "// No keys/secure_boot_signing_key.pem (make-keys.sh): no SD update."
            echo "#define MW_UPDATE_KEY_N 0"
        fi
    } > "$uk.new"
    if cmp -s "$uk.new" "$uk"; then rm -f "$uk.new"; else mv "$uk.new" "$uk"; fi
    if [ -f "$SB_KEY" ]; then UPDATE_KEY=1; else UPDATE_KEY=0
        echo "NOTE: no $SB_KEY - this firmware gets no SD update key (make-keys.sh makes one)."
    fi
}

# cp_sign_app DIR: DIR/coldpunk.bin, the firmware padded and signed for Secure
# Boot V2 - the image of a secured device and the SD update file.
cp_sign_app() {
    # The same elf2image call as the Arduino recipe, plus --secure-pad-v2.
    # Checked first without the padding: it must give exactly Arduino's image.
    IMG_ARGS="--chip esp32s3 elf2image --flash-mode dio --flash-freq 80m --flash-size ${FLASH_MB}MB --elf-sha256-offset 0xb0"
    # shellcheck disable=SC2086
    "$ESPTOOL" $IMG_ARGS -o "$1/app_check.bin" "$BUILD/ColdPunk.ino.elf" >/dev/null
    cmp -s "$1/app_check.bin" "$BUILD/ColdPunk.ino.bin" ||
        die "the app image does not match the Arduino build (flash options changed? see IMG_ARGS)"
    # shellcheck disable=SC2086
    "$ESPTOOL" $IMG_ARGS --secure-pad-v2 -o "$1/app_padded.bin" "$BUILD/ColdPunk.ino.elf" >/dev/null
    "$ESPSECURE" sign-data --version 2 --keyfile "$SB_KEY" --output "$1/coldpunk.bin" "$1/app_padded.bin" >/dev/null
    "$ESPSECURE" verify-signature --version 2 --keyfile "$SB_KEY" "$1/coldpunk.bin" >/dev/null ||
        die "signature check of coldpunk.bin failed"
}

# cp_sd_package SIGNED_BIN: OUT/sd/coldpunk-<version>-<board><suffix>.bin (the
# file for the card; SD_FILE: its path in OUT) and the scripts that copy it.
cp_sd_package() {
    SD_FILE="sd/coldpunk-$VERSION-$BOARD$SUFFIX.bin"
    # The whole file goes into the other slot, the signature sector too.
    sz=$(wc -c < "$1" | tr -d ' ')
    [ "$sz" -le $((a0)) ] ||
        die "the SD update file ($sz bytes) does not fit the firmware slot of layout $LAYOUT ($((a0)) bytes)"
    mkdir -p "$OUT/sd"
    cp "$1" "$OUT/$SD_FILE"
    cp tools/flash/write-sd.sh tools/flash/write-sd.bat tools/flash/write-sd.ps1 "$OUT/"
    chmod +x "$OUT/write-sd.sh"
}

# ---- the firmware folder --------------------------------------------------------
# cp_out NAME: a fresh firmware/NAME (OUT).
cp_out() {
    OUT="$ROOT/firmware/$1"
    rm -rf "$OUT"; mkdir -p "$OUT"
}

# cp_sums DIR FILE...: SHA256SUMS.txt in DIR for the files (paths relative to DIR).
cp_sums() {
    d=$1; shift
    (
        cd "$d"
        for f in "$@"; do echo "$(sha256 "$f")  $f"; done > SHA256SUMS.txt
    )
}
