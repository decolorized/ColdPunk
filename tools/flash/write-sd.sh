#!/bin/sh
# ColdPunk: copies the firmware update of this folder to an SD card
# (2026-11-28, docs/sd_update.md).
#
#   ./write-sd.sh [CARD]     CARD: the folder the card is mounted at, e.g.
#                            /media/$USER/SDCARD or /Volumes/SDCARD; left out,
#                            a single card found there is taken
#
# Checks the file against SHA256SUMS.txt, copies it to CARD/update/, reads
# the copy back and compares it, and prints the SHA-256 the device shows
# before the update (in groups of 4, as on its screen). Other ColdPunk files
# in CARD/update are left as they are; the device lists every one of them.
# Then: the card into the device, Settings -> Update firmware from SD.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in -h|--help) sed -n '2,14p' "$0"; exit 0 ;; esac
die() { echo "write-sd.sh: $*" >&2; exit 1; }
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

set -- "${1:-}"
pkg=
for f in sd/coldpunk-*.bin; do
    [ -f "$f" ] || continue
    [ -z "$pkg" ] || die "more than one file in sd/"
    pkg=$f
done
[ -n "$pkg" ] || die "no sd/coldpunk-*.bin here (build with keys/: build-update.sh)"
name=$(basename "$pkg")

# The folder itself first: the file must be the one the build wrote.
want=$(sed -n "s|^\([0-9a-f]\{64\}\)  $pkg\$|\1|p" SHA256SUMS.txt 2>/dev/null | head -n 1)
[ -n "$want" ] || die "$pkg is not in SHA256SUMS.txt"
have=$(sha256 "$pkg")
[ "$have" = "$want" ] || die "$pkg does not match SHA256SUMS.txt (damaged?)"

card=$1
if [ -z "$card" ]; then
    found=
    for d in /media/"${USER:-x}"/* /run/media/"${USER:-x}"/* /Volumes/*; do
        [ -d "$d" ] && [ -w "$d" ] || continue
        case "$d" in "/Volumes/Macintosh HD"*) continue ;; esac
        [ -z "$found" ] || die "more than one card: give its folder (./write-sd.sh /media/...)"
        found=$d
    done
    [ -n "$found" ] || die "no card found: give its folder (./write-sd.sh /media/...)"
    card=$found
fi
[ -d "$card" ] || die "$card is not a folder"
[ -w "$card" ] || die "$card is not writable"
printf 'Card: %s\nWrite %s (%s bytes) to %s/update/? [y/N] ' "$card" "$name" "$(wc -c < "$pkg" | tr -d ' ')" "$card"
read -r a || a=
case "$a" in y|Y|yes|д|Д) ;; *) echo "Nothing written."; exit 1 ;; esac

mkdir -p "$card/update"
dst="$card/update/$name"
rm -f "$dst.part"
cp "$pkg" "$dst.part" || die "copy failed (card full?)"
sync
mv -f "$dst.part" "$dst"
sync
got=$(sha256 "$dst")
[ "$got" = "$want" ] || { rm -f "$dst"; die "the copy on the card differs - removed. Try another card."; }

echo
echo "Written and compared: $dst"
echo "SHA-256 (the device shows it before the update):"
echo "$want" | tr 'a-f' 'A-F' | sed 's/\(....\)/\1 /g; s/ $//' | awk '{ print "  " $1 " " $2 " " $3 " " $4; print "  " $5 " " $6 " " $7 " " $8; print "  " $9 " " $10 " " $11 " " $12; print "  " $13 " " $14 " " $15 " " $16 }'
echo
echo "Eject the card (umount / Finder), put it into the device:"
echo "  Settings -> Update firmware from SD."
