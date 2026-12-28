#!/bin/sh
# Rebuilds native/cn.wasm from the firmware sources. Usage: build-native.sh <ColdPunk/src> [zig]
set -e
S=$1; Z=${2:-zig}; D=$(dirname "$0")/..
$Z cc -target wasm32-wasi -mexec-model=reactor -O3 -w -DMW_HOST_BUILD=1 -I"$S" "$D/native/cn.c" "$S/crypto/cn_slow_hash.c" "$S/crypto/chacha.c" "$S/crypto/keccak.c" "$S/crypto/memzero.c" -Wl,--strip-all -o "$D/native/cn.wasm"
