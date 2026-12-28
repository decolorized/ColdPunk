#!/bin/sh
# The firmware's exchange code as a PC program, for test/e2e.mjs. Usage: build-devsim.sh <ColdPunk/src> <out>
S=$1; exec gcc -std=gnu11 -O2 -w -DMW_HOST_BUILD=1 -I"$S" "$(dirname "$0")/../test/devsim.c" $(ls "$S"/crypto/*.c "$S"/monero/*.c "$S"/data/*.c "$S"/wallet/*.c "$S"/transfer/*.c | grep -v dev_logo) "$S/hal/hal_host.c" "$S/hal/log.c" "$S/hal/ui_heap.c" -lm -o "$2"
