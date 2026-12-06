#!/usr/bin/env bash
# fuzz-build.sh <qemu-src> <out-dir>
#
# Builds the two native pieces of a device-side fuzzing campaign:
#   vdevgen-cov.so  QEMU TCG plugin: driver edge coverage -> AFL++ bitmap
#   vdevgen-shim    afl-fuzz target (AFL++ persistent forkserver, no
#                   coverage instrumentation of its own)
source "$(dirname "$0")/common.sh"

src=${1:?qemu-src}
out=${2:?out}
mkdir -p "$out"
inc=(-I "$VDEVGEN_ROOT/qemu-support/include")

log "building vdevgen-cov.so (QEMU plugin API: $src/include/plugins)"
gcc -O2 -g -Wall -shared -fPIC "${inc[@]}" -I "$src/include/plugins" \
    $(pkg-config --cflags glib-2.0) \
    "$VDEVGEN_ROOT/fuzz/plugin/vdevgen-cov.c" -o "$out/vdevgen-cov.so"

log "building vdevgen-shim (afl-clang-fast, persistent mode)"
# instrument nothing in the shim itself: only the forkserver/persistent
# runtime is wanted (its wait loops would add unstable edges)
echo "fun: vdevgen_shim_instrument_nothing" > "$out/allowlist.txt"
AFL_LLVM_ALLOWLIST="$out/allowlist.txt" AFL_QUIET=1 \
    afl-clang-fast -O2 -g "${inc[@]}" "$VDEVGEN_ROOT/fuzz/shim/vdevgen-shim.c" -o "$out/vdevgen-shim"
log "fuzz components built in $out"
