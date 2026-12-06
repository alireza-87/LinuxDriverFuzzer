#!/usr/bin/env bash
# mkinitrd.sh <base-cpio.gz> <kernel-out-dir> <agent-dir> <out-initrd> [extra.ko ...]
#
# Builds the per-run initramfs = base Buildroot rootfs + an overlay archive
# with the guest agent (/init), the kernel's modules (exact kernel release)
# and any out-of-tree driver modules (installed to lib/modules/<rel>/extra).
# Linux unpacks concatenated cpio archives in order, later entries win.
source "$(dirname "$0")/common.sh"

base=${1:?base cpio}; kout=${2:?kernel out}; agent=${3:?agent dir}; out=${4:?out}
shift 4

rel=$(cat "$kout/kernelrelease")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

install -D -m 0755 "$agent/init" "$stage/init"
mkdir -p "$stage/lib/modules"
cp -a "$kout/modroot/lib/modules/$rel" "$stage/lib/modules/"
if (( $# )); then
    mkdir -p "$stage/lib/modules/$rel/extra"
    for ko in "$@"; do
        install -m 0644 "$ko" "$stage/lib/modules/$rel/extra/"
        # strip debug info, keep symbols for ftrace/kallsyms
        strip --strip-debug "$stage/lib/modules/$rel/extra/$(basename "$ko")" 2>/dev/null || true
    done
fi
depmod -b "$stage" "$rel"

(cd "$stage" && find . -mindepth 1 | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -1) > "$out.overlay"
cat "$base" "$out.overlay" > "$out"
rm -f "$out.overlay"
log "initrd $out (kernel $rel, $(du -h "$out" | cut -f1))"
