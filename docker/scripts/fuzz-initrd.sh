#!/usr/bin/env bash
# fuzz-initrd.sh <run-initrd> <base-cpio.gz> <agent-dir> <out>
#
# Campaign initramfs: the run's own initrd (its kernel's exact modules), then
# the current base rootfs (newer user-space tools), then the current guest
# agent. Linux unpacks concatenated archives in order; later files win.
source "$(dirname "$0")/common.sh"

run_initrd=${1:?run initrd}; base=${2:?base cpio}; agent=${3:?agent dir}; out=${4:?out}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
install -D -m 0755 "$agent/init" "$stage/init"
(cd "$stage" && find . -mindepth 1 | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -1) > "$out.agent"
cat "$run_initrd" "$base" "$out.agent" > "$out"
rm -f "$out.agent"
log "campaign initrd $out ($(du -h "$out" | cut -f1))"
