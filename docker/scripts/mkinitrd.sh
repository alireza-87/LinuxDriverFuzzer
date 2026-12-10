#!/usr/bin/env bash
# mkinitrd.sh <base-cpio.gz> <kernel-out-dir> <agent-dir> <out-initrd> [ENOSYS=n,n,...] [FIRMWARE=dir] [extra.ko ...]
#
# FIRMWARE=dir: a /lib/firmware tree (staged per run from the driver's
# firmware files, vdevgen.analysis.firmware) installed into the guest.
#
# ENOSYS=...: syscall numbers a custom kernel uses for its own syscalls where
# current Linux has others; the guest's user space gets ENOSYS for them
# (agent/enosys.c, run under it by /init) so it falls back to older calls.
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
nrs=; fwdir=
while [[ "${1:-}" == ENOSYS=* || "${1:-}" == FIRMWARE=* ]]; do
    case "$1" in
        ENOSYS=*)   nrs=${1#ENOSYS=} ;;
        FIRMWARE=*) fwdir=${1#FIRMWARE=} ;;
    esac
    shift
done
if [[ -n "$fwdir" ]]; then
    mkdir -p "$stage/lib/firmware"
    cp -a "$fwdir/." "$stage/lib/firmware/"
    log "firmware: $(find "$stage/lib/firmware" -type f | wc -l) files installed in /lib/firmware"
fi
if grep -q '^CONFIG_ARM64=y' "$kout/.config"; then cc=aarch64-linux-gnu-gcc; else cc=gcc; fi
# exercises an RTC driver's alarm interrupt (the agent's rtc case)
mkdir -p "$stage/bin"
$cc -static -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -fno-pie -no-pie -O2 \
    -o "$stage/bin/vdevgen-rtcalarm" "$agent/rtcalarm.c" || die "vdevgen-rtcalarm did not build"
# reads a comedi board's inputs with the COMEDI_INSN ioctl (the agent's comedi case)
$cc -static -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -fno-pie -no-pie -O2 \
    -o "$stage/bin/vdevgen-comedi" "$agent/comedi.c" || die "vdevgen-comedi did not build"
if [[ -n "$nrs" ]]; then
    grep -q '^CONFIG_SECCOMP_FILTER=y' "$kout/.config" || die "ENOSYS needs CONFIG_SECCOMP_FILTER=y in the kernel"
    mkdir -p "$stage/bin" "$stage/sbin" "$stage/etc"
    $cc -static -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -fno-pie -no-pie -O2 \
        -o "$stage/bin/vdevgen-enosys" "$agent/enosys.c"
    ln -s /bin/vdevgen-enosys "$stage/sbin/vdevgen-modprobe"
    echo "$nrs" | tr , ' ' > "$stage/etc/vdevgen-enosys"
    log "guest user space: syscalls $nrs return ENOSYS (the kernel uses these numbers for its own syscalls)"
fi
mkdir -p "$stage/lib/modules"
cp -a "$kout/modroot/lib/modules/$rel" "$stage/lib/modules/"
if (( $# )); then
    mkdir -p "$stage/lib/modules/$rel/extra"
    for ko in "$@"; do
        # a custom build of an in-tree module (same name, - = _) replaces it:
        # depmod ranks the kernel's own directory above extra/, so modprobe
        # would otherwise load the stock module
        n=$(basename "$ko" .ko)
        find "$stage/lib/modules/$rel/kernel" \( -name "$(echo "$n" | tr - _).ko*" -o -name "$(echo "$n" | tr _ -).ko*" \) \
            -printf "[vdevgen] custom $n replaces in-tree %P\n" -delete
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
