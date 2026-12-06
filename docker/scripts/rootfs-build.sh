#!/usr/bin/env bash
# rootfs-build.sh <arch> <buildroot-src> <out-dir>
#
# Builds the base initramfs (rootfs.cpio.gz) with Buildroot. It contains
# busybox and the device-inspection tools. The guest agent (/init) and the
# kernel modules are appended per run by mkinitrd.sh: userspace is independent
# of the kernel version (stable syscall ABI), modules are not.
source "$(dirname "$0")/common.sh"

arch=${1:?arch}
br=${2:?buildroot-src}
out=${3:?out}
karch=$(kernel_arch "$arch")

mkdir -p "$out" "$WORK/dl/buildroot"
cat "$VDEVGEN_ROOT/config/buildroot/common.config" \
    "$VDEVGEN_ROOT/config/buildroot/$karch.config" > "$out/vdevgen_defconfig"
echo "BR2_DL_DIR=\"$WORK/dl/buildroot\"" >> "$out/vdevgen_defconfig"

make -C "$br" O="$out" BR2_DEFCONFIG="$out/vdevgen_defconfig" defconfig
make -C "$br" O="$out" -j "$JOBS"
ls -l "$out/images/rootfs.cpio.gz"
log "rootfs build OK"
