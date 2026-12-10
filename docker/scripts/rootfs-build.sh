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
# vdevgen's own patches to Buildroot packages, config/buildroot/patches/<package>/
echo "BR2_GLOBAL_PATCH_DIR=\"$VDEVGEN_ROOT/config/buildroot/patches\"" >> "$out/vdevgen_defconfig"

make -C "$br" O="$out" BR2_DEFCONFIG="$out/vdevgen_defconfig" defconfig

# Buildroot applies patches only when it unpacks a package: rebuild one that was built before
# its patch was added (patched files carry a "vdevgen:" comment). fakeroot: without its patch the
# rootfs image step can wait forever in a container whose seccomp filter refuses close_range.
for d in "$out"/build/host-fakeroot-*/; do
    if [ -f "$d/faked.c" ] && ! grep -q "vdevgen:" "$d/faked.c"; then
        log "rebuilding host-fakeroot with config/buildroot/patches/fakeroot"
        make -C "$br" O="$out" host-fakeroot-dirclean
    fi
done
make -C "$br" O="$out" -j "$JOBS"
ls -l "$out/images/rootfs.cpio.gz"
log "rootfs build OK"
