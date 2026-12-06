#!/usr/bin/env bash
# module-build.sh <arch> <kernel-out-dir> <module-dir>
# Builds an out-of-tree driver project (Kbuild/Makefile with obj-m) against
# the vdevgen kernel build tree.
source "$(dirname "$0")/common.sh"

arch=${1:?arch}; kout=${2:?kernel out}; mdir=${3:?module dir}
karch=$(kernel_arch "$arch")
cross=$(cross_compile "$arch")

make -C "$kout" M="$mdir" ARCH="$karch" CROSS_COMPILE="$cross" -j "$JOBS" modules
find "$mdir" -name '*.ko' -printf '[vdevgen] built %p\n'
