#!/usr/bin/env bash
# module-build.sh <arch> <kernel-out-dir> <module-dir> [<kernel-src-dir>]
# Builds an out-of-tree driver project against a vdevgen kernel build tree.
#  1. Kbuild: make -C <kernel-out-dir> M=<module-dir> modules (the project's
#     Kbuild/Makefile obj-m part)
#  2. if that fails and the project has a Makefile: its own default target,
#     run in the module dir with the variables such Makefiles use for the
#     kernel tree pointed at <kernel-src-dir> (and O=<kernel-out-dir>, which
#     the kernel's make inherits), e.g. for extra -I flags it adds there
source "$(dirname "$0")/common.sh"

arch=${1:?arch}; kout=${2:?kernel out}; mdir=${3:?module dir}; ksrc=${4:-}
karch=$(kernel_arch "$arch")
cross=$(cross_compile "$arch")

if make -C "$kout" M="$mdir" ARCH="$karch" CROSS_COMPILE="$cross" -j "$JOBS" modules; then
    find "$mdir" -name '*.ko' -printf '[vdevgen] built %p\n'
    exit 0
fi
mk=
for n in GNUmakefile makefile Makefile; do [[ -f "$mdir/$n" ]] && { mk=$n; break; }; done
if [[ -z "$mk" || -z "$ksrc" ]]; then
    die "Kbuild build failed"
fi
vars=(KERNEL_SRC KSRC KDIR KERNELDIR KERNEL_DIR KERNEL_PATH KERNEL_SOURCE KERNEL_SRC_DIR LINUX_SRC LINUX_DIR KBUILD_DIR)
log "Kbuild build failed; trying the project's own $mk (default target) with" \
    "${vars[*]} = $ksrc, O = $kout, ARCH = $karch"
find "$mdir" \( -name '*.o' -o -name '*.ko' -o -name '.*.cmd' \) -delete
args=()
for v in "${vars[@]}"; do args+=("$v=$ksrc"); done
if (cd "$mdir" && make -f "$mk" "${args[@]}" O="$kout" ARCH="$karch" CROSS_COMPILE="$cross" -j "$JOBS"); then
    n=$(find "$mdir" -name '*.ko' | wc -l)
    (( n )) || die "the project's $mk ran but built no .ko"
    find "$mdir" -name '*.ko' -printf '[vdevgen] built %p\n'
    exit 0
fi
die "the project's $mk failed too (variables set: ${vars[*]} = $ksrc, O = $kout)"
