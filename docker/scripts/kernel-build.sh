#!/usr/bin/env bash
# kernel-build.sh <arch> <src-dir> <out-dir> [DEP:SYM=y|m ...] [CONFIG_SYM ...]
#
# Out-of-tree (O=) incremental kernel build.
#  * first run: <arch> defconfig + vdevgen fragments (config/kernel/*.config)
#  * every CONFIG_SYM given is enabled as a module (=m); the script fails if
#    Kconfig dependencies prevent that, printing what the symbol depends on
#  * DEP:SYM=v are Kconfig dependencies of those symbols (resolved by
#    vdevgen.analysis.kconfig on the host); they are enabled first
#  * installs stripped modules into <out-dir>/modroot and prints the release
source "$(dirname "$0")/common.sh"

arch=${1:?arch}; shift
src=${1:?src}; shift
out=${1:?out}; shift
karch=$(kernel_arch "$arch")
cross=$(cross_compile "$arch")
mk() { make -C "$src" O="$out" ARCH="$karch" CROSS_COMPILE="$cross" -j "$JOBS" "$@"; }

mkdir -p "$out"
if [[ ! -f "$out/.config" ]]; then
    log "creating base config for $arch"
    mk defconfig
    frags=("$VDEVGEN_ROOT/config/kernel/common.config" "$VDEVGEN_ROOT/config/kernel/$karch.config")
    [[ "$karch" == x86_64 ]] && frags+=("$src/kernel/configs/kvm_guest.config")
    (cd "$out" && ARCH="$karch" CROSS_COMPILE="$cross" \
        "$src/scripts/kconfig/merge_config.sh" -m -O "$out" "$out/.config" "${frags[@]}")
    mk olddefconfig
fi

# Kconfig dependencies first (not verified individually)
targets=()
for a in "$@"; do
    if [[ $a == DEP:* ]]; then
        a=${a#DEP:}; sym=${a%%=*}; v=${a#*=}
        if [[ $v == m ]]; then "$src/scripts/config" --file "$out/.config" --module "$sym"
        else "$src/scripts/config" --file "$out/.config" --enable "$sym"; fi
        log "dependency CONFIG_${sym}=${v}"
    else
        targets+=("$a")
    fi
done
set -- "${targets[@]}"

# enable requested driver symbols as modules
if (( $# )); then
    for sym in "$@"; do
        sym=${sym#CONFIG_}
        "$src/scripts/config" --file "$out/.config" --module "$sym"
    done
    mk olddefconfig
    failed=0
    for sym in "$@"; do
        sym=${sym#CONFIG_}
        if grep -qE "^CONFIG_${sym}=(m|y)$" "$out/.config"; then
            log "CONFIG_${sym} enabled: $(grep -E "^CONFIG_${sym}=" "$out/.config")"
        else
            log "CONFIG_${sym} could NOT be enabled (unmet Kconfig dependencies)"
            failed=1
        fi
    done
    (( failed )) && die "driver Kconfig symbols could not be enabled"
fi

log "building kernel ($arch)"
mk all
mk scripts_gdb >/dev/null 2>&1 || true

rel=$(mk -s kernelrelease | tail -n1)
log "installing modules for $rel"
rm -rf "$out/modroot"
mk INSTALL_MOD_PATH="$out/modroot" INSTALL_MOD_STRIP=1 modules_install >/dev/null
echo "$rel" > "$out/kernelrelease"
log "kernel build OK: $rel"
