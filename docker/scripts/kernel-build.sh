#!/usr/bin/env bash
# kernel-build.sh <arch> <src-dir> <out-dir> [FLAVOR=gen|fuzz] [DEP:SYM=y|m ...] [CONFIG_SYM ...]
#
# Out-of-tree (O=) incremental kernel build.
#  * first run: <arch> defconfig (or <out-dir>/base.config, a custom tree's own
#    config) + vdevgen fragments (config/kernel/*.config)
#  * every CONFIG_SYM given is enabled as a module (=m); the script fails if
#    Kconfig dependencies prevent that, printing what the symbol depends on
#  * DEP:SYM=v are Kconfig dependencies of those symbols (resolved by
#    vdevgen.analysis.kconfig on the host); they are enabled first
#  * installs stripped modules into <out-dir>/modroot and prints the release
source "$(dirname "$0")/common.sh"

arch=${1:?arch}; shift
src=${1:?src}; shift
out=${1:?out}; shift
# FLAVOR=gen (device generation: no bug detectors) or FLAVOR=fuzz (KASAN,
# KCOV...): config/kernel/<flavor>.config is merged after the common fragments
flavor=fuzz
if [[ "${1:-}" == FLAVOR=* ]]; then flavor=${1#FLAVOR=}; shift; fi
flavor_frag="$VDEVGEN_ROOT/config/kernel/$flavor.config"
[[ -f "$flavor_frag" ]] || die "no kernel config fragment for flavor $flavor"
karch=$(kernel_arch "$arch")
cross=$(cross_compile "$arch")
mk() { make -C "$src" O="$out" ARCH="$karch" CROSS_COMPILE="$cross" -j "$JOBS" "$@"; }

mkdir -p "$out"
if [[ ! -f "$out/.config" ]]; then
    if [[ -f "$out/base.config" ]]; then
        # a custom kernel tree: start from the config it was built with (the
        # one its out-of-tree modules match), plus the vdevgen fragments
        log "creating config for $arch from the tree's own config"
        cp "$out/base.config" "$out/.config"
        mk olddefconfig
    else
        log "creating base config for $arch"
        mk defconfig
    fi
    frags=("$VDEVGEN_ROOT/config/kernel/common.config" "$VDEVGEN_ROOT/config/kernel/$karch.config")
    [[ "$karch" == x86_64 ]] && frags+=("$src/kernel/configs/kvm_guest.config")
    frags+=("$flavor_frag")
    (cd "$out" && ARCH="$karch" CROSS_COMPILE="$cross" \
        "$src/scripts/kconfig/merge_config.sh" -m -O "$out" "$out/.config" "${frags[@]}")
    mk olddefconfig
else
    # an existing config: built-in (=y) symbols added to the vdevgen fragments
    # since it was created (e.g. a new bus's host controller) are enabled too
    # (a symbol Kconfig resolves otherwise, e.g. a choice, is tried quietly)
    added=()
    for f in "$VDEVGEN_ROOT/config/kernel/common.config" "$VDEVGEN_ROOT/config/kernel/$karch.config" "$flavor_frag"; do
        [[ -f "$f" ]] || continue
        while IFS= read -r line; do
            [[ $line =~ ^CONFIG_([A-Za-z0-9_]+)=y$ ]] || continue
            sym=${BASH_REMATCH[1]}
            grep -qE "^CONFIG_${sym}=y$" "$out/.config" && continue
            "$src/scripts/config" --file "$out/.config" --enable "$sym"
            added+=("$sym")
        done < "$f"
    done
    if (( ${#added[@]} )); then
        mk olddefconfig >/dev/null
        for sym in "${added[@]}"; do
            grep -qE "^CONFIG_${sym}=y$" "$out/.config" && log "base config: CONFIG_${sym}=y"
        done
    fi
fi

# the flavor's "is not set" symbols stay off (a tree's own .config, or an
# older vdevgen config, may enable them)
off=()
while IFS= read -r line; do
    [[ $line =~ ^#\ CONFIG_([A-Za-z0-9_]+)\ is\ not\ set$ ]] || continue
    sym=${BASH_REMATCH[1]}
    grep -qE "^CONFIG_${sym}=(y|m)$" "$out/.config" || continue
    "$src/scripts/config" --file "$out/.config" --disable "$sym"
    off+=("$sym")
done < "$flavor_frag"
if (( ${#off[@]} )); then
    mk olddefconfig >/dev/null
    log "$flavor kernel: turned off ${off[*]}"
fi
log "kernel flavor: $flavor ($(grep -cE '^CONFIG_(KASAN|KCOV)=y$' "$out/.config") of KASAN/KCOV on)"

# a driver that does not build must not stay in the config: every later
# build (the next driver of a benchmark) would fail on it too. Keep the
# config from before this driver's symbols and restore it on failure.
if (( $# )); then
    cp "$out/.config" "$out/.config.vdevgen-prev"
    restore_cfg() {
        local rc=$?
        if (( rc )) && [[ -f "$out/.config.vdevgen-prev" ]]; then
            mv "$out/.config.vdevgen-prev" "$out/.config"
            printf '[vdevgen] restored the previous .config (the requested driver did not build)\n' >&2
        fi
        rm -f "$out/.config.vdevgen-prev"
        return $rc
    }
    trap restore_cfg EXIT
fi

# Kconfig dependencies first (not verified individually)
targets=()
for a in "$@"; do
    if [[ $a == DEP:* ]]; then
        a=${a#DEP:}; sym=${a%%=*}; v=${a#*=}
        # never downgrade a built-in symbol (e.g. a bus host from the base config)
        grep -qE "^CONFIG_${sym}=y$" "$out/.config" && continue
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
