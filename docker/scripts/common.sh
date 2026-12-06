#!/usr/bin/env bash
# Shared helpers for vdevgen container scripts. Source, don't execute.
set -euo pipefail

VDEVGEN_ROOT=${VDEVGEN_ROOT:-/vdevgen}
WORK=${WORK:-/work}
JOBS=${JOBS:-$(nproc)}

log() { printf '[vdevgen] %s\n' "$*" >&2; }
die() { printf '[vdevgen] ERROR: %s\n' "$*" >&2; exit 1; }

# kernel ARCH value for an arch name used by vdevgen
kernel_arch() {
    case "$1" in
        x86_64) echo x86_64 ;;
        arm64|aarch64) echo arm64 ;;
        *) die "unsupported arch $1" ;;
    esac
}

cross_compile() {
    case "$1" in
        x86_64) echo "" ;;
        arm64|aarch64) echo "aarch64-linux-gnu-" ;;
    esac
}
