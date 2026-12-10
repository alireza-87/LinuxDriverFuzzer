#!/usr/bin/env bash
# Shared helpers for vdevgen container scripts. Source, don't execute.
set -euo pipefail

VDEVGEN_ROOT=${VDEVGEN_ROOT:-/vdevgen}
WORK=${WORK:-/work}
JOBS=${JOBS:-$(nproc)}

# Some Docker setups (docker.service with LimitNOFILE=infinity) give containers an open-file limit
# of about a billion. When the kernel or Docker refuses close_range (kernels before 5.9, older
# Docker seccomp profiles), fakeroot (Buildroot's rootfs image step) closes every descriptor up to
# that limit one by one: minutes to hours that look like a hang. No build here needs more than
# 65536 open files, and lowering the soft limit needs no privileges.
_nofile=$(ulimit -Sn)
if [ "$_nofile" = unlimited ] || [ "$_nofile" -gt 65536 ]; then
    ulimit -Sn 65536
fi
unset _nofile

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
