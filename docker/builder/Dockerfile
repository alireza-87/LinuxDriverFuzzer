# vdevgen builder: one toolchain image for QEMU, Linux, Buildroot, out-of-tree
# modules and running the VMs.
#
# Nothing project-specific is baked in: the repository is bind-mounted
# read-only at /vdevgen (scripts, QEMU support files, configs) and the
# work area at /work (sources, build trees, run artifacts). Builds therefore
# stay incremental across runs and editing a script needs no image rebuild.
ARG BASE_IMAGE=debian:trixie-slim
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential gcc g++ make git ca-certificates curl wget xz-utils \
        bzip2 gzip unzip zstd file patch rsync cpio bc perl python3 python3-venv \
        python3-pip pkg-config ninja-build flex bison gawk which diffutils \
        findutils sed tar \
        libglib2.0-dev libpixman-1-dev libslirp-dev libfdt-dev zlib1g-dev \
        libcap-ng-dev libattr1-dev libzstd-dev \
        libelf-dev libssl-dev dwarves kmod device-tree-compiler \
        gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
        libncurses-dev \
        gdb-multiarch socat procps \
    && rm -rf /var/lib/apt/lists/*

# Device-side fuzzing: AFL++ (afl-fuzz, afl-clang-fast for the forkserver shim)
RUN apt-get update && apt-get install -y --no-install-recommends afl++ \
    && rm -rf /var/lib/apt/lists/*

# Containers run as the host user (--user uid:gid); give them a writable HOME.
ENV HOME=/tmp/home
RUN mkdir -p /tmp/home && chmod 1777 /tmp/home

ENV PATH=/vdevgen/docker/scripts:$PATH
WORKDIR /work
