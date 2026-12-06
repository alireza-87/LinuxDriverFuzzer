#!/usr/bin/env bash
# fetch.sh <name-version> <url>
# Downloads a source tarball into /work/dl and extracts it to /work/src/<name-version>.
# Idempotent: does nothing if the extracted tree already exists.
source "$(dirname "$0")/common.sh"

name=${1:?name-version}
url=${2:?url}
dest="$WORK/src/$name"

if [[ -f "$dest/.vdevgen-extracted" ]]; then
    log "$name already present"
    exit 0
fi

mkdir -p "$WORK/dl" "$WORK/src"
tarball="$WORK/dl/$(basename "$url")"
if [[ ! -s "$tarball" ]]; then
    log "downloading $url"
    curl -fL --retry 3 -o "$tarball.part" "$url"
    mv "$tarball.part" "$tarball"
fi

log "extracting $tarball"
rm -rf "$dest" "$dest.tmp"
mkdir -p "$dest.tmp"
tar -xf "$tarball" -C "$dest.tmp" --strip-components=1
mv "$dest.tmp" "$dest"
touch "$dest/.vdevgen-extracted"
log "$name ready at $dest"
