#!/usr/bin/env bash
# Copyright (c) 2026 onyks
# SPDX-License-Identifier: MIT
#
# Build the sdist and the wheel twice, with `make build` as a release does, and
# fail unless both builds are identical byte for byte. The builds use two copies
# of the tracked files, in different directories, at different times and with
# different permissions, so that anything the archives take from the builder
# shows. Only the date of the last commit is given to both.
#
#   scripts/check-reproducible.sh PYTHON [OUTPUT_DIR]
#
# PYTHON needs the build tools of requirements-dev.txt.
set -euo pipefail

python=$(command -v "${1:?usage: check-reproducible.sh PYTHON [OUTPUT_DIR]}")
case "$python" in /*) ;; *) python="$PWD/$python" ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out=${2:-$work/out}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")/.."

SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
echo "==> SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"

build() {
    local run=$1 mask=$2 permissions=$3 tree="$work/tree-$1"
    mkdir -p "$tree"
    git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$tree"
    chmod -R "$permissions" "$tree"
    (umask "$mask" && cd "$tree" && make build PYTHON="$python" \
        BUILD_FLAGS=--no-isolation DIST_DIR="$out/$run") > "$out/build-$run.log" 2>&1 || {
        tail -30 "$out/build-$run.log" >&2
        exit 1
    }
}

build 1 022 u+rwX,go+rX
sleep 2 # zip dates have a resolution of two seconds
build 2 077 u+rwX,go-rwx

if ! compgen -G "$out/1/*.whl" > /dev/null || ! compgen -G "$out/1/*.tar.gz" > /dev/null; then
    echo "!!! the build made no wheel or no sdist" >&2
    exit 1
fi
(cd "$out/1" && sha256sum -- *)
if ! diff -r "$out/1" "$out/2"; then
    echo "!!! NOT reproducible: the two builds differ" >&2
    exit 1
fi
echo "==> Reproducible: both builds are identical"
