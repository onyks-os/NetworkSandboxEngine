#!/usr/bin/env bash
# Copyright (c) 2026 onyks
# SPDX-License-Identifier: MIT
#
# Verify a release from what is published, as a user would, and not from the
# files the release job had on disk. Fails on the first check that does not hold:
#
#   1. the release has a wheel, an sdist, the SBOM and SHA256SUMS, and every
#      asset has a Sigstore bundle, every bundle an asset;
#   2. every asset verifies against its bundle, signed by this repository's
#      release workflow at this tag: any other workflow or ref is refused;
#   3. SHA256SUMS matches, and lists the wheel, the sdist and the SBOM;
#   4. after 3.0.0, every asset has a SLSA build provenance from that workflow
#      at that tag;
#   5. PyPI serves exactly the wheel and the sdist of the release.
#
#   scripts/verify-release.sh TAG [DOWNLOAD_DIR]
#
# Needs gh (logged in, or GH_TOKEN), sigstore (requirements-verify.txt), curl
# and python3.
set -euo pipefail

tag=${1:?usage: verify-release.sh TAG [DOWNLOAD_DIR]}
repo=${GITHUB_REPOSITORY:-onyks-os/NetworkSandboxEngine}
workflow="github.com/$repo/.github/workflows/release.yml"
version=${tag#v}
if [ -n "${2:-}" ]; then
    dir=$2
    mkdir -p "$dir"
    # A leftover file would be judged as if it were published.
    [ -z "$(ls -A "$dir")" ] || { echo "!!! $dir is not empty" >&2; exit 2; }
else
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
fi

fail() {
    echo "!!! $*" >&2
    exit 1
}

# Run a verifier; show what it says only when it refuses.
verified() {
    local message=$1 output
    shift
    output=$("$@" 2>&1) || { echo "$output" >&2; fail "$message"; }
}

echo "==> Downloading $repo $tag"
gh release download "$tag" -R "$repo" -D "$dir"
cd "$dir"
shopt -s nullglob

echo "==> 1. Assets and bundles"
packages=(*.whl *.tar.gz)
wheels=(*.whl)
if [ "${#wheels[@]}" -ne 1 ] || [ "${#packages[@]}" -ne 2 ]; then
    fail "not one wheel and one sdist: ${packages[*]}"
fi
assets=()
for file in *; do
    case $file in
        *.sigstore.json) [ -f "${file%.sigstore.json}" ] || fail "$file signs nothing in the release" ;;
        *) [ -f "$file.sigstore.json" ] || fail "$file has no Sigstore bundle"; assets+=("$file") ;;
    esac
done
for file in sbom.json SHA256SUMS; do
    [ -f "$file" ] || fail "the release has no $file"
done

echo "==> 2. Signatures"
for file in "${assets[@]}"; do
    verified "$file is not signed by the release workflow at $tag" \
        sigstore verify identity --bundle "$file.sigstore.json" \
        --cert-identity "https://$workflow@refs/tags/$tag" \
        --cert-oidc-issuer https://token.actions.githubusercontent.com "$file"
    echo "    $file"
done

echo "==> 3. SHA256SUMS"
sha256sum --strict --check SHA256SUMS
for file in "${packages[@]}" sbom.json; do
    grep -qF "  $file" SHA256SUMS || fail "SHA256SUMS does not list $file"
done

echo "==> 4. Build provenance"
if [ "$(printf '%s\n' 3.0.0 "$version" | sort -V | tail -1)" = 3.0.0 ]; then
    echo "    skipped: releases up to 3.0.0 have none"
else
    for file in "${assets[@]}"; do
        verified "$file has no provenance from the release workflow at $tag" \
            gh attestation verify "$file" --repo "$repo" --signer-workflow "$workflow" \
            --source-ref "refs/tags/$tag" --deny-self-hosted-runners
        echo "    $file"
    done
fi

echo "==> 5. PyPI"
curl -fsSL --retry 3 -o "$dir/.pypi.json" \
    "https://pypi.org/pypi/network-sandbox-engine/$version/json"
python3 -I -c 'import json, sys
for f in json.load(open(sys.argv[1]))["urls"]:
    print(f["digests"]["sha256"], "", f["filename"])' "$dir/.pypi.json" | sort > "$dir/.pypi"
sha256sum -- "${packages[@]}" | sort > "$dir/.release"
diff "$dir/.release" "$dir/.pypi" || fail "PyPI (>) does not serve the files of the release (<)"
rm "$dir/.release" "$dir/.pypi" "$dir/.pypi.json"

echo "==> $tag verified"
