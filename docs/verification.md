# Release Verification

Every NSE release is published with checksums, a Sigstore signature, SLSA build
provenance, and a CycloneDX SBOM. This guide shows how to verify an artifact before installing it.

## 1. Verify the Checksums

Download the artifact and `SHA256SUMS` from the
[Releases page](https://github.com/onyks-os/NetworkSandboxEngine/releases), then:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

Expected output: `<artifact>: OK`.

## 2. Verify the Sigstore Signature

Release artifacts are signed keylessly through GitHub Actions OIDC — there is no long-lived private
key to steal. Install [`sigstore`](https://pypi.org/project/sigstore/) and verify:

```bash
python -m pip install sigstore

sigstore verify identity \
  --cert-identity "https://github.com/onyks-os/NetworkSandboxEngine/.github/workflows/release.yml@refs/tags/v2.1.0" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  <artifact>
```

## 3. Verifying Signer Identity

The `--cert-identity` value must exactly match the release workflow path and the tag being verified.
A signature that verifies against a *different* identity is not a valid NSE release,
even if the cryptography checks out.

## 4. Verify the Build Provenance

From the first release after 3.0.0, each artifact also has a SLSA build provenance attestation, stored
by GitHub. It records the workflow run, commit and tag that built the file. With
the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify <artifact> --repo onyks-os/NetworkSandboxEngine
```

## 5. Inspect the SBOM

```bash
jq '.components[] | {name, version, licenses}' sbom.json
```

Compare the component list against [the dependency list](web/reference/dependencies.md). Any component present in
the SBOM but absent from that file should be reported as an issue.

## 6. Reproducing the Build

From the first release after 3.2.0, the same source and tools give the same wheel and sdist, byte for
byte. The release runs on Ubuntu with Python 3.12; from a clone of the tag:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
make build BUILD_FLAGS=--no-isolation
sha256sum dist/*.whl dist/*.tar.gz
```

Compare the result with `SHA256SUMS`. `make build` gives every file the date of the tag's commit, and
the same owner and permissions. A system whose zlib compresses differently, such as Fedora with
zlib-ng, can give archives with other bytes and the same contents: compare those unpacked.

CI builds twice on every push, in different directories and with different permissions, and requires
identical files. After a release it builds the tag again and compares it with what was published.

## 7. All of It at Once

[`scripts/verify-release.sh`](https://github.com/onyks-os/NetworkSandboxEngine/blob/main/scripts/verify-release.sh)
runs the checks of sections 1 to 4 on every file of a release, and checks that PyPI serves the same wheel
and sdist:

```bash
python -m pip install sigstore
scripts/verify-release.sh v3.2.0
```

CI runs it after each release and weekly on the latest one.
