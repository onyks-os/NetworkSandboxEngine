#!/bin/bash
# Copyright (c) 2026 onyks
# SPDX-License-Identifier: MIT
#
# Build the Atheris fuzzer; runs inside the image of .clusterfuzzlite/Dockerfile.
set -euo pipefail

python3 -m pip install --require-hashes -r requirements-docker.txt
python3 -m pip install --no-deps --no-build-isolation .

pyinstaller --distpath "$OUT" --onefile --paths . --name parsers_fuzzer.pkg \
    --collect-submodules scapy .clusterfuzzlite/parsers_fuzzer.py

# Pure Python target: no sanitizer to preload.
cat > "$OUT/parsers_fuzzer" <<'WRAPPER'
#!/bin/sh
# LLVMFuzzerTestOneInput for fuzzer detection.
exec "$(dirname "$0")/parsers_fuzzer.pkg" "$@"
WRAPPER
chmod +x "$OUT/parsers_fuzzer"

python3 -m fuzzing.seeds "$OUT/parsers_fuzzer_seed_corpus.zip"
cp .clusterfuzzlite/parsers_fuzzer.dict "$OUT/"
