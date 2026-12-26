#!/usr/bin/env python3
# Copyright (c) 2026 onyks
# SPDX-License-Identifier: MIT
"""Rewrite built archives so that the same source always gives the same bytes.

    SOURCE_DATE_EPOCH=... python scripts/normalize_dist.py dist/*.tar.gz dist/*.whl

setuptools stores the builder's clock, user name and file permissions in the
sdist, and the permissions in the wheel. Every date becomes SOURCE_DATE_EPOCH,
the owner root, the mode 755 (directories, executables) or 644. Names, order in
the wheel and file contents do not change.
"""

from __future__ import annotations

import gzip
import io
import os
import stat
import sys
import tarfile
import time
import zipfile
from pathlib import Path


def _mode(mode: int) -> int:
    return 0o755 if mode & stat.S_IXUSR else 0o644


def normalize_sdist(path: Path, epoch: int) -> None:
    raw = io.BytesIO()
    with (
        tarfile.open(path, "r:gz") as source,
        tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as target,
    ):
        for member in sorted(source.getmembers(), key=lambda m: m.name):
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"{path.name}: {member.name} is not a file or a directory")
            clean = tarfile.TarInfo(member.name)
            clean.type = member.type
            clean.size = member.size
            clean.mtime = epoch
            clean.mode = 0o755 if member.isdir() else _mode(member.mode)
            target.addfile(clean, source.extractfile(member) if member.isfile() else None)
    # No file name in the gzip header, and the epoch as its date.
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=epoch) as compressed:
        compressed.write(raw.getvalue())
    path.write_bytes(out.getvalue())


def normalize_wheel(path: Path, epoch: int) -> None:
    out = io.BytesIO()
    # Zip dates have no zone and start in 1980.
    date = max(time.gmtime(epoch)[:6], (1980, 1, 1, 0, 0, 0))
    with zipfile.ZipFile(path) as source, zipfile.ZipFile(out, "w") as target:
        for member in source.infolist():
            clean = zipfile.ZipInfo(member.filename, date)
            clean.compress_type = zipfile.ZIP_DEFLATED
            clean.create_system = 3  # Unix: the mode below is read as one
            clean.external_attr = (stat.S_IFREG | _mode(member.external_attr >> 16)) << 16
            target.writestr(clean, source.read(member))
    path.write_bytes(out.getvalue())


def main(paths: list[str]) -> None:
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    for path in map(Path, paths):
        if path.name.endswith(".tar.gz"):
            normalize_sdist(path, epoch)
        elif path.suffix == ".whl":
            normalize_wheel(path, epoch)
        else:
            raise SystemExit(f"{path}: neither an sdist nor a wheel")


if __name__ == "__main__":
    main(sys.argv[1:])
