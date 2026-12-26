"""scripts/normalize_dist.py: what the builder leaves in an archive is gone, the rest stays."""

from __future__ import annotations

import io
import runpy
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT: dict[str, Any] = runpy.run_path(str(ROOT / "scripts" / "normalize_dist.py"))
EPOCH = 1_700_000_000
FILES = {"pkg/a.py": (b"a = 1\n", False), "pkg/run.sh": (b"#!/bin/sh\n", True)}


def _sdist(path: Path, *, mtime: float, owner: str, private: bool, order: list[str]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        directory = tarfile.TarInfo("pkg")
        directory.type, directory.mode = tarfile.DIRTYPE, 0o700 if private else 0o755
        archive.addfile(directory)
        for name in order:
            data, executable = FILES[name]
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.uname, info.uid = len(data), mtime, owner, len(owner)
            info.mode = (
                (0o700 if executable else 0o600) if private else (0o755 if executable else 0o644)
            )
            archive.addfile(info, io.BytesIO(data))


def _wheel(path: Path, *, year: int, private: bool) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name, (data, executable) in FILES.items():
            info = zipfile.ZipInfo(name, (year, 1, 1, 0, 0, 0))
            mode = (0o700 if executable else 0o600) if private else (0o755 if executable else 0o644)
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)


def test_two_sdists_of_the_same_files_become_identical(tmp_path: Path) -> None:
    one, two = tmp_path / "one.tar.gz", tmp_path / "two.tar.gz"
    _sdist(one, mtime=1.5, owner="alice", private=False, order=list(FILES))
    _sdist(two, mtime=2e9, owner="bob", private=True, order=list(FILES)[::-1])
    assert one.read_bytes() != two.read_bytes()
    for path in (one, two):
        SCRIPT["normalize_sdist"](path, EPOCH)
    assert one.read_bytes() == two.read_bytes()
    with tarfile.open(one) as archive:
        assert archive.getnames() == ["pkg", *FILES]
        for name, (data, executable) in FILES.items():
            member = archive.getmember(name)
            content = archive.extractfile(member)
            assert content is not None
            assert content.read() == data
            assert (member.mtime, member.uid, member.uname) == (EPOCH, 0, "")
            assert member.mode == (0o755 if executable else 0o644)


def test_two_wheels_of_the_same_files_become_identical(tmp_path: Path) -> None:
    one, two = tmp_path / "one.whl", tmp_path / "two.whl"
    _wheel(one, year=2001, private=False)
    _wheel(two, year=2020, private=True)
    for path in (one, two):
        SCRIPT["normalize_wheel"](path, EPOCH)
    assert one.read_bytes() == two.read_bytes()
    with zipfile.ZipFile(one) as archive:
        assert archive.testzip() is None
        assert {i.filename: archive.read(i) for i in archive.infolist()} == {
            name: data for name, (data, _) in FILES.items()
        }
        assert [i.external_attr >> 16 & 0o777 for i in archive.infolist()] == [0o644, 0o755]


def test_a_link_in_an_sdist_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "link.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        link = tarfile.TarInfo("pkg/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        archive.addfile(link)
    with pytest.raises(ValueError, match="not a file or a directory"):
        SCRIPT["normalize_sdist"](path, EPOCH)
