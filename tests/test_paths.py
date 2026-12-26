# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Tests for ``nse.core.paths`` - trusted resolution of the binaries TTP runs as root.

The headline test is :func:`test_a_hostile_nft_on_path_is_not_executed`. Without
it, replacing bare names with ``resolve()`` is a refactor; with it, the property
that matters is asserted: **an attacker who controls $PATH cannot choose which
program TTP executes with full privileges.**

That is not a theoretical concern. NSE is invoked through ``sudo``, and while
``sudo`` normally sanitises PATH via ``secure_path``, that is a distribution
default an administrator can switch off - not a security guarantee TTP is
entitled to assume.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from nse.core import paths
from nse.core.paths import (
    TRUSTED_DIRS,
    BinaryNotFoundError,
    UnsafeBinaryError,
    clear_cache,
    resolve,
    resolve_optional,
)


@pytest.fixture(autouse=True)
def _clear_cache():
    clear_cache()
    yield
    clear_cache()


def _plant(directory: Path, name: str, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    """Write an executable script - a stand-in for an attacker's binary."""
    path = directory / name
    path.write_text(body)
    path.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# The attack this module exists to prevent
# ---------------------------------------------------------------------------


def test_a_hostile_nft_on_path_is_not_executed(tmp_path: Path, monkeypatch) -> None:
    """
    An attacker who prepends their own `nft` to $PATH must not get it run as root.

    This is the whole point of the module. Before it, every one of NSE's
    subprocess call sites passed a bare name, and the kernel resolved it through
    $PATH.
    """
    evil = _plant(tmp_path, "nft", "#!/bin/sh\necho OWNED\n")
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")

    resolved = resolve("nft")

    assert resolved != str(evil)
    assert resolved.startswith(TRUSTED_DIRS)


def test_an_empty_path_changes_nothing(monkeypatch) -> None:
    """Resolution must not depend on $PATH at all, not even for the happy case."""
    monkeypatch.setenv("PATH", "")
    assert resolve("nft").startswith(TRUSTED_DIRS)


# ---------------------------------------------------------------------------
# Refusing what it cannot vouch for
# ---------------------------------------------------------------------------


def test_a_missing_binary_raises_and_says_where_it_looked() -> None:
    with pytest.raises(BinaryNotFoundError) as exc:
        resolve("definitely-not-a-real-binary")
    message = str(exc.value)
    assert "/usr/sbin/definitely-not-a-real-binary" in message
    # The message has to explain *why* it did not fall back to PATH, or the next
    # maintainer will "fix" it by adding one.
    assert "$PATH" in message
    assert "Install" not in message  # no package to suggest for an unknown name


def test_a_missing_known_binary_names_its_package(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from nse.core import paths

    paths.clear_cache()
    monkeypatch.setattr(paths, "TRUSTED_DIRS", (str(tmp_path),))
    try:
        with pytest.raises(BinaryNotFoundError, match=r"Install util-linux \(needed to run"):
            resolve("setpriv")
    finally:
        paths.clear_cache()


def test_a_path_argument_is_rejected() -> None:
    """A caller passing a path has made a mistake; accepting it reopens the hole."""
    for bad in ("/usr/sbin/nft", "./nft", "../nft", ""):
        with pytest.raises(ValueError):
            resolve(bad)


def test_a_world_writable_binary_is_refused(tmp_path: Path) -> None:
    """
    Present but replaceable is a finding, not a success. Resolving from a fixed
    directory is pointless if anyone can rewrite what is in it.
    """
    _plant(tmp_path, "nft").chmod(0o777)
    with (
        patch("nse.core.paths.TRUSTED_DIRS", (str(tmp_path),)),
        pytest.raises(UnsafeBinaryError, match="not owned exclusively by root"),
    ):
        resolve("nft")


def test_a_group_writable_binary_is_refused(tmp_path: Path) -> None:
    _plant(tmp_path, "nft").chmod(0o775)
    with (
        patch("nse.core.paths.TRUSTED_DIRS", (str(tmp_path),)),
        pytest.raises(UnsafeBinaryError),
    ):
        resolve("nft")


def test_a_binary_in_a_writable_directory_is_refused(tmp_path: Path) -> None:
    """Write access to the directory is enough to replace the file by rename."""
    directory = tmp_path / "bin"
    directory.mkdir(mode=0o777)
    directory.chmod(0o777)  # mkdir's mode is otherwise masked by the caller's umask.
    _plant(directory, "nft").chmod(0o755)
    with (
        patch("nse.core.paths.TRUSTED_DIRS", (str(directory),)),
        pytest.raises(UnsafeBinaryError),
    ):
        resolve("nft")


def test_a_non_executable_file_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "nft").write_text("not a program")
    (tmp_path / "nft").chmod(0o644)
    with (
        patch("nse.core.paths.TRUSTED_DIRS", (str(tmp_path),)),
        pytest.raises(BinaryNotFoundError),
    ):
        resolve("nft")


def test_a_directory_named_like_the_binary_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "nft").mkdir(mode=0o755)
    with (
        patch("nse.core.paths.TRUSTED_DIRS", (str(tmp_path),)),
        pytest.raises(BinaryNotFoundError),
    ):
        resolve("nft")


# ---------------------------------------------------------------------------
# resolve_optional
# ---------------------------------------------------------------------------


def test_optional_returns_none_when_absent() -> None:
    assert resolve_optional("definitely-not-a-real-binary") is None


# ---------------------------------------------------------------------------
# Search order and caching
# ---------------------------------------------------------------------------


def test_search_order_prefers_the_earlier_trusted_directory(tmp_path: Path) -> None:
    """sbin before bin: on a split-/usr system they are different files."""
    first, second = tmp_path / "a", tmp_path / "b"
    for d in (first, second):
        d.mkdir(mode=0o755)
        _plant(d, "nft")
    with (
        patch("nse.core.paths.TRUSTED_DIRS", (str(first), str(second))),
        patch("nse.core.paths._is_safely_owned", return_value=True),
    ):
        assert resolve("nft") == str(first / "nft")


def test_falls_through_to_the_next_directory_when_absent(tmp_path: Path) -> None:
    first, second = tmp_path / "a", tmp_path / "b"
    for d in (first, second):
        d.mkdir(mode=0o755)
    _plant(second, "nft")
    with (
        patch("nse.core.paths.TRUSTED_DIRS", (str(first), str(second))),
        patch("nse.core.paths._is_safely_owned", return_value=True),
    ):
        assert resolve("nft") == str(second / "nft")


def test_the_result_is_cached() -> None:
    """One stat per binary per process; the hot paths call this in a loop."""
    first = resolve("nft")
    with patch("nse.core.paths._is_safely_owned", side_effect=AssertionError("re-checked")):
        assert resolve("nft") == first


def test_clear_cache_forces_a_re_check() -> None:
    resolve("nft")
    clear_cache()
    with (
        patch("nse.core.paths.TRUSTED_DIRS", ()),
        pytest.raises(BinaryNotFoundError),
    ):
        resolve("nft")


# ---------------------------------------------------------------------------
# The trusted list itself
# ---------------------------------------------------------------------------


def test_every_trusted_directory_is_absolute() -> None:
    """A relative entry would be resolved against the caller's cwd."""
    for directory in TRUSTED_DIRS:
        assert directory.startswith("/"), directory


def test_resolution_never_returns_a_path_from_a_writable_directory() -> None:
    """
    The invariant that matters, asserted on behaviour rather than on the host.

    An earlier version of this test asserted that no entry in TRUSTED_DIRS is
    writable by others, and failed on GitHub's runners - where /usr/local/bin is
    world-writable so the runner user can install tools. That is a fact about the
    host, and the right response is not to fail the build: it is to make sure
    resolution never hands back a binary from such a directory. It does not, and
    this is where that is checked.
    """
    for binary in ("nft", "ip", "nsenter"):
        parent = Path(resolve(binary)).parent
        mode = parent.stat().st_mode
        assert not mode & (stat.S_IWGRP | stat.S_IWOTH), parent
        assert parent.stat().st_uid == 0, parent


def test_a_missing_binary_is_also_a_file_not_found_error() -> None:
    """
    A dozen call sites already caught FileNotFoundError to mean "this tool is not
    installed, carry on without it" - getenforce on a non-SELinux host, pgrep in
    a minimal container. If BinaryNotFoundError were not one, every one of those
    would crash instead of degrading. The first CI run of this migration failed
    on Ubuntu for exactly that reason.
    """
    with pytest.raises(FileNotFoundError):
        resolve("definitely-not-a-real-binary")


def _ruff(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    """
    Run the ruff that belongs to the interpreter running these tests.

    A bare `"ruff"` argv resolves through $PATH, and `make setup` installs ruff
    into the project virtualenv, which CI never puts on $PATH - so the guard
    below raised FileNotFoundError on every runner while passing on a developer
    machine that happened to have ruff installed globally.
    """
    return subprocess.run(
        [sys.executable, "-m", "ruff", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def _skip_without_ruff(result: subprocess.CompletedProcess[str]) -> None:
    if "No module named ruff" in result.stderr:  # pragma: no cover - ruff installed
        pytest.skip("ruff is not installed in this environment")


def test_no_source_file_still_invokes_a_bare_binary() -> None:
    """
    The migration guard. `ruff --select S607` is the real check and it runs in
    `make lint`; this asserts it stays selected, because a rule silently dropped
    from the config is how 47 call sites came back.

    Two ways this passed without checking anything, both fixed here:

    - It linted `ttp/`, a package that belongs to a different repository. `ruff
      check` on a path that does not exist warns on stderr, prints "All checks
      passed!" and exits 0 - so the guard reported success while reading no
      source at all. The directory is now asserted to exist, and a lint that
      failed to open its target is a failure rather than a pass.
    - It invoked a bare `"ruff"` and guarded on `returncode == 127`, a shell
      convention `subprocess.run` never produces without a shell. ruff lives in
      the project virtualenv, which CI does not put on $PATH, so the call raised
      FileNotFoundError, the skip never ran, and the job went red. `_ruff` now
      runs the ruff belonging to this interpreter.
    """
    package = Path(__file__).resolve().parent.parent / "nse"
    assert package.is_dir(), f"{package} does not exist, so this guard would lint nothing"

    result = _ruff(
        "check", "--select", "S607", package.name, "--output-format", "concise", cwd=package.parent
    )
    _skip_without_ruff(result)

    assert "Failed to lint" not in result.stderr, result.stderr
    assert result.returncode == 0, result.stdout


def test_the_s607_guard_would_report_a_bare_binary(tmp_path: Path) -> None:
    """
    The positive control for the guard above.

    "All checks passed!" means nothing unless the rule would have said otherwise,
    and the rule can stop firing without anyone noticing: dropped from `select`,
    silenced by a broadened `ignore`, or renamed upstream. This feeds ruff a call
    site of exactly the shape the migration removed and asserts it is reported.
    """
    offender = tmp_path / "offender.py"
    offender.write_text("import subprocess\n\nsubprocess.run(['ip', 'link'], check=False)\n")

    # --isolated so the repository's own ruff configuration cannot decide the
    # outcome of its own positive control.
    result = _ruff(
        "check",
        "--select",
        "S607",
        "--isolated",
        "--no-cache",
        offender.name,
        "--output-format",
        "concise",
        cwd=tmp_path,
    )
    _skip_without_ruff(result)

    assert "S607" in result.stdout, (
        f"S607 did not fire on a bare-binary call, so the guard above cannot fail: "
        f"{result.stdout!r} {result.stderr!r}"
    )


# ---------------------------------------------------------------------------
# Graceful degradation on a host that lacks an optional tool
# ---------------------------------------------------------------------------


def test_the_engine_really_invokes_the_trusted_binary(
    tmp_path: Path, monkeypatch, resource_kernel: None
) -> None:
    """
    End to end: with a hostile `ip` first on $PATH, the argv the controller hands
    to subprocess still names the trusted absolute path.

    Asserting on resolve() alone would not catch a call site missed during the
    migration; this asserts on what is actually executed.
    """
    _plant(tmp_path, "ip", "#!/bin/sh\necho OWNED\n")
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")

    from nse.core.netns_controller import NetnsController

    with (
        patch.object(NetnsController, "startup_sweep", lambda self: None),
        patch("nse.core.netns_controller._run") as run,
    ):
        NetnsController(use_nsenter=False).create_netns("nse_probe")

    argv = run.call_args_list[0][0][0]
    assert argv[0] == resolve("ip")
    assert str(tmp_path) not in argv[0]


def test_the_binaries_nse_actually_needs_are_resolvable() -> None:
    """A host that puts one of these elsewhere would make NSE fail at runtime."""
    for binary in ("ip", "nft"):
        assert resolve(binary).startswith("/")


def test_the_directory_of_a_links_target_counts(tmp_path: Path) -> None:
    trusted, elsewhere = tmp_path / "bin", tmp_path / "elsewhere"
    trusted.mkdir(mode=0o755)
    elsewhere.mkdir(mode=0o755)
    _plant(elsewhere, "nft").chmod(0o755)
    (trusted / "nft").symlink_to(elsewhere / "nft")
    with patch("nse.core.paths.TRUSTED_DIRS", (str(trusted),)):
        if os.getuid() == 0:
            assert resolve("nft") == str(trusted / "nft")
            clear_cache()
        elsewhere.chmod(0o777)
        with pytest.raises(UnsafeBinaryError):
            resolve("nft")


# ---------------------------------------------------------------------------
# Everything on the way to a path
# ---------------------------------------------------------------------------


def test_the_way_to_a_path_names_every_folder_and_link(tmp_path: Path) -> None:
    real = tmp_path / "real" / "bin"
    real.mkdir(parents=True)
    _plant(real, "nft")
    (tmp_path / "middle").symlink_to("real")
    (tmp_path / "link").symlink_to(tmp_path / "middle" / "bin")
    hops = paths.way(tmp_path / "link" / ".." / "bin" / "nft")
    for hop in (Path("/"), tmp_path, tmp_path / "link", tmp_path / "middle", real / "nft"):
        assert hop in hops
    (tmp_path / "loop").symlink_to("loop")
    with pytest.raises(OSError, match="loop"):
        paths.way(tmp_path / "loop")


def test_a_binary_below_a_folder_another_user_can_change_is_not_safe(tmp_path: Path) -> None:
    """Its own folder is root's, and one above is not: that one can be put aside."""
    program = Path(resolve("nft"))
    assert paths._is_safely_owned(program)
    (tmp_path / "bin").symlink_to(program.parent)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    (shared / "bin").symlink_to(program.parent)
    assert not paths._is_safely_owned(shared / "bin" / program.name)


def test_what_another_user_planted_in_a_shared_folder_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SUDO_UID", raising=False)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o1777)
    (shared / "out").symlink_to(tmp_path)
    monkeypatch.setattr(paths, "way", lambda path: [path.parent, path, path / "new"])
    assert paths.planted(shared / "out") is None
    owner = os.getuid()
    if owner:  # root's own are trusted by everyone
        monkeypatch.setattr(paths.os, "getuid", lambda: owner + 1)
        assert paths.planted(shared / "out") == shared / "out"
        assert paths.planted(shared) is None  # another's folder, where nobody else can write
        monkeypatch.setenv("SUDO_UID", str(owner))
        assert paths.planted(shared / "out") is None
