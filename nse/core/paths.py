# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Trusted resolution of the external binaries NSE executes as root.

Why this module exists
----------------------

NSE runs as root - it has to, to create network namespaces and read kernel
trace events - and shells out to ``ip``, ``nft`` and ``nsenter``. Passing a bare name to :mod:`subprocess` makes the kernel resolve it
through ``$PATH`` - so anyone who can influence the environment of the ``sudo``
invocation can put their own ``nft`` earlier in the search order and have it
executed with full privileges. That is a local privilege escalation in a tool whose entire job is to be
trusted about what a firewall does.

``sudo`` usually blunts this with ``secure_path``, but "usually" is not a
security property: it is a distribution default an administrator can disable.

So NSE does not use ``$PATH``. It resolves every binary against a fixed list of
root-owned system directories, and refuses to execute one that is writable by
anybody but root.

Usage
-----

    from nse.core.paths import resolve

    subprocess.run([resolve("nft"), "list", "ruleset"], ...)

The result is cached, so the cost is one ``stat`` per binary per process.
"""

from __future__ import annotations

import errno
import os
import stat
from functools import cache
from pathlib import Path

#: Where a system binary may legitimately live, in search order.
#:
#: sbin first: ``nft``, ``ip`` and ``systemctl`` live there on every supported
#: distribution, and on merged-/usr systems the bin entries are symlinks to the
#: same files. ``/usr/local`` is included last because a locally built ``nft`` is
#: a legitimate setup, and excluded from nothing else: it is still checked for
#: safe ownership like every other candidate.
TRUSTED_DIRS: tuple[str, ...] = (
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
)

#: The package that provides each binary NSE runs, named in the error when one is
#: missing. Minimal images are where this bites: Fedora's ``util-linux-core``,
#: for one, has ``nsenter`` but not ``setpriv``.
PACKAGES: dict[str, str] = {
    "ip": "iproute2 (iproute on Fedora)",
    "nft": "nftables",
    "nsenter": "util-linux",
    "setpriv": (
        "util-linux (needed to run a process as another identity; Fedora's "
        "util-linux-core does not include it)"
    ),
    "sysctl": "procps (procps-ng on Fedora)",
}


class BinaryNotFoundError(FileNotFoundError):
    """
    A required external binary is absent from every trusted directory.

    A :class:`FileNotFoundError`, because that is exactly what it is: callers
    that already handle a missing tool keep working unchanged. TTP learned this
    the hard way - a bespoke exception type turned graceful degradation into a
    crash on every distribution that did not ship the binary.
    """


class UnsafeBinaryError(Exception):
    """A binary was found, but its permissions let a non-root user replace it."""


_MAX_LINKS = 40  # as the kernel


def _is_safely_owned(path: Path) -> bool:
    """
    True when only root can modify *path*.

    A binary that is group- or world-writable can be swapped by whoever holds
    that access, which defeats the point of resolving it from a fixed directory
    in the first place. The same applies to every directory and symbolic link
    on the way to it: write access there is enough to put another in its place.
    """
    try:
        hops = [(hop, hop.lstat()) for hop in way(path)]
    except OSError:
        return False
    return all(
        info.st_uid == 0
        and (stat.S_ISLNK(info.st_mode) or not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
        for _, info in hops
    )


def way(path: Path) -> list[Path]:
    """Every folder, symbolic link and file that opening *path* goes through, in order.

    Each is given in a form without links before its last part. Parts that do not
    exist are listed too; ``OSError`` for a loop of links.
    """
    todo = list(reversed(path.absolute().parts))
    at = Path(todo.pop())
    hops, links = [at], 0
    while todo:
        part = todo.pop()
        if part == "..":
            at = at.parent
            continue
        here = at / part
        hops.append(here)
        if not here.is_symlink():
            at = here
            continue
        links += 1
        if links > _MAX_LINKS:
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(path))
        target = here.readlink()
        if target.is_absolute():
            at = Path(target.anchor)
        todo += reversed(target.parts[1:] if target.is_absolute() else target.parts)
    return hops


def planted(path: Path) -> Path | None:
    """The first thing on the way to *path* that another user put into a folder others
    can write to (such as ``/tmp``); None if there is none.

    A folder that belongs to another user is not such a thing by itself: whoever
    named *path* chose to go there.
    """
    trusted = {0, os.getuid(), int(os.environ.get("SUDO_UID") or 0)}
    shared = False
    for hop in way(path):
        try:
            info = hop.lstat()
        except FileNotFoundError:
            return None  # the rest is still to be made
        if shared and info.st_uid not in trusted:
            return hop
        shared = stat.S_ISDIR(info.st_mode) and bool(info.st_mode & stat.S_IWOTH)
    return None


@cache
def resolve(binary: str) -> str:
    """
    Return the absolute path of *binary*, searched in :data:`TRUSTED_DIRS`.

    Args:
        binary: A bare executable name, e.g. ``"nft"``.

    Returns:
        The absolute path to execute.

    Raises:
        ValueError: if *binary* is not a bare name. A caller passing a path has
            usually made a mistake, and silently accepting it would reopen the
            hole this module closes.
        BinaryNotFoundError: if no trusted directory holds it.
        UnsafeBinaryError: if the one found could be replaced by a non-root user.
    """
    if not binary or "/" in binary:
        raise ValueError(f"resolve() takes a bare binary name, not {binary!r}")

    searched: list[str] = []
    for directory in TRUSTED_DIRS:
        candidate = Path(directory) / binary
        searched.append(str(candidate))
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            continue
        if not _is_safely_owned(candidate):
            raise UnsafeBinaryError(
                f"{candidate} is executable but not owned exclusively by root, so a "
                f"non-root user could replace it before NSE runs it with full "
                f"privileges. Refusing to execute it."
            )
        return str(candidate)

    package = PACKAGES.get(binary)
    raise BinaryNotFoundError(
        f"Required binary '{binary}' was not found in any trusted directory. "
        + (f"Install {package}. " if package else "")
        + f"Searched: {', '.join(searched)}. "
        f"NSE deliberately does not consult $PATH, because a caller-controlled "
        f"PATH would let an attacker choose which program runs as root."
    )


def resolve_optional(binary: str) -> str | None:
    """
    Like :func:`resolve`, but ``None`` when the binary is simply absent.

    For tools NSE can work without - ``conntrack`` when the host has no
    connection tracking to read.

    :class:`UnsafeBinaryError` still propagates: a binary that is present but
    replaceable is a finding, not an absence, and must never be silently
    skipped.
    """
    try:
        return resolve(binary)
    except BinaryNotFoundError:
        return None


def clear_cache() -> None:
    """Forget resolved paths. For tests, and for after a package installation."""
    resolve.cache_clear()
