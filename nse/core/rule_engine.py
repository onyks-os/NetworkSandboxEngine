# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
RuleEngine: inject and validate nftables rulesets inside a netns.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any

from nse.core.paths import resolve

logger = logging.getLogger("nse.core.rule_engine")

_NFT_ERROR_RE = re.compile(
    r"^(?P<file>[^:]+):(?P<line>\d+):(?P<col_range>[\d-]+):\s*(?P<level>\w+):\s*(?P<msg>.+)$"
)

#: Prepended to the trace block, in the same ``nft -f`` transaction. ``nft -f``
#: appends to a chain that already exists, so without this every load() added
#: another ``meta nftrace set 1``, and a load() without ``trace_output`` kept the
#: output chain an earlier load() had added. The first line creates the table if
#: it is missing, so that the delete cannot fail; after every load() the table
#: holds exactly the chains that call asked for.
_TRACE_RESET = """
table inet nse_trace
delete table inet nse_trace
"""

_TRACE_INIT_RULESET = """
table inet nse_trace {
  chain nse_trace_prerouting {
    type filter hook prerouting priority -300; policy accept;
    meta nftrace set 1
  }
}
"""

#: Added with ``RuleEngine(trace_output=True)``. A locally generated packet
#: never crosses prerouting, so without this chain no rule it meets is traced.
#: Priority -350 sets the flag before raw (-300), mangle (-150), DNAT (-100)
#: and filter (0) chains see the packet.
_TRACE_OUTPUT_RULESET = """
table inet nse_trace {
  chain nse_trace_output {
    type filter hook output priority -350; policy accept;
    meta nftrace set 1
  }
}
"""


@dataclass
class NftError:
    line: int
    column_range: str
    level: str
    message: str


class RuleValidationError(Exception):
    """Raised when `nft -f` rejects the supplied ruleset."""

    def __init__(self, errors: list[dict[str, Any]]) -> None:
        self.errors = errors
        super().__init__(f"nftables validation failed: {errors}")


class RuleEngine:
    """
    Validates and loads nftables rules into a network namespace.
    """

    def __init__(self, use_nsenter: bool = False, *, trace_output: bool = False) -> None:
        """*trace_output* also traces locally generated traffic (an ``output`` hook
        chain in ``nse_trace``), so the rules a process's own packets meet appear
        in ``nft monitor trace``; by default only arriving traffic is traced."""
        self.use_nsenter = use_nsenter
        self.trace_output = trace_output

    def exec_prefix(self, name: str) -> list[str]:
        if self.use_nsenter:
            return [resolve("nsenter"), f"--net=/var/run/netns/{name}", "--"]
        else:
            return [resolve("ip"), "netns", "exec", name]

    def validate(self, rules: str) -> None:
        """
        Dry-run validation using ``nft --check``.

        It runs in a network namespace of its own, empty and gone afterwards:
        even a check acts on the ruleset it runs against (``reset`` does). A
        rule naming an interface by ``iif`` or a device needs it to exist, as
        when it is loaded.
        """
        rules = _checked(rules)
        with _temp_rules_file(rules) as path:
            result = subprocess.run(
                [resolve("unshare"), "--net", "--", resolve("nft"), "--check", "-f", path],
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            if result.returncode != 0:
                errors = _parse_nft_errors(result.stderr, path)
                raise RuleValidationError(errors)

    def load(self, rules: str, netns_name: str) -> None:
        """
        Write rules to a temp file and load them inside *netns_name*.
        Automatically prepends tracing enablement (meta trace set 1).

        NSE's ``inet nse_trace`` table is replaced, not added to, in the same
        transaction: loading again never duplicates its rules, and the output
        chain exists only when this engine has ``trace_output``. A ruleset that
        starts with ``flush ruleset`` removes the table again, and with it all
        tracing; use :meth:`flush` before :meth:`load` instead.
        """
        if not netns_name:
            raise ValueError("netns_name must be provided, refusing to inject into init_net.")

        logger.info("Loading rules into netns %s", netns_name)

        trace = (
            _TRACE_RESET
            + _TRACE_INIT_RULESET
            + (_TRACE_OUTPUT_RULESET if self.trace_output else "")
        )
        full_ruleset = f"{trace}\n{_checked(rules)}"

        with _temp_rules_file(full_ruleset) as path:
            cmd = [*self.exec_prefix(netns_name), resolve("nft"), "-f", path]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=30.0,
            )
            if result.returncode != 0:
                errors = _parse_nft_errors(result.stderr, path)
                raise RuleValidationError(errors)

    def flush(self, netns_name: str) -> None:
        """Remove all nftables rules from a namespace.

        Raises :class:`RuntimeError` when ``nft`` fails: the old ruleset is then
        still loaded, and a rule left from an earlier case could hide the leak
        the next one looks for (#86). In cleanup, where a failure must not mask
        the real error, suppress it explicitly.
        """
        cmd = [*self.exec_prefix(netns_name), resolve("nft"), "flush", "ruleset"]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"nft flush ruleset failed in {netns_name} (exit status {result.returncode}): "
                f"{result.stderr.strip()}; the previous ruleset is still loaded"
            )


# What nft's scanner takes whole: a quoted string (it may span lines), a comment,
# a line continuation. In that order at each position, as the scanner does.
_OPAQUE_RE = re.compile(r'"[^"]*"|#[^\n]*|\\\n')
_INCLUDE_RE = re.compile(r"(?<![A-Za-z_./-])include(?![\w./-])")


def _checked(rules: str) -> str:
    """*rules* as nft may read them, or an error for ``include`` and quoted text over
    more than one line.

    ``include`` makes nft read a host file as root, and echo it in its errors.
    A line break in a comment is printed in the trace as it is, where it would
    cut a rule's line before its verdict. The newline at the end is for nft's
    scanner, which takes a ``#`` for a comment only when one follows.
    """
    if any(m[0][0] == '"' and "\n" in m[0] for m in _OPAQUE_RE.finditer(rules)):
        raise RuleValidationError([{"message": "quoted text may not hold a line break"}])
    statements = _OPAQUE_RE.sub(lambda m: '""' if m[0][0] == '"' else " ", rules)
    if _INCLUDE_RE.search(statements):
        raise RuleValidationError(
            [{"message": "include is not allowed: give the rules themselves, not a file"}]
        )
    return f"{rules}\n"


class _temp_rules_file:
    """Context manager that writes rules to a named temp file."""

    def __init__(self, rules: str) -> None:
        self._rules = rules
        self._path: str | None = None

    def __enter__(self) -> str:
        fd, path = tempfile.mkstemp(prefix="nse_rules_", suffix=".nft")
        self._path = path
        with os.fdopen(fd, "w") as f:
            f.write(self._rules)
        return path

    def __exit__(self, *_: Any) -> None:
        if self._path and os.path.exists(self._path):
            os.unlink(self._path)


def _parse_nft_errors(stderr: str, rules_path: str) -> list[dict[str, Any]]:
    """
    Parse nft stderr into a list of structured error dicts.
    """
    errors: list[dict[str, Any]] = []
    for raw_line in stderr.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        m = _NFT_ERROR_RE.match(raw_line)
        if m:
            errors.append(
                {
                    "line": int(m.group("line")),
                    "column_range": m.group("col_range"),
                    "level": m.group("level"),
                    "message": m.group("msg"),
                }
            )
        else:
            if errors:
                errors[-1].setdefault("context", []).append(raw_line)
            else:
                errors.append({"raw": raw_line})
    return errors
