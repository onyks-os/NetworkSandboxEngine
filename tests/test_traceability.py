"""Traceability (#69): every promise in the docs names a test that exists.

The guarantees (G-1...) and the features (F-...) of ``reference/guarantees.md`` each cite
what verifies them: ``tests/<file>.py::<test>``, ``<workflow>.yml#<job>`` or
``make <target>``. This fails on a promise that cites nothing and on a
reference to a test, job or target that no longer exists.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "web" / "reference" / "guarantees.md").read_text()
REFERENCE = re.compile(r"`(tests/[\w/]+\.py::\w+|[\w-]+\.yml#[\w-]+|make [\w-]+)`")


def _section(heading: str) -> str:
    start = PAGE.index(f"\n## {heading}\n")
    return PAGE[start : PAGE.index("\n## ", start + 1)]


def _promises() -> dict[str, list[str]]:
    """ID -> the references its row (or bullet, with its sub-bullets) cites."""
    found: dict[str, list[str]] = {}
    for line in _section("The oracle contract").splitlines():
        if match := re.match(r"\| (G-\d+) \|", line):
            found[match[1]] = REFERENCE.findall(line.split("|")[4])
    for line in _section("Features").splitlines():
        if match := re.match(r"\* \*\*(F-\d+)\*\*", line):
            found[match[1]] = REFERENCE.findall(line)
    return found


def _exists(reference: str) -> bool:
    if reference.startswith("make "):
        target = re.escape(reference.removeprefix("make "))
        makefiles = [ROOT / "Makefile", *sorted((ROOT / "make").glob("*.mk"))]
        return any(re.search(rf"^{target}:", f.read_text(), re.M) for f in makefiles)
    if "#" in reference:
        workflow, job = reference.split("#")
        path = ROOT / ".github" / "workflows" / workflow
        return (
            path.is_file()
            and re.search(rf"^  {re.escape(job)}:\s*$", path.read_text(), re.M) is not None
        )
    path, test = reference.split("::")
    file = ROOT / path
    return (
        file.is_file() and re.search(rf"^(async )?def {test}\(", file.read_text(), re.M) is not None
    )


def test_every_guarantee_and_feature_names_what_verifies_it() -> None:
    promises = _promises()
    assert [p for p in promises if p.startswith("G-")] == [f"G-{n}" for n in range(1, 7)]
    assert any(p.startswith("F-") for p in promises)
    bare = [promise for promise, references in promises.items() if not references]
    assert not bare, f"promises with nothing that verifies them: {bare}"


def test_no_reference_dangles() -> None:
    dangling = {
        reference
        for references in _promises().values()
        for reference in references
        if not _exists(reference)
    }
    assert not dangling, (
        f"references to tests, jobs or targets that do not exist: {sorted(dangling)}"
    )


def test_a_dangling_reference_is_caught() -> None:
    assert _exists("tests/test_traceability.py::test_no_reference_dangles")
    assert not _exists("tests/test_traceability.py::test_that_was_renamed")
    assert _exists("ci.yml#blindness")
    assert not _exists("ci.yml#no-such-job")
    assert _exists("make test-blind")
    assert not _exists("make no-such-target")
