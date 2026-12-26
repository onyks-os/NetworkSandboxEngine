#!/usr/bin/env python3
# Copyright (c) 2026 onyks
# Licensed under the MIT License.
"""Mutation gate for the verdict path (#61): no unreviewed survivor.

Runs mutmut 3 on the verdict-path modules against the unit suite, in a copy of
the tracked tree, and compares the survivors with tests/data/mutation-survivors.txt,
the survivors a person has read and found not to turn a FAIL into a PASS. A
survivor not on that list fails the gate: whether it is fail-open cannot be
decided by a tool, so someone has to read it.

A survivor is keyed by its function and the lines it changes, not by mutmut's
number, so moving code does not invalidate the review; changing a reviewed line
does. Entries no longer surviving are reported, not failed: a flaky test can
kill a mutant in one run and miss it in the next.

    python scripts/mutation_gate.py WORKDIR [--module PATH ...] [--report FILE] [--update]
    python scripts/mutation_gate.py --list

WORKDIR is created and may be deleted afterwards. --module limits the run, and
the comparison with the list, to those modules (CI runs one job per module).
--update adds the current survivors to the list: run it only after reading the
new ones. --list prints the modules as JSON.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import resource
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REVIEWED = ROOT / "tests" / "data" / "mutation-survivors.txt"
MODULES = (
    "nse/classifier.py",
    "nse/core/probe_packets.py",
    "nse/core/rule_engine.py",
    "nse/core/sniffer.py",
    "nse/exposure.py",
    "nse/formats/ip.py",
    "nse/models/capture_report.py",
    "nse/models/experiment_report.py",
    "nse/models/stream.py",
    "nse/ordering.py",
    "nse/receivers.py",
    "nse/streams.py",
)
CONFIG = """
[tool.mutmut]
source_paths = {modules!r}
pytest_add_cli_args_test_selection = ["tests/"]
# test_complexity measures the source, which mutmut rewrites into trampolines.
pytest_add_cli_args = ["-q", "-p", "no:cacheprovider", "--ignore=tests/test_complexity.py"]
"""
#: Private memory one test process may map, in bytes. A mutant that never stops allocating
#: gets a MemoryError and is killed; without this it takes the CI runner down with it.
MEMORY_LIMIT = 3 * 1024**3
HEADER = """\
# Mutation survivors of the verdict path that a person has read (#61).
# None turns a FAIL into a PASS: each is a message, fails closed, is equivalent,
# or does not reach a verdict. scripts/mutation_gate.py fails on any survivor
# not listed here. One line per survivor: function :: removed => added.
# The list is the union of several runs: a flaky test can kill a mutant in one
# run and not the next, so a reviewed entry may be missing from a given run.
"""


def key(name: str, diff: str) -> str:
    """function :: removed lines => added lines, whitespace-normalised."""
    function = re.sub(r"__mutmut_\d+$", "", name)
    removed, added = [], []
    for line in diff.splitlines():
        if line.startswith(("---", "+++")):
            continue
        if line.startswith("-"):
            removed.append(" ".join(line[1:].split()))
        elif line.startswith("+"):
            added.append(" ".join(line[1:].split()))
    return f"{function} :: {' ; '.join(removed)} => {' ; '.join(added)}"


def survivors(work: Path) -> dict[str, list[str]]:
    """Key -> mutmut names of the mutants that survived in *work*."""
    results = subprocess.run(
        ["mutmut", "results"], cwd=work, capture_output=True, text=True, check=True
    ).stdout
    found: dict[str, list[str]] = collections.defaultdict(list)
    for line in results.splitlines():
        name, _, status = line.strip().rpartition(": ")
        if status != "survived":
            continue
        diff = subprocess.run(
            ["mutmut", "show", name], cwd=work, capture_output=True, text=True, check=True
        ).stdout
        found[key(name, diff)].append(name)
    return found


def reviewed() -> collections.Counter[str]:
    lines = REVIEWED.read_text().splitlines() if REVIEWED.exists() else []
    return collections.Counter(line for line in lines if line and not line.startswith("#"))


def of_modules(entries: collections.Counter[str], modules: list[str]) -> collections.Counter[str]:
    """The entries of functions in *modules* (``nse/core/sniffer.py`` -> ``nse.core.sniffer.``)."""
    prefixes = tuple(m.removesuffix(".py").replace("/", ".") + "." for m in modules)
    return collections.Counter({k: n for k, n in entries.items() if k.startswith(prefixes)})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("work", type=Path, nargs="?")
    parser.add_argument("--module", action="append", choices=MODULES, dest="modules")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    if args.list:
        print(json.dumps(list(MODULES)))
        return 0
    if args.work is None:
        parser.error("WORKDIR is required")
    modules = args.modules or list(MODULES)

    args.work.mkdir(parents=True)
    tracked = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout.split(b"\0")
    subprocess.run(
        ["cp", "--parents", "-t", str(args.work), *(p.decode() for p in tracked if p)],
        cwd=ROOT,
        check=True,
    )
    with (args.work / "pyproject.toml").open("a") as config:
        # The suite reads the repository (Makefile, workflows, docs): copy all of it.
        top = sorted({p.decode().split("/")[0] for p in tracked if p})
        config.write(f"{CONFIG.format(modules=modules)}also_copy = {top!r}\n")
    run = subprocess.run(
        ["mutmut", "run"],
        cwd=args.work,
        capture_output=True,
        text=True,
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_DATA, (MEMORY_LIMIT, MEMORY_LIMIT)),
    )
    summary = run.stdout.replace("\r", "\n").strip().splitlines()[-2:]
    if run.returncode:
        print(run.stdout[-4000:], run.stderr[-4000:], sep="\n")
        return run.returncode

    found = survivors(args.work)
    current = collections.Counter({k: len(v) for k, v in found.items()})
    known = of_modules(reviewed(), modules)
    if args.update:
        merged = reviewed() | current
        REVIEWED.write_text(HEADER + "".join(f"{k}\n" for k in sorted(merged.elements())))
        print(f"{sum(merged.values())} survivors in {REVIEWED.relative_to(ROOT)}")
        return 0

    new = current - known
    gone = known - current
    lines = [
        f"mutmut on {', '.join(modules)}: {' '.join(summary)}",
        f"{sum(current.values())} survivors, {sum(new.values())} not reviewed, "
        f"{sum(gone.values())} reviewed ones no longer survive.",
    ]
    for entry in sorted(new):
        name = found[entry][0]
        diff = subprocess.run(
            ["mutmut", "show", name], cwd=args.work, capture_output=True, text=True
        ).stdout
        times = f" ({new[entry]} times)" if new[entry] > 1 else ""
        lines += ["", f"### Not reviewed: `{name}`{times}", "", "```diff", diff.strip(), "```"]
    if gone:
        lines += ["", "No longer surviving (remove from the list):", ""]
        lines += [f"- `{entry}`" for entry in sorted(gone)]
    text = "\n".join(lines) + "\n"
    print(text)
    if args.report:
        args.report.write_text(text)
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
