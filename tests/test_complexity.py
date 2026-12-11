"""The complexity cap (#68): no function in nse above 15, and the five above it do not grow.

Ruff's C901 enforces 15 in ``make lint``; the five functions that were
already above it carry ``noqa: C901``, which would also hide their growth.
This reads their complexity with the noqa ignored and holds each to its
ceiling. A ceiling may only go down: lower it when a refactor lowers the
number, and post the new count and maximum on #68.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CEILINGS = {
    "nse/core/pipeline.py::_execute": 26,
    "nse/core/process.py::spawn_process": 21,
    "nse/streams.py::correlate": 20,
    "nse/models/stream.py::parse_log": 19,
    "nse/core/host_firewall.py::input_filters": 18,
}


def test_no_function_above_15_grows_or_joins_the_list() -> None:
    command = [sys.executable, "-m", "ruff", "check", "nse", "--isolated", "--ignore-noqa"]
    command += ["--select", "C901", "--config", "lint.mccabe.max-complexity=15"]
    command += ["--output-format", "json", "--exit-zero"]
    out = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True).stdout
    found = {}
    for item in json.loads(out):
        match = re.match(r"`(\w+)` is too complex \((\d+) > 15\)", item["message"])
        assert match, item["message"]
        path = Path(item["filename"]).resolve().relative_to(ROOT).as_posix()
        found[f"{path}::{match[1]}"] = int(match[2])
    grown = {
        name: (cc, CEILINGS.get(name)) for name, cc in found.items() if cc > CEILINGS.get(name, 15)
    }
    assert not grown, f"above the cap of #68 (complexity, ceiling): {grown}"
