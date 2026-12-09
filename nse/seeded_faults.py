# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
Seeded faults: break a ruleset on purpose and require the oracle to notice.

A test that passes on a good ruleset says little until it is shown to fail on a
bad one. A :class:`Fault` is a named change to a ruleset's text and the verdict
it must produce: a leak, or none for a control. :func:`run` plants each fault,
proves it applied, runs the caller's oracle on the planted ruleset, and counts
leaks detected out of leaks planted, and false alarms on the controls::

    from nse import seeded_faults

    faults = [
        seeded_faults.Fault(
            "no uid drop", leak=True,
            target="meta skuid 65534 drop", change=lambda r: r.replace("meta skuid 65534 drop", ""),
        ),
        seeded_faults.Fault("unchanged", leak=False),
    ]
    report = await seeded_faults.run(faults, ruleset, oracle)
    assert report.passed, report.describe()

The oracle takes a ruleset's text and returns ``True`` when it saw a leak,
``False`` when it vouches there was none, and ``None`` when it cannot say. A
fault applied only when its *target* text is in the ruleset and its change
alters it; otherwise it is reported as ``not_applied`` and the oracle is not
run, so a refactor cannot turn a fault into a silent no-op that reads as
"leak not found". NSE ships no faults: the catalogue belongs to the project
whose rules it breaks.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Literal

__all__ = ["Fault", "FaultNotApplied", "Outcome", "SeededReport", "SeededResult", "plant", "run"]

Outcome = Literal["detected", "missed", "clean", "false_alarm", "not_applied", "inconclusive"]
Oracle = Callable[[str], "bool | Awaitable[bool | None] | None"]


class FaultNotApplied(Exception):
    """The fault's target is not in the ruleset, or its change left it as it was."""


@dataclass(frozen=True)
class Fault:
    """A named change to a ruleset and the verdict it must produce.

    *leak* is ``True`` for a planted leak and ``False`` for a control. *change*
    maps the ruleset's text to the faulty text; ``None`` leaves the ruleset
    unchanged, which only a control may do. A fault with a *change* needs a
    *target*: text that must be in the ruleset before the change.
    """

    name: str
    leak: bool
    target: str | None = None
    change: Callable[[str], str] | None = None

    def __post_init__(self) -> None:
        if self.change is None and self.leak:
            raise ValueError(f"{self.name}: an unchanged ruleset cannot plant a leak")
        if self.change is not None and not self.target:
            raise ValueError(f"{self.name}: a fault that changes the ruleset needs a target")


def plant(fault: Fault, ruleset: str) -> str:
    """The ruleset with *fault* planted, or :class:`FaultNotApplied`."""
    if fault.change is None:
        return ruleset
    assert fault.target is not None  # __post_init__
    if fault.target not in ruleset:
        raise FaultNotApplied(f"{fault.name}: the target {fault.target!r} is not in the ruleset")
    planted = fault.change(ruleset)
    if planted == ruleset:
        raise FaultNotApplied(f"{fault.name}: the change left the ruleset as it was")
    return planted


@dataclass(frozen=True)
class SeededResult:
    """What one fault produced."""

    fault: Fault
    outcome: Outcome
    detail: str = ""

    def describe(self) -> str:
        kind = "leak" if self.fault.leak else "control"
        tail = f": {self.detail}" if self.detail else ""
        return f"{self.fault.name} ({kind}): {self.outcome}{tail}"


@dataclass(frozen=True)
class SeededReport:
    """Every fault's result, with leaks detected / planted and false alarms."""

    results: tuple[SeededResult, ...]

    def _count(self, outcome: Outcome) -> int:
        return sum(r.outcome == outcome for r in self.results)

    @property
    def planted(self) -> int:
        return sum(r.fault.leak for r in self.results)

    @property
    def detected(self) -> int:
        return self._count("detected")

    @property
    def false_alarms(self) -> int:
        return self._count("false_alarm")

    @property
    def passed(self) -> bool:
        """Every leak detected and every control clean; anything else fails."""
        return all(r.outcome in ("detected", "clean") for r in self.results)

    def describe(self) -> str:
        controls = len(self.results) - self.planted
        head = (
            f"{self.detected}/{self.planted} leaks detected, "
            f"{self.false_alarms}/{controls} false alarms on controls"
        )
        return "\n".join([head, *(r.describe() for r in self.results)])


async def run(faults: Sequence[Fault], ruleset: str, oracle: Oracle) -> SeededReport:
    """Plant each fault in *ruleset*, run *oracle* on it, and report.

    *oracle* may be sync or async. One that raises makes that fault
    ``inconclusive``, with the error as its detail, and the run goes on.
    """
    names = [f.name for f in faults]
    if len(set(names)) != len(names):
        raise ValueError("fault names must be unique")
    results = []
    for fault in faults:
        try:
            planted = plant(fault, ruleset)
        except FaultNotApplied as exc:
            results.append(SeededResult(fault, "not_applied", str(exc)))
            continue
        try:
            seen = oracle(planted)
            if inspect.isawaitable(seen):
                seen = await seen
        except Exception as exc:  # one broken case must not hide the others
            results.append(SeededResult(fault, "inconclusive", f"the oracle raised {exc!r}"))
            continue
        if not isinstance(seen, bool):
            detail = "" if seen is None else f"the oracle returned {seen!r}, not a bool"
            results.append(SeededResult(fault, "inconclusive", detail))
            continue
        if fault.leak:
            outcome: Outcome = "detected" if seen else "missed"
        else:
            outcome = "false_alarm" if seen else "clean"
        results.append(SeededResult(fault, outcome))
    return SeededReport(tuple(results))
