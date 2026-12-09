"""nse.seeded_faults with a toy ruleset and a toy oracle (#66)."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from nse import seeded_faults
from nse.seeded_faults import Fault, FaultNotApplied, plant, run

RULESET = "chain out { policy accept; meta skuid 65534 drop; }"
DROP = "meta skuid 65534 drop"


def oracle(ruleset: str) -> bool:
    """Leaks unless the uid drop is there: a stand-in for a real capture."""
    return DROP not in ruleset


def remove(text: str) -> Callable[[str], str]:
    return lambda r: r.replace(text, "")


NO_DROP = Fault("no uid drop", leak=True, target=DROP, change=remove(DROP))
UNCHANGED = Fault("unchanged", leak=False)


@pytest.mark.asyncio
async def test_a_planted_leak_is_detected_and_a_control_stays_clean() -> None:
    report = await run([NO_DROP, UNCHANGED], RULESET, oracle)
    assert [r.outcome for r in report.results] == ["detected", "clean"]
    assert (report.detected, report.planted, report.false_alarms) == (1, 1, 0)
    assert report.passed
    assert report.describe().splitlines()[0] == "1/1 leaks detected, 0/1 false alarms on controls"


@pytest.mark.asyncio
async def test_a_fault_whose_target_is_missing_is_not_applied_and_the_oracle_never_runs() -> None:
    calls: list[str] = []

    def spy(ruleset: str) -> bool:
        calls.append(ruleset)
        return False

    renamed = Fault("old rule name", leak=True, target="meta skuid 0 drop", change=remove("x"))
    report = await run([renamed], RULESET, spy)
    [result] = report.results
    assert result.outcome == "not_applied"
    assert "'meta skuid 0 drop' is not in the ruleset" in result.detail
    assert calls == []
    assert not report.passed


def test_a_change_that_leaves_the_ruleset_as_it_was_is_not_applied() -> None:
    noop = Fault("no-op", leak=True, target=DROP, change=lambda r: r)
    with pytest.raises(FaultNotApplied, match="left the ruleset as it was"):
        plant(noop, RULESET)


@pytest.mark.asyncio
async def test_a_missed_leak_and_a_false_alarm_fail_the_report() -> None:
    blind = await run([NO_DROP], RULESET, lambda r: False)
    assert blind.results[0].outcome == "missed"
    assert not blind.passed
    noisy = await run([UNCHANGED], RULESET, lambda r: True)
    assert noisy.results[0].outcome == "false_alarm"
    assert noisy.false_alarms == 1
    assert not noisy.passed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "detail"),
    [(None, ""), ("yes", "the oracle returned 'yes', not a bool"), (1, "returned 1, not a bool")],
)
async def test_an_oracle_that_cannot_say_is_inconclusive(answer: object, detail: str) -> None:
    report = await run([NO_DROP], RULESET, lambda r: answer)  # type: ignore[arg-type,return-value]
    [result] = report.results
    assert result.outcome == "inconclusive"
    assert detail in result.detail
    assert not report.passed


@pytest.mark.asyncio
async def test_an_oracle_that_raises_is_inconclusive_and_the_run_goes_on() -> None:
    def broken(ruleset: str) -> bool:
        if DROP not in ruleset:
            raise RuntimeError("capture failed")
        return False

    report = await run([NO_DROP, UNCHANGED], RULESET, broken)
    assert [r.outcome for r in report.results] == ["inconclusive", "clean"]
    assert "capture failed" in report.results[0].detail


@pytest.mark.asyncio
async def test_an_async_oracle_is_awaited() -> None:
    async def async_oracle(ruleset: str) -> bool:
        return oracle(ruleset)

    report = await run([NO_DROP, UNCHANGED], RULESET, async_oracle)
    assert report.passed


def test_a_fault_must_say_what_it_changes() -> None:
    with pytest.raises(ValueError, match="cannot plant a leak"):
        Fault("unchanged leak", leak=True)
    with pytest.raises(ValueError, match="needs a target"):
        Fault("blind change", leak=True, change=remove(DROP))


@pytest.mark.asyncio
async def test_fault_names_are_unique() -> None:
    with pytest.raises(ValueError, match="unique"):
        await run([UNCHANGED, UNCHANGED], RULESET, oracle)


def test_nse_ships_no_faults() -> None:
    assert not any(isinstance(v, Fault) for v in vars(seeded_faults).values())
