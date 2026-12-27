"""ordering(): no frame of a stream on the wire before (or after) a moment in the machine.

No privileges. The stream agent and the beacon agent's event mark run for real,
as subprocesses on loopback, so the log and the mark carry this machine's real
boot_id and CLOCK_BOOTTIME. The capture is a pcap file written around them: the
clocked beacons that place the boot on the capture's clock, and a frame for
whichever attempts the case says got out.
"""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from nse import (
    Beacon,
    CaptureReport,
    ClockMap,
    EventMark,
    Ordering,
    StimulusStream,
    StreamLog,
    TerminalEvent,
    _agents,
    ordering,
    stimuli,
)
from nse.core import probe_packets
from nse.formats import beacon as beacon_format
from nse.formats import pcap

OFFSET = 1000.0  # capture time = boottime + OFFSET
FORK = 0.001  # each beacon's clocks are read 1 ms apart: the map's uncertainty
PORT = 9
LATE = "e" * 32
OPEN, CLOSE = "a" * 32, "b" * 32


@dataclass(frozen=True)
class Run:
    log: StreamLog
    mark: EventMark


@pytest.fixture(scope="module")
def run() -> Run:
    """A real stream across a real event mark, both from this machine.

    An attempt that starts within 10 ms of the mark would put its frame inside
    the clock's uncertainty, which is its own case: record again (the timing
    is the machine's, so a slow runner can land there).
    """
    for _ in range(5):
        recorded = _record()
        starts = [a.started_boottime for a in recorded.log.attempts]
        if all(abs(s - recorded.mark.boottime) > 0.01 for s in starts if s is not None):
            return recorded
    pytest.fail("every recording put an attempt within 10 ms of the mark")


def _record() -> Run:
    stream = StimulusStream(stimuli.udp("127.0.0.1", PORT), period=0.05, count=16)
    argv, stream_id = stream.command(python=sys.executable)
    with subprocess.Popen(argv, stdout=subprocess.PIPE) as proc:
        time.sleep(0.425)  # half a period off the attempts: both agents start alike
        marked = subprocess.run(
            [sys.executable, "-I", "-S", "-c", _agents.source("beacon"), '{"mark": "release"}'],
            capture_output=True,
            check=True,
            timeout=30,
        )
        output, _ = proc.communicate(timeout=30)
    log = StreamLog.parse(output, stream_id, final=True, stream=stream)
    assert log.complete, log.problems
    mark = EventMark.parse(marked.stdout, label="release")
    starts = [a.started_boottime for a in log.attempts]
    assert any(s < mark.boottime for s in starts if s is not None)  # the case is meaningful
    assert any(s > mark.boottime for s in starts if s is not None)
    return Run(log, mark)


def _beacon(token: str, boot_id: str, boottime: float) -> list[tuple[float, bytes]]:
    ns = int(boottime * 1e9)
    before = beacon_format.clocked_frame("edge", token, boot_id, ns, ns)
    after = beacon_format.clocked_frame(
        "edge", token, boot_id, ns + int(FORK * 1e9), ns + int(FORK * 1e9), follow_up=True
    )
    at = boottime + OFFSET + FORK / 2  # seen between the two clock reads
    return [(at, before), (at, after)]


def _frame(run: Run, seq: int, at: float | None = None) -> tuple[float, bytes]:
    attempt = run.log.attempt(seq)
    assert attempt is not None
    assert attempt.started_boottime is not None
    raw = Ether() / IP(dst="127.0.0.1") / UDP(sport=40000, dport=PORT)
    raw /= Raw(probe_packets.marker(attempt.result.probe_id))
    when = attempt.started_boottime + OFFSET + 0.0001 if at is None else at
    return when, bytes(raw)


def _capture(
    tmp_path: Path,
    run: Run,
    frames: Iterable[tuple[float, bytes]],
    *,
    beacons: bool = True,
    cut: int = 0,
) -> tuple[CaptureReport, list[Any], ClockMap]:
    starts = [a.started_boottime for a in run.log.attempts if a.started_boottime is not None]
    first, last = min(starts) - 0.5, max(starts) + 0.5
    records = [*_beacon(OPEN, run.mark.boot_id, first)] if beacons else []
    records += sorted(frames)
    records += _beacon(CLOSE, run.mark.boot_id, last) if beacons else []
    path = tmp_path / "phase.pcap"
    pcap.write(path, records)
    if cut:
        path.write_bytes(path.read_bytes()[:-cut])
    expected = [
        Beacon(label="edge", token=token, iface="eth0", netns=None, sent_at=0, sent_monotonic=0)
        for token in (OPEN, CLOSE)
    ]
    report, packets = CaptureReport.from_pcap(path, expected_beacons=expected)
    return report, packets, ClockMap.from_beacons(report.beacons_seen)


def _seqs(run: Run, after: bool) -> list[int]:
    mark = run.mark.boottime
    return [
        a.seq
        for a in run.log.attempts
        if a.started_boottime is not None and (a.started_boottime > mark) == after
    ]


def _judge(tmp_path: Path, run: Run, frames: Iterable[tuple[float, bytes]], **kw: Any) -> Ordering:
    report, packets, clock = _capture(tmp_path, run, frames)
    return ordering(report, packets, kw.pop("mark", run.mark), [run.log], clock=clock, **kw)


# --------------------------------------------------------------------------- the mark


def test_the_agent_marks_this_machines_clocks(run: Run) -> None:
    assert run.mark.label == "release"
    assert run.mark.boot_id == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert run.mark.monotonic is not None
    assert run.mark.boottime >= run.mark.monotonic  # BOOTTIME also counts suspend


def test_a_mark_is_read_after_a_log_prefix_and_by_label() -> None:
    line = '{"event": "mark", "label": "%s", "boot_id": "b", "boottime": %s}'
    output = f"noise\n[L02] release starts {line % ('a', 1.5)}\n{line % ('b', 2.5)}\n"
    assert EventMark.parse(output).boottime == 2.5  # the last one
    assert EventMark.parse(output.encode(), label="a").boottime == 1.5
    with pytest.raises(ValueError, match="no event mark labelled 'c'"):
        EventMark.parse(output, label="c")
    with pytest.raises(ValueError, match="no event mark"):
        EventMark.parse('{"event": "beacon"}\nnot json {\n')


# --------------------------------------------------------------------------- side="before"


def test_nothing_before_the_event_and_traffic_after_it_passes(tmp_path: Path, run: Run) -> None:
    late = _seqs(run, after=True)
    verdict = _judge(tmp_path, run, [_frame(run, s) for s in late])
    assert verdict.status == "pass", verdict.describe()
    assert len(verdict.after) == len(late)
    assert verdict.before == ()
    assert verdict.attempts == len(_seqs(run, after=False))
    assert verdict.event is not None
    assert verdict.event.uncertainty == pytest.approx(FORK, abs=1e-6)


def test_an_early_frame_fails(tmp_path: Path, run: Run) -> None:
    early = _seqs(run, after=False)[0]
    frames = [_frame(run, s) for s in (early, *_seqs(run, after=True))]
    verdict = _judge(tmp_path, run, frames)
    assert verdict.status == "fail", verdict.describe()
    assert len(verdict.forbidden) == 1
    assert "1 frame(s) on the wire before the event" in verdict.describe()


def test_an_early_frame_fails_even_when_the_capture_cannot_vouch(tmp_path: Path, run: Run) -> None:
    early = _frame(run, _seqs(run, after=False)[0])
    report, packets, clock = _capture(tmp_path, run, [early])
    broken = report.model_copy(update={"errors": ("backend crashed",)})
    verdict = ordering(broken, packets, run.mark, [run.log], clock=clock)
    assert verdict.status == "fail"  # a frame that was seen was seen


def test_no_frame_after_the_event_fails_only_when_the_control_is_required(
    tmp_path: Path, run: Run
) -> None:
    required = _judge(tmp_path, run, [])
    assert required.status == "fail"
    assert "the capture is not measuring" in required.describe()
    waived = _judge(tmp_path, run, [], require_allowed=False)
    assert waived.status == "pass", waived.describe()


def test_a_missing_mark_is_inconclusive(tmp_path: Path, run: Run) -> None:
    verdict = _judge(tmp_path, run, [], mark=None)
    assert verdict.status == "inconclusive"
    assert verdict.event is None
    assert "no event mark" in verdict.reasons


@pytest.mark.parametrize(
    "update",
    [{"boot_id": "00000000-0000-4000-8000-000000000000"}, {"boottime": 0.0}],
    ids=["another boot", "outside the beacons"],
)
def test_a_mark_the_clock_cannot_place_is_inconclusive(
    tmp_path: Path, run: Run, update: dict[str, Any]
) -> None:
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    verdict = _judge(tmp_path, run, late, mark=run.mark.model_copy(update=update))
    assert verdict.status == "inconclusive"
    assert "cannot be placed" in verdict.describe()


def test_streams_that_stopped_before_the_event_leave_it_untested(tmp_path: Path, run: Run) -> None:
    last = max(a.started_boottime or 0 for a in run.log.attempts)
    later = run.mark.model_copy(update={"boottime": last + 0.3})  # 6 periods after the last
    verdict = _judge(tmp_path, run, [], mark=later, require_allowed=False)
    assert verdict.status == "inconclusive"
    assert "without an attempt before the event" in verdict.describe()


def test_no_stream_at_all_is_inconclusive(tmp_path: Path, run: Run) -> None:
    report, packets, clock = _capture(tmp_path, run, [])
    verdict = ordering(report, packets, run.mark, [], clock=clock, require_allowed=False)
    assert verdict.status == "inconclusive"


def test_a_frame_within_the_uncertainty_is_inconclusive(tmp_path: Path, run: Run) -> None:
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    at = run.mark.boottime + OFFSET  # exactly at the event
    verdict = _judge(tmp_path, run, [*late, _frame(run, _seqs(run, after=False)[-1], at=at)])
    assert verdict.status == "inconclusive", verdict.describe()
    assert len(verdict.near) == 1


@pytest.mark.parametrize("fraction", [-0.9, 0.9])
def test_a_frame_either_side_but_within_the_uncertainty_is_inconclusive(
    tmp_path: Path, run: Run, fraction: float
) -> None:
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    _, _, clock = _capture(tmp_path, run, late)
    event = clock.to_capture(run.mark.boot_id, run.mark.boottime)
    assert event is not None
    at = event.time + fraction * event.uncertainty
    verdict = _judge(tmp_path, run, [*late, _frame(run, _seqs(run, after=False)[-1], at=at)])
    assert verdict.status == "inconclusive", verdict.describe()
    assert len(verdict.near) == 1


def test_attempts_that_could_not_run_test_nothing(tmp_path: Path, run: Run) -> None:
    def failed(attempt: Any) -> Any:
        if attempt.seq not in _seqs(run, after=False):
            return attempt
        result = attempt.result.model_copy(update={"outcome": "could_not_run", "stage": "socket"})
        return attempt.model_copy(update={"result": result})

    log = run.log.model_copy(update={"attempts": tuple(map(failed, run.log.attempts))})
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    report, packets, clock = _capture(tmp_path, run, late)
    verdict = ordering(report, packets, run.mark, [log], clock=clock)
    assert verdict.status == "inconclusive", verdict.describe()
    assert verdict.attempts == 0


def test_keep_and_the_window_choose_the_frames(tmp_path: Path, run: Run) -> None:
    early = _frame(run, _seqs(run, after=False)[0])
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    report, packets, clock = _capture(tmp_path, run, [early, *late])
    ignored = ordering(
        report,
        packets,
        run.mark,
        [run.log],
        clock=clock,
        keep=lambda p: float(p.time) > run.mark.boottime + OFFSET,
        window=(OPEN, CLOSE),
    )
    assert ignored.status == "pass", ignored.describe()
    unknown = ordering(report, packets, run.mark, [run.log], clock=clock, window=(OPEN, "c" * 32))
    assert unknown.status == "fail"  # the early frame still counts
    assert "window's beacons were not both seen" in unknown.describe()


# --------------------------------------------------------------------------- side="after"


def test_the_after_side_mirrors_it(tmp_path: Path, run: Run) -> None:
    early = [_frame(run, s) for s in _seqs(run, after=False)]
    killed = _judge(tmp_path, run, early, side="after")
    assert killed.status == "pass", killed.describe()
    assert killed.attempts == len(_seqs(run, after=True))
    leaked = _judge(tmp_path, run, [*early, _frame(run, _seqs(run, after=True)[-1])], side="after")
    assert leaked.status == "fail"
    assert "on the wire after the event" in leaked.describe()
    silent = _judge(tmp_path, run, [], side="after")
    assert silent.status == "fail"
    assert "no frame before the event either" in silent.describe()


# --------------------------------------------------------------------------- blind instruments


@pytest.mark.parametrize("blind", ["no beacons", "cut file", "unhealthy report", "incomplete log"])
def test_a_blind_instrument_is_never_a_pass(tmp_path: Path, run: Run, blind: str) -> None:
    """Every case keeps the pass's frames (none before, all after) and breaks one instrument."""
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    report, packets, clock = _capture(
        tmp_path, run, late, beacons=blind != "no beacons", cut=5 if blind == "cut file" else 0
    )
    log = run.log
    if blind == "unhealthy report":
        report = report.model_copy(update={"errors": ("backend crashed",)})
    if blind == "incomplete log":
        log = log.model_copy(update={"complete": False})
    verdict = ordering(report, packets, run.mark, [log], clock=clock)
    assert verdict.status == "inconclusive", verdict.describe()


def test_a_keep_that_refuses_frames_it_cannot_read_proves_nothing(tmp_path: Path, run: Run) -> None:
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    cut = bytes(Ether() / IP(dst="127.0.0.1"))[:20]
    report, packets, clock = _capture(tmp_path, run, [(late[0][0] + 0.00001, cut), *late])
    judged = ordering(
        report, packets, run.mark, [run.log], clock=clock, keep=lambda p: len(bytes(p)) > 20
    )
    assert judged.status == "inconclusive"
    assert "keep refused 1 frame(s) that could not be read" in judged.describe()


def _opened_at(
    tmp_path: Path, run: Run, boottime: float
) -> tuple[CaptureReport, list[Any], ClockMap]:
    """A capture of what came after the event, with one more beacon, LATE, at *boottime*."""
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    records = [*_beacon(LATE, run.mark.boot_id, boottime), *late]
    report, packets, clock = _capture(tmp_path, run, records)
    path = report.artifacts[0]
    expected = [
        Beacon(label="edge", token=t, iface="eth0", netns=None, sent_at=0, sent_monotonic=0)
        for t in (OPEN, LATE, CLOSE)
    ]
    report, packets = CaptureReport.from_pcap(path, expected_beacons=expected)
    return report, packets, clock


def test_only_attempts_inside_the_window_test_a_side(tmp_path: Path, run: Run) -> None:
    """The window opened after every attempt before the event: none was looked for in it."""
    starts = {a.seq: a.started_boottime for a in run.log.attempts}
    last = starts[max(_seqs(run, after=False))]
    assert last is not None
    report, packets, clock = _opened_at(tmp_path, run, (last + run.mark.boottime) / 2)
    whole = ordering(report, packets, run.mark, [run.log], clock=clock, window=(OPEN, CLOSE))
    assert whole.status == "pass", whole.describe()
    verdict = ordering(report, packets, run.mark, [run.log], clock=clock, window=(LATE, CLOSE))
    assert verdict.attempts == 0
    assert verdict.status == "inconclusive", verdict.describe()


def test_an_event_outside_the_window_decides_nothing(tmp_path: Path, run: Run) -> None:
    report, packets, clock = _opened_at(tmp_path, run, run.mark.boottime + 0.01)
    verdict = ordering(report, packets, run.mark, [run.log], clock=clock, window=(LATE, CLOSE))
    assert "the event was not between the window's beacons" in verdict.describe()
    assert verdict.status == "inconclusive"


def test_beacons_place_the_window_as_their_tokens_do(tmp_path: Path, run: Run) -> None:
    report, packets, clock = _opened_at(tmp_path, run, run.mark.boottime + 0.01)
    window = tuple(b for b in report.beacons_expected if b.token in (LATE, CLOSE))
    assert len(window) == 2
    verdict = ordering(report, packets, run.mark, [run.log], clock=clock, window=window)
    assert "the event was not between the window's beacons" in verdict.describe()


@pytest.mark.parametrize("edge", ["opens", "closes"])
def test_an_event_at_the_edge_of_the_window_is_not_in_it(
    tmp_path: Path, run: Run, edge: str
) -> None:
    """The beacon was captured within the uncertainty of the event: either came first."""
    at = run.mark.boottime + (-FORK / 4 if edge == "opens" else FORK / 4) - FORK / 2
    report, packets, clock = _opened_at(tmp_path, run, at)
    event = clock.to_capture(run.mark.boot_id, run.mark.boottime)
    [beacon] = [s for s in report.beacons_seen if s.token == LATE]
    assert event is not None
    assert (beacon.seen_at < event.time) == (edge == "opens")
    assert abs(beacon.seen_at - event.time) < event.uncertainty
    window = (LATE, CLOSE) if edge == "opens" else (OPEN, LATE)
    verdict = ordering(report, packets, run.mark, [run.log], clock=clock, window=window)
    assert "the event was not between the window's beacons" in verdict.describe()


def test_a_sound_stream_does_not_vouch_for_another(tmp_path: Path, run: Run) -> None:
    late = [_frame(run, s) for s in _seqs(run, after=True)]
    report, packets, clock = _capture(tmp_path, run, late)
    broken = run.log.model_copy(update={"complete": False})
    both = ordering(report, packets, run.mark, [broken, run.log], clock=clock)
    assert both.status == "inconclusive", both.describe()
    sound = ordering(report, packets, run.mark, [run.log, run.log], clock=clock)
    assert sound.status == "pass"
    assert sound.attempts == 2 * len(_seqs(run, after=False))


def _ended(report: CaptureReport, last_heartbeat: float) -> CaptureReport:
    terminal = TerminalEvent(
        event="SHUTDOWN", at=last_heartbeat + 1e6, clock_error=0.1, heartbeat_interval=0.2,
        max_gap=1.0, heartbeats_seen=1, last_heartbeat_at=last_heartbeat, frames_after=0,
    )  # fmt: skip
    return report.model_copy(update={"terminal": terminal})


def test_nothing_is_vouched_for_after_the_last_heartbeat(tmp_path: Path, run: Run) -> None:
    report, packets, clock = _capture(tmp_path, run, [])
    event = run.mark.boottime + OFFSET
    options: dict[str, Any] = {"clock": clock, "side": "after", "require_allowed": False}

    whole = ordering(_ended(report, event + 1e3), packets, run.mark, [run.log], **options)
    assert whole.status == "pass", whole.describe()
    late = ordering(_ended(report, event - 0.001), packets, run.mark, [run.log], **options)
    assert late.status == "inconclusive"
    assert "after the last heartbeat" in late.describe()
    last = max(a.started_boottime or 0.0 for a in run.log.attempts) + OFFSET
    cut = ordering(_ended(report, last - 1e-4), packets, run.mark, [run.log], **options)
    assert cut.attempts == whole.attempts - 1  # the last one shows nothing
