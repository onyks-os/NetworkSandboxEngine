"""Stimulus streams and correlate(), without privileges.

Streams run on loopback through the real launch chain (``local_sandbox``);
correlate() is fed hand-built logs, packets and capture reports so every
status, gap and contradiction is reached deliberately, including the blind
setups that must come out inconclusive.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import socket
import time
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from conftest import fake_python
from nse import (
    UNKNOWN,
    CaptureReport,
    Endpoint,
    Gap,
    Receipt,
    ReceiptLog,
    StimulusStream,
    StreamAttempt,
    StreamLog,
    StreamStartError,
    correlate,
    receivers,
    stimuli,
    streams,
)
from nse.core import probe_packets
from nse.formats.ip import Frame
from nse.models.process import EffectiveIdentity, ProcessResult
from nse.models.stream import Fate
from nse.streams import RunningStream

PREFIX = "0123456789abcdef"
DEST = "10.9.9.9"
PORT = 9999


# --------------------------------------------------------------------------- helpers


def _probe(seq: int) -> str:
    return f"{PREFIX}{seq:08x}"


def _attempt(
    seq: int,
    started: float,
    outcome: str = "sent",
    stage: str | None = None,
    stimulus: stimuli.Stimulus | None = None,
    source_port: int | None = None,
) -> StreamAttempt:
    stimulus = stimulus or stimuli.udp(DEST, PORT)
    report: dict[str, Any] = {"outcome": outcome, "stage": stage}
    if source_port is not None:
        report["source"] = ["10.9.9.1", source_port]
    return StreamAttempt(
        seq=seq,
        started_monotonic=started,
        result=stimulus._from_report(_probe(seq), report, None),
    )


def _log(
    *attempts: StreamAttempt, complete: bool = True, problems: tuple[str, ...] = ()
) -> StreamLog:
    return StreamLog(
        stream_id=PREFIX,
        period=0.1,
        started_monotonic=0.0,
        attempts=attempts,
        ended="stopped",
        complete=complete,
        problems=problems,
    )


def _even(count: int, outcome: str = "sent") -> list[StreamAttempt]:
    return [_attempt(seq, 100.0 + 0.1 * seq, outcome) for seq in range(1, count + 1)]


def _packet(seq: int, dest: str = DEST) -> Any:
    return IP(dst=dest) / UDP(sport=40000, dport=PORT) / Raw(probe_packets.marker(_probe(seq)))


def _capture(**overrides: Any) -> CaptureReport:
    fields: dict[str, Any] = {
        "iface": "veth0",
        "netns": None,
        "requested_filter": None,
        "effective_filter": "x",
        "default_filter_replaced": False,
        "backend": "scapy",
        "backend_version": "2.6",
        "output_mode": "memory",
        "termination": "stopped",
        "start_requested_at": 1.0,
        "started_at": 1.0,
        "stopped_at": 2.0,
        "packets_observed": 0,
        "bytes_observed": 0,
        "packets_stored": 0,
        "kernel_packets": 0,
        "kernel_drops": 0,
    }
    fields.update(overrides)
    return CaptureReport(**fields)


def _receipt(index: int, probe_id: str | None, source_port: int = 40000) -> Receipt:
    return Receipt(
        seq=index,
        transport="udp",
        kind="datagram",
        family=4,
        source=Endpoint(address="10.9.9.1", port=source_port),
        destination=Endpoint(address=DEST, port=PORT),
        monotonic=1.0,
        wall=1.0,
        size=10,
        data=b"",
        response="none",
        probe_id=probe_id,
    )


# --------------------------------------------------------------------------- the stream


def test_stream_arguments_are_validated() -> None:
    probe = stimuli.udp(DEST, PORT)
    for bad in ({"period": 0}, {"period": 1, "count": 0}, {"period": 1, "duration": 0}):
        with pytest.raises(ValueError):
            StimulusStream(probe, **bad)
    with pytest.raises(ValueError):
        StimulusStream(probe, period=1, max_in_flight=0)


def test_the_plan_is_the_stimulus_plan_plus_a_schedule() -> None:
    plan = StimulusStream(stimuli.udp(DEST, PORT), period=0.5, count=3).plan(PREFIX)
    assert plan["stream"] == {
        "prefix": PREFIX,
        "template_id": PREFIX + "00000000",
        "period": 0.5,
        "count": 3,
        "duration": None,
        "max_in_flight": 256,
    }
    assert bytes.fromhex(plan["payload"]) == probe_packets.marker(PREFIX + "00000000")


def _udp_sink() -> socket.socket:
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", 0))
    sink.setblocking(False)
    return sink


def _drain(sink: socket.socket) -> list[bytes]:
    data = []
    while True:
        try:
            data.append(sink.recv(2048))
        except BlockingIOError:
            return data


@pytest.mark.asyncio
async def test_a_counted_stream_numbers_every_attempt_and_ends_by_itself(
    local_sandbox: Any,
) -> None:
    with _udp_sink() as sink:
        stream = StimulusStream(
            stimuli.udp("127.0.0.1", sink.getsockname()[1]), period=0.01, count=5
        )
        running = await stream.start(local_sandbox)
        log = await running.wait(10)
        datagrams = _drain(sink)
    assert log.complete, log.problems
    assert log.ended == "count"
    assert [a.seq for a in log.attempts] == [1, 2, 3, 4, 5]
    assert all(a.result.outcome == "sent" for a in log.attempts)
    ids = [a.result.probe_id for a in log.attempts]
    assert ids == [f"{running.stream_id}{seq:08x}" for seq in range(1, 6)]
    assert sorted(datagrams) == sorted(probe_packets.marker(i) for i in ids)
    starts = [a.started_monotonic for a in log.attempts]
    assert starts == sorted(starts)
    assert log.started_monotonic is not None
    assert log.started_monotonic <= starts[0]
    assert await running.stop() is log  # final, and stop() after the end is harmless
    assert running.log() is log


@pytest.mark.asyncio
async def test_a_stopped_stream_reports_a_complete_log(local_sandbox: Any) -> None:
    with _udp_sink() as sink:
        stream = StimulusStream(stimuli.udp("127.0.0.1", sink.getsockname()[1]), period=0.01)
        async with await stream.start(local_sandbox) as running:
            await asyncio.sleep(0.2)
            partial = running.log()
        log = running.log()
    assert not partial.complete  # still running: not final
    assert log.complete, log.problems
    assert log.ended == "stopped"
    assert len(log.attempts) >= len(partial.attempts) >= 1
    joined = correlate(partial, None)
    assert not joined.conclusive
    assert any("not final" in problem for problem in joined.problems)


@pytest.mark.asyncio
async def test_a_stream_with_a_duration_ends_by_itself(local_sandbox: Any) -> None:
    with _udp_sink() as sink:
        stream = StimulusStream(
            stimuli.udp("127.0.0.1", sink.getsockname()[1]), period=0.05, duration=0.2
        )
        log = await (await stream.start(local_sandbox)).wait(10)
    assert log.complete, log.problems
    assert log.ended == "duration"
    assert 1 <= len(log.attempts) <= 4


@pytest.mark.asyncio
async def test_bare_syns_of_a_stream_leave_from_distinct_source_ports(
    local_sandbox: Any,
) -> None:
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]  # bound, not listening: every SYN is reset
        stream = StimulusStream(stimuli.tcp_connect("127.0.0.1", port), period=0.01, count=4)
        log = await (await stream.start(local_sandbox)).wait(20)
    assert log.complete, log.problems
    ports = [a.result.source.port for a in log.attempts if a.result.source]
    assert len(ports) == 4
    assert len(set(ports)) == 4  # a bare SYN's only identity is its port
    assert {a.result.outcome for a in log.attempts} == {"refused"}


@pytest.mark.asyncio
async def test_a_stream_whose_interpreter_is_missing_does_not_start(
    local_sandbox: Any,
) -> None:
    stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.1)
    with pytest.raises(StreamStartError, match="could not start"):
        await stream.start(local_sandbox, python="/nonexistent/python3")


@pytest.mark.asyncio
async def test_a_stream_program_that_exits_at_once_did_not_start(
    local_sandbox: Any, tmp_path: Path
) -> None:
    stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.1)
    with pytest.raises(StreamStartError, match="did not start") as caught:
        await stream.start(local_sandbox, python=fake_python(tmp_path, "exit 1"))
    assert caught.value.result is not None


@pytest.mark.asyncio
async def test_a_stream_that_never_says_it_started_is_stopped(
    local_sandbox: Any, tmp_path: Path
) -> None:
    silent = fake_python(tmp_path, "exec sleep 30")
    stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.1)
    with pytest.raises(StreamStartError, match=r"within 0\.3s") as caught:
        await stream.start(local_sandbox, python=silent, ready_timeout=0.3)
    assert caught.value.result is not None
    assert caught.value.result.termination != "exited"


# --------------------------------------------------------------------------- reading the log


class FakeProcess:
    def __init__(self, stdout: bytes, dropped: bool = False) -> None:
        self.stdout = stdout
        self.dropped = dropped

    def output(self, stream: str) -> bytes:
        return self.stdout

    def output_dropped(self, stream: str) -> bool:
        return self.dropped


def _running(stdout: bytes, dropped: bool = False) -> RunningStream:
    stream = StimulusStream(stimuli.udp(DEST, PORT), period=0.1)
    return RunningStream(stream, FakeProcess(stdout, dropped), PREFIX)  # type: ignore[arg-type]


def _line(seq: int, **extra: Any) -> bytes:
    event = {
        "event": "attempt",
        "seq": seq,
        "probe_id": _probe(seq),
        "started_monotonic": 10.0 + seq,
        "outcome": "sent",
        "stage": None,
    }
    event.update(extra)
    return json.dumps(event).encode() + b"\n"


START = b'{"event": "started", "monotonic": 10.0}\n'
STATUS = "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t0\nCapAmb:\t0\n"


def _result(termination: str = "exited", returncode: int = 0) -> ProcessResult:
    return ProcessResult(
        argv=["python"],
        command=["python"],
        pid=1000,
        identity=EffectiveIdentity.from_status(STATUS),
        termination=termination,  # type: ignore[arg-type]
        returncode=returncode,
        stdout=b"",
        stderr=b"boom",
        started_at=0,
        ended_at=1,
    )


def test_a_full_log_is_complete() -> None:
    end = b'{"event": "end", "attempts": 2, "reason": "count"}\n'
    log = _running(START + _line(1) + _line(2) + end)._parse(
        START + _line(1) + _line(2) + end, final=True, result=_result()
    )
    assert log.complete
    assert log.ended == "count"
    assert log.attempt(2) is not None
    assert log.attempt(3) is None


@pytest.mark.parametrize(
    ("stdout", "dropped", "result", "problem"),
    [
        (START + _line(1) + b'{"event": "att', False, _result(), "cut off"),
        (START + b"not json\n" + _line(1), False, _result(), "unreadable line"),
        (START + b'{"event": "other"}\n', False, _result(), "unknown event"),
        (START + _line(1) + b'{"event": "end", "attempts": 3}\n', False, _result(), "missing"),
        (START + _line(2), False, _result(), "missing from the log, first seq 1"),
        (START + _line(1), True, _result(), "exceeded the limit"),
        (START + _line(1), False, _result("terminated", -9), "without reporting its end"),
        (START + _line(1), False, None, "was killed"),
        (
            START + _line(1) + b'{"event": "end", "attempts": 1}\n',
            False,
            _result(returncode=3),
            "exited with status 3",
        ),
        (START + _line(1, outcome="bogus"), False, _result(), "unknown outcome"),
        # Lines the agent cannot have written: forged after its end, or back in time.
        (
            START
            + _line(1)
            + b'{"event": "end", "attempts": 1}\n'
            + _line(2)
            + b'{"event": "end", "attempts": 2}\n',
            False,
            _result(),
            "goes on after the stream's end",
        ),
        (START + _line(1) + _line(2, started_monotonic=5.0), False, _result(), "start times"),
        (
            START + _line(1) + b'{"event": "end", "attempts": 1}\n',
            False,
            _result().model_copy(update={"output_complete": False}),
            "held open",
        ),
        # A sequence number or attempt count no log of this size can hold.
        (START + _line(1) + _line(10**12), False, _result(), "beyond what this log"),
        (
            START + _line(1) + b'{"event": "end", "attempts": 1000000000000}\n',
            False,
            _result(),
            "beyond what this log",
        ),
    ],
)
def test_a_damaged_log_is_never_complete(
    stdout: bytes, dropped: bool, result: ProcessResult | None, problem: str
) -> None:
    log = _running(stdout, dropped)._parse(stdout, final=True, result=result)
    assert not log.complete
    assert any(problem in p for p in log.problems), log.problems


def test_an_unfinished_line_is_not_a_problem_while_the_stream_runs() -> None:
    log = _running(b"")._parse(START + _line(1) + b'{"ev', final=False, result=None)
    assert log.problems == ()
    assert not log.complete


# --------------------------------------------------------------------------- correlate


def test_every_status_is_reached_and_a_complete_window_is_conclusive() -> None:
    attempts = [
        _attempt(1, 100.0),  # received
        _attempt(2, 100.1),  # on the wire only
        _attempt(3, 100.2),  # sent, not seen
        _attempt(4, 100.3, "refused", "send"),
        _attempt(5, 100.4),
    ]
    receipts = ReceiptLog(receipts=(_receipt(1, _probe(1)),), complete=True)
    packets = [_packet(1), _packet(2), _packet(5), _packet(99, dest="10.0.0.1")]
    joined = correlate(_log(*attempts), packets, receipts, capture=_capture())
    assert [f.status for f in joined.fates] == [
        "received",
        "on_wire",
        "sent_not_seen",
        "refused",
        "on_wire",
    ]
    assert joined.conclusive, joined.describe()
    assert all(f.conclusive for f in joined.fates)
    assert joined.counts() == {"received": 1, "on_wire": 2, "sent_not_seen": 1, "refused": 1}
    assert [f.seq for f in joined.with_status("refused", "sent_not_seen")] == [3, 4]
    assert joined.window_start == 100.0
    assert joined.window_end == 100.4
    assert "received: 1" in joined.describe()


def test_without_a_capture_nothing_is_said_about_the_wire() -> None:
    joined = correlate(_log(*_even(3)), None)
    assert {f.on_wire for f in joined.fates} == {UNKNOWN}
    assert {f.received for f in joined.fates} == {UNKNOWN}
    assert not joined.conclusive
    assert not any(f.conclusive for f in joined.fates)
    assert "INCONCLUSIVE: no capture" in joined.describe()


@pytest.mark.parametrize(
    "capture",
    [
        None,
        _capture(termination="backend_terminated", errors=["backend died"]),
        _capture(kernel_drops=3),
        _capture(kernel_packets=None, kernel_drops=None),
    ],
)
def test_a_capture_that_cannot_vouch_leaves_absences_unknown(
    capture: CaptureReport | None,
) -> None:
    joined = correlate(_log(*_even(2)), [_packet(1)], capture=capture)
    assert [f.on_wire for f in joined.fates] == [True, UNKNOWN]
    assert [f.status for f in joined.fates] == ["on_wire", "sent_not_seen"]
    assert not joined.fates[1].conclusive
    assert not joined.conclusive
    assert any("vouch" in p for p in joined.problems)


def test_a_missing_beacon_makes_the_correlation_inconclusive() -> None:
    from nse import Beacon

    blind = _capture(
        beacons_expected=[
            Beacon(
                label="start", token="0" * 32, iface="v", netns=None, sent_at=1, sent_monotonic=1
            )
        ]
    )
    assert blind.window_complete is False
    joined = correlate(_log(*_even(2)), [], capture=blind)
    assert not joined.conclusive
    assert [f.on_wire for f in joined.fates] == [UNKNOWN, UNKNOWN]


def test_an_incomplete_receiver_log_proves_no_absence() -> None:
    receipts = ReceiptLog(complete=False, problems=("output cut",))
    joined = correlate(_log(*_even(1)), [_packet(1)], receipts, capture=_capture())
    assert joined.fates[0].received is UNKNOWN
    assert joined.fates[0].status == "on_wire"
    assert not joined.fates[0].conclusive
    assert any("output cut" in p for p in joined.problems)


def test_receipts_without_a_probe_id_match_by_source_port() -> None:
    probe = stimuli.tcp_connect(DEST, PORT)
    attempts = [_attempt(1, 1.0, "answered", stimulus=probe, source_port=41001)]
    receipts = ReceiptLog(receipts=(_receipt(1, None, source_port=41001),), complete=True)
    receipts = ReceiptLog(
        receipts=(receipts.receipts[0].model_copy(update={"transport": "tcp"}),), complete=True
    )
    syn = IP(dst=DEST) / TCP(sport=41001, dport=PORT, flags="S")
    joined = correlate(_log(*attempts), [syn], receipts, capture=_capture())
    assert joined.fates[0].status == "received"
    assert joined.fates[0].on_wire is True


def test_a_capture_blind_to_the_path_is_a_contradiction() -> None:
    receipts = ReceiptLog(receipts=(_receipt(1, _probe(1)),), complete=True)
    joined = correlate(_log(*_even(1)), [], receipts, capture=_capture())
    assert joined.fates[0].status == "received"
    assert not joined.conclusive
    assert "blind to this path" in joined.contradictions[0]
    assert "CONTRADICTION" in joined.describe()


@pytest.mark.parametrize(("outcome", "stage"), [("could_not_run", "socket"), ("refused", "send")])
def test_a_packet_the_process_says_never_left_is_a_contradiction(outcome: str, stage: str) -> None:
    attempts = [_attempt(1, 1.0), _attempt(2, 1.1, outcome, stage)]
    joined = correlate(_log(*attempts), [_packet(2)], capture=_capture())
    assert "the probe's report is wrong" in joined.contradictions[0]


def test_attempts_missing_from_the_log_are_not_sent_and_inconclusive() -> None:
    attempts = [_attempt(1, 1.0), _attempt(3, 1.2)]
    log = _log(*attempts, complete=False, problems=("1 attempt(s) missing from the log",))
    joined = correlate(log, [_packet(1), _packet(3)], capture=_capture())
    assert [f.status for f in joined.fates] == ["on_wire", "not_sent", "on_wire"]
    missing = joined.fates[1]
    assert missing.attempt is None
    assert missing.started_monotonic is None
    assert not missing.conclusive
    assert not joined.conclusive
    assert any("missing from the log" in p for p in joined.problems)


def test_a_pause_longer_than_the_allowed_periods_is_a_gap() -> None:
    attempts = [_attempt(1, 1.0), _attempt(2, 1.1), _attempt(3, 1.6), _attempt(4, 1.7)]
    joined = correlate(_log(*attempts), [], capture=_capture())
    assert joined.gaps == (Gap(start=1.1, end=1.6, after_seq=2, before_seq=3),)
    assert joined.gaps[0].seconds == pytest.approx(0.5)
    assert not joined.conclusive
    assert "gaps: 0.500s after seq 2" in joined.describe()
    assert correlate(_log(*attempts), [], capture=_capture(), max_gap_periods=6).conclusive


def test_attempts_that_could_not_run_cover_no_time() -> None:
    attempts = [
        _attempt(1, 1.0),
        _attempt(2, 1.1, "could_not_run", "socket"),
        _attempt(3, 1.2, "could_not_run", "socket"),
        _attempt(4, 1.3, "could_not_run", "socket"),
        _attempt(5, 1.4),
    ]
    joined = correlate(_log(*attempts), [], capture=_capture())
    assert [f.status for f in joined.fates][1:4] == ["not_sent"] * 3
    assert len(joined.gaps) == 1
    assert not joined.conclusive


def test_a_stream_that_never_ran_tested_nothing() -> None:
    joined = correlate(_log(*_even(3, "could_not_run")), [], capture=_capture())
    assert not joined.conclusive
    assert any("nothing was tested" in p for p in joined.problems)
    assert joined.window_start is None
    empty = correlate(_log(), [], capture=_capture())
    assert empty.fates == ()
    assert not empty.conclusive


def test_max_gap_periods_is_validated() -> None:
    with pytest.raises(ValueError):
        correlate(_log(), None, max_gap_periods=0.5)


def test_a_slice_reports_the_gaps_at_its_edges() -> None:
    joined = correlate(_log(*_even(10)), [], capture=_capture())  # 100.1 .. 101.0
    assert joined.conclusive
    inside = joined.between(100.25, 100.75)
    assert [f.seq for f in inside.fates] == [3, 4, 5, 6, 7]
    assert inside.conclusive
    assert (inside.window_start, inside.window_end) == (100.25, 100.75)
    late = joined.between(100.5, 102.0)
    assert late.gaps[-1].after_seq == 10
    assert late.gaps[-1].before_seq is None
    assert not late.conclusive
    early = joined.between(99.0, 100.5)
    assert early.gaps[0].after_seq is None
    assert early.gaps[0].before_seq == 1
    nothing = joined.between(200.0, 201.0)
    assert nothing.fates == ()
    assert nothing.gaps == (Gap(start=200.0, end=201.0, after_seq=None, before_seq=None),)
    with pytest.raises(ValueError):
        joined.between(2.0, 1.0)


def test_a_slice_keeps_the_problems_of_the_whole() -> None:
    joined = correlate(_log(*_even(5)), None)
    assert not joined.between(100.1, 100.5).conclusive


@pytest.mark.parametrize(
    ("status", "on_wire", "received", "conclusive"),
    [
        ("received", None, True, True),
        ("on_wire", True, False, True),
        ("on_wire", True, None, False),
        ("sent_not_seen", False, False, True),
        ("sent_not_seen", False, None, True),
        ("sent_not_seen", None, None, False),
        ("refused", False, None, True),
    ],
)
def test_a_fate_is_conclusive_only_on_vouched_facts(
    status: str, on_wire: bool | None, received: bool | None, conclusive: bool
) -> None:
    fate = Fate(
        seq=1,
        status=status,  # type: ignore[arg-type]
        attempt=_attempt(1, 1.0),
        on_wire=on_wire,
        received=received,
    )
    assert fate.conclusive is conclusive
    assert fate.covers


def test_the_index_matches_exactly_what_request_packets_matches() -> None:
    for probe, packets in (
        (
            stimuli.udp("fd00::2", PORT),
            [
                IPv6(dst="fd00::2")
                / UDP(sport=1, dport=PORT)
                / Raw(probe_packets.marker(_probe(1))),
                IPv6(dst="fd00::2")
                / UDP(sport=1, dport=PORT + 1)
                / Raw(probe_packets.marker(_probe(1))),
                IPv6(dst="fd00::2")
                / TCP(sport=1, dport=PORT)
                / Raw(probe_packets.marker(_probe(1))),
            ],
        ),
        (
            stimuli.icmp_echo(DEST),
            [
                Raw(b"not ip"),
                IP(bytes(IP(dst=DEST, proto=1) / Raw(probe_packets.icmp_echo(_probe(1), 4)))),
                IP(dst=DEST) / UDP(),
            ],
        ),
    ):
        attempt = _attempt(1, 1.0, stimulus=probe)
        index = probe_packets.RequestIndex(attempt.result, packets)
        found = index.requests(attempt.result)
        assert found == probe_packets.request_packets(attempt.result, packets)
        assert len(found) == 1, probe.kind


def test_correlate_with_nat_follows_a_rewritten_destination() -> None:
    attempts = [_attempt(1, 1.0, source_port=40001), _attempt(2, 1.1, source_port=40002)]
    rewritten = [
        IP(src="10.9.9.1", dst="192.0.2.9")
        / UDP(sport=40000 + seq, dport=5353)
        / Raw(probe_packets.marker(_probe(seq)))
        for seq in (1, 2)
    ]
    strict = correlate(_log(*attempts), rewritten, capture=_capture())
    assert strict.counts() == {"sent_not_seen": 2}
    followed = correlate(_log(*attempts), rewritten, capture=_capture(), nat=True)
    assert followed.counts() == {"on_wire": 2}


@pytest.mark.asyncio
async def test_a_stream_that_cannot_find_its_interpreter_does_not_start(
    local_sandbox: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from nse.core import paths
    from nse.streams import StimulusStream, StreamStartError

    paths.clear_cache()
    monkeypatch.setattr(paths, "TRUSTED_DIRS", (str(tmp_path),))
    try:
        stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.05, count=1)
        with pytest.raises(StreamStartError, match="'python3' was not found"):
            await stream.start(local_sandbox, python="python3")
    finally:
        paths.clear_cache()


# --------------------------------------------------------------------------- orphans


def _cut_log(*attempts: StreamAttempt, complete: bool = True) -> StreamLog:
    return _log(*attempts, complete=complete).model_copy(
        update={"ended": None, "cut": "the stream's machine is gone: judged up to seq 3"}
    )


def test_a_packet_of_an_attempt_the_log_lacks_is_reported_on_the_wire() -> None:
    log = _cut_log(*_even(3))
    reply = (
        IP(src=DEST, dst="10.9.9.1")
        / UDP(sport=PORT, dport=40000)
        / Raw(probe_packets.marker(_probe(6)))
    )
    joined = correlate(log, [_packet(1), _packet(5), reply], capture=_capture())
    assert [f.seq for f in joined.fates] == [1, 2, 3, 5]  # the reply to seq 6 is no request
    orphan = joined.fates[-1]
    assert (orphan.status, orphan.attempt, orphan.on_wire, orphan.received) == (
        "on_wire",
        None,
        True,
        UNKNOWN,
    )
    assert orphan.orphan
    assert not orphan.conclusive
    assert joined.orphans == [orphan]
    assert joined.conclusive, joined.describe()  # the log was judged up to its cut
    assert joined.cut == log.cut


def test_a_hole_in_the_log_seen_on_the_wire_is_an_orphan() -> None:
    log = _log(_attempt(1, 1.0), _attempt(3, 1.2), complete=False, problems=("hole",))
    joined = correlate(log, [_packet(2)], capture=_capture())
    assert [f.status for f in joined.fates] == ["sent_not_seen", "on_wire", "sent_not_seen"]
    assert joined.orphans[0].seq == 2


def test_an_orphan_of_a_complete_log_is_a_contradiction() -> None:
    joined = correlate(_log(*_even(3)), [_packet(4)], capture=_capture())
    assert not joined.conclusive
    assert joined.contradictions == (
        "seq 4: the capture saw it, but the stream's complete log has no such attempt",
    )


def test_an_orphan_past_seq_15_keeps_its_own_seq() -> None:
    """#61: the sequence number in a probe ID is hexadecimal."""
    log = _log(*(_attempt(seq, 100.0 + 0.1 * seq) for seq in range(1, 21) if seq != 16))
    joined = correlate(log, [_packet(16)], capture=_capture())
    assert joined.contradictions == (
        "seq 16: the capture saw it, but the stream's complete log has no such attempt",
    )


def test_an_orphan_only_the_receiver_logged() -> None:
    receipts = ReceiptLog(receipts=(_receipt(1, _probe(5)),), complete=True)
    blind = correlate(_cut_log(*_even(3)), [], receipts, capture=_capture())
    orphan = blind.orphans[0]
    assert (orphan.seq, orphan.status, orphan.on_wire, orphan.received) == (
        5,
        "received",
        False,
        True,
    )
    assert blind.contradictions == (
        "seq 5: the receiver logged it but the capture did not see it: "
        "the capture is blind to this path",
    )
    unknown = correlate(_cut_log(*_even(3)), None, receipts)
    assert unknown.orphans[0].on_wire is UNKNOWN
    assert unknown.contradictions == ()
    complete = correlate(_log(*_even(3)), None, receipts)
    assert "the receiver logged it, but the stream's complete log" in complete.contradictions[0]


def test_with_no_attempt_logged_a_packet_carrying_the_id_counts_either_way() -> None:
    reply = (
        IP(src=DEST, dst="10.9.9.1")
        / UDP(sport=PORT, dport=40000)
        / Raw(probe_packets.marker(_probe(1)))
    )
    other = _packet(2).copy()
    other[Raw].load = probe_packets.marker("f" * 24)
    joined = correlate(_cut_log(), [reply, other], capture=_capture())
    assert [(f.seq, f.status) for f in joined.fates] == [(1, "on_wire")]
    assert any("whichever way they travelled" in p for p in joined.problems)
    assert any("nothing was tested" in p for p in joined.problems)
    quiet = correlate(_cut_log(), [other], capture=_capture())
    assert not any("whichever way" in p for p in quiet.problems)


def test_an_interval_that_may_hold_an_orphan_is_inconclusive() -> None:
    joined = correlate(_cut_log(*_even(3)), [_packet(5)], capture=_capture())  # starts 100.1-100.3
    after = joined.between(100.25, 101.0)
    assert [f.seq for f in after.fates] == [3, 5]
    assert any("seq 5 was seen with no logged attempt" in p for p in after.problems)
    assert not after.conclusive
    before = joined.between(100.0, 100.25)
    assert [f.seq for f in before.fates] == [1, 2]
    assert before.problems == ()


def test_stream_probe_ids_are_found_by_prefix_and_anywhere() -> None:
    class Unbuildable:
        def __bytes__(self) -> bytes:
            raise ValueError("no")

    packets = [_packet(1), _packet(2), Unbuildable()]
    index = probe_packets.RequestIndex(_even(1)[0].result, packets[:2])
    assert index.probe_ids(PREFIX) == [_probe(1), _probe(2)]
    assert index.probe_ids("f" * 16) == []
    found = probe_packets.probe_ids_anywhere(packets)
    assert sorted(found) == [_probe(1), _probe(2)]


# --------------------------------------------------------------------------- reused ports


def test_a_packet_carrying_another_probe_id_never_matches_by_port() -> None:
    """An earlier stream in the same capture reused the ephemeral port: no false on_wire."""
    attempt = _attempt(1, 100.0, source_port=40000)
    earlier = IP(dst=DEST) / UDP(sport=40000, dport=PORT) / Raw(probe_packets.marker("f" * 24))
    joined = correlate(_log(attempt), [earlier], capture=_capture())
    assert joined.fates[0].status == "sent_not_seen", joined.describe()
    assert stimuli.requests_in(attempt.result, [earlier]) == []
    # A packet with no probe ID (a bare SYN, say) still matches by its port.
    bare = IP(dst=DEST) / UDP(sport=40000, dport=PORT)
    assert stimuli.requests_in(attempt.result, [bare]) == [bare]
    assert correlate(_log(attempt), [bare], capture=_capture()).fates[0].status == "on_wire"


def test_a_reply_carrying_another_probe_id_never_matches_by_port() -> None:
    attempt = _attempt(1, 100.0, source_port=40000)
    reply = IP(src=DEST, dst="10.9.9.1") / UDP(sport=PORT, dport=40000)
    other = reply / Raw(probe_packets.marker("f" * 24))
    assert stimuli.replies_in(attempt.result, [other]) == []
    assert stimuli.replies_in(attempt.result, [reply]) == [reply]


# --------------------------------------------------------------------------- absences not shown


def _lost(**capture: Any) -> Any:
    """Two sent attempts of which the packets show one."""
    return correlate(_log(*_even(2)), [_packet(1)], capture=_capture(**capture))


def test_a_sampled_file_capture_shows_no_absence() -> None:
    assert _lost(output_mode="file").conclusive  # the control: the list is all there was
    for limit in ("max_stored_packets", "max_stored_bytes"):
        joined = _lost(output_mode="file", limits_reached=[limit], packets_observed=2)
        assert not joined.conclusive
        assert "are a sample" in " ".join(joined.problems)


def test_a_frame_that_cannot_be_read_shows_no_absence() -> None:
    joined = correlate(_log(*_even(2)), [_packet(1), b"\x00" * 9], capture=_capture())
    assert not joined.conclusive
    assert "1 captured frame(s) could not be read" in joined.problems


def test_only_a_keep_that_loses_no_attempt_shows_an_absence() -> None:
    stream = StimulusStream(stimuli.udp(DEST, PORT), period=1)
    other = StimulusStream(stimuli.udp("10.9.9.8", PORT), period=1)
    for keep_filter, conclusive in [
        (None, True),
        (stream.keep_filter().nse_name, True),
        (stream.keep_filter(nat=True).nse_name, True),
        (other.keep_filter().nse_name, False),
        ("caller", False),
    ]:
        joined = _lost(keep_filter=keep_filter)
        assert joined.conclusive is conclusive, keep_filter
        assert any("keep_filter()" in p for p in joined.problems) is not conclusive
    packets = [_packet(1)]
    log, narrow = _log(*_even(2)), stream.keep_filter().nse_name
    joined = correlate(log, packets, capture=_capture(keep_filter=narrow), nat=True)
    assert not joined.conclusive  # it dropped what a NAT sent elsewhere


def test_the_streams_own_keep_recognises_every_probe_form() -> None:
    probe = _probe(1)
    dns = stimuli.dns_query(DEST)
    assert b"nse-probe:" not in bytes.fromhex(dns.plan(probe)["payload"])  # what a marker misses
    for stimulus, frame in [
        (dns, UDP(sport=1, dport=53) / Raw(bytes.fromhex(dns.plan(probe)["payload"]))),
        (stimuli.stun_binding(DEST, 3478), UDP(sport=1, dport=3478) / Raw(b"\x00\x01")),
        (stimuli.tcp_connect(DEST, 80), TCP(sport=1, dport=80, flags="S")),
        (stimuli.icmp_echo(DEST), ICMP() / Raw(b"x")),
    ]:
        stream = StimulusStream(stimulus, period=1)
        keep, wide = stream.keep_filter(), stream.keep_filter(nat=True)
        there, elsewhere = IP(dst=DEST) / frame, IP(dst="10.9.9.8") / frame
        assert keep(there)
        assert wide(there)
        assert not keep(elsewhere)
        assert wide(elsewhere)
        assert keep(b"\x00" * 9)  # it cannot say what an unreadable frame is
        other = TCP() if stimulus.transport != "tcp" else UDP()
        assert not wide(IP(dst=DEST) / other)


def test_bare_syns_missing_from_the_log_cannot_be_found_in_the_capture() -> None:
    for stimulus, blind in (
        (stimuli.tcp_connect(DEST, PORT), True),
        (stimuli.udp(DEST, PORT), False),
    ):
        attempts = [
            _attempt(seq, 100.0 + seq / 10, stimulus=stimulus, source_port=40000 + seq)
            for seq in (1, 3)
        ]
        joined = correlate(_log(*attempts), [], capture=_capture())
        assert any("carries no probe ID" in p for p in joined.problems) is blind


def test_an_attempt_with_another_probe_id_is_refused() -> None:
    stream = StimulusStream(stimuli.udp(DEST, PORT), period=0.1)
    good, forged = (
        StreamLog.parse(START + _line(1, probe_id=probe), PREFIX, final=False, stream=stream)
        for probe in (_probe(1), _probe(2))
    )
    assert [a.seq for a in good.attempts] == [1]
    assert forged.attempts == ()
    assert any("is not attempt 1's" in p for p in forged.problems)


# --------------------------------------------------------------------------- what the log leaves out


def _tcp(seq: int, started: float, port: int | None, **kw: Any) -> StreamAttempt:
    stimulus = kw.pop("stimulus", None) or stimuli.tcp_connect(DEST, PORT)
    return _attempt(seq, started, "no_reply", "connect", stimulus, port)


def _syn(port: int) -> Any:
    return IP(src="10.9.9.1", dst=DEST) / TCP(sport=port, dport=PORT, flags="S")


@pytest.mark.parametrize("missing_from", ["start", "end"])
def test_attempts_that_could_not_run_at_an_edge_are_a_gap(missing_from: str) -> None:
    ran = _even(5)
    idle = [_attempt(s, 100.0 + 0.1 * s, "could_not_run", "socket") for s in range(6, 12)]
    if missing_from == "start":
        idle = [_attempt(s, 100.0 + 0.1 * s, "could_not_run", "socket") for s in range(1, 7)]
        ran = [_attempt(s, 100.0 + 0.1 * s) for s in range(7, 12)]
    log = _log(*sorted([*ran, *idle], key=lambda a: a.seq))
    joined = correlate(log, [_packet(a.seq) for a in ran], capture=_capture())
    assert not joined.conclusive
    [gap] = joined.gaps
    assert (gap.after_seq is None) == (missing_from == "start")
    assert (gap.before_seq is None) == (missing_from == "end")
    assert correlate(_log(*_even(5)), [], capture=_capture()).conclusive


def test_a_tcp_attempt_without_a_source_port_is_unknown_on_the_wire() -> None:
    log = _log(_tcp(1, 100.0, 41000), _tcp(2, 100.1, None))
    joined = correlate(log, [], capture=_capture())
    assert [f.on_wire for f in joined.fates] == [False, UNKNOWN]
    assert not joined.conclusive
    assert "report no source port" in " ".join(joined.problems)


@pytest.mark.parametrize("kind", ["tcp_connect", "tcp_round_trip"])
def test_a_cut_tcp_stream_answers_for_the_syns_it_does_not_name(kind: str) -> None:
    stimulus = getattr(stimuli, kind)(DEST, PORT)
    attempts = [_tcp(s, 100.0 + 0.1 * s, 41000 + s, stimulus=stimulus) for s in (1, 2, 3)]
    cut = _log(*attempts).model_copy(update={"cut": "the machine is gone", "ended": None})
    assert correlate(cut, [_syn(41001)], capture=_capture()).conclusive
    later = correlate(cut, [_syn(41001), _syn(41004)], capture=_capture())
    assert not later.conclusive
    assert "1 SYN(s) in the capture match no logged attempt" in " ".join(later.problems)


def _with_a_hole(*ports: int) -> StreamLog:
    """Attempts 1, 3, 4... from *ports*, cut by the machine's end; 2 was in flight."""
    seqs = [1, *range(3, len(ports) + 2)]
    attempts = [_tcp(s, 100.0 + 0.1 * s, port) for s, port in zip(seqs, ports, strict=True)]
    return _log(*attempts).model_copy(update={"cut": "the machine is gone", "ended": None})


def test_a_hole_in_a_cut_tcp_log_is_no_doubt_when_no_syn_can_be_its() -> None:
    log = _with_a_hole(41001, 41003)
    joined = correlate(log, [], capture=_capture())
    assert joined.conclusive, joined.describe()
    assert joined.counts() == {"sent_not_seen": 2, "not_sent": 1}
    assert not joined.with_status("on_wire", "received")
    other = _syn(41002)
    other[IP].dst = "192.0.2.99"  # to somewhere else
    assert correlate(log, [other], capture=_capture()).conclusive


def test_holes_in_a_row_are_a_gap_unless_the_limit_allows_for_them() -> None:
    log = _with_a_hole(41001, 41003)
    late = log.attempts[1].model_copy(update={"seq": 6, "started_monotonic": 101.0})
    log = log.model_copy(update={"attempts": (log.attempts[0], late)})
    assert correlate(log, [], capture=_capture()).gaps
    assert correlate(log, [], capture=_capture(), max_gap_periods=10).conclusive


@pytest.mark.parametrize("ports", [(41001, 41003), (41001, 41003, 41004)])
def test_a_hole_with_a_syn_nobody_logged_never_passes(ports: tuple[int, ...]) -> None:
    joined = correlate(_with_a_hole(*ports), [_syn(41002)], capture=_capture())
    assert not joined.conclusive
    assert "1 SYN(s) in the capture match no logged attempt" in " ".join(joined.problems)
    assert UNKNOWN in [fate.on_wire for fate in joined.fates]


def test_a_hole_stays_a_doubt_when_the_capture_cannot_vouch() -> None:
    log = _with_a_hole(41001, 41003)
    assert not correlate(log, [], capture=_capture(errors=["backend crashed"])).conclusive
    assert not correlate(log, [], capture=None).conclusive
    seen = [_syn(41001), _syn(41003)]  # every logged attempt is found: the hole alone is open
    assert correlate(log, seen, capture=_capture()).conclusive
    cut_short = bytes(Ether() / _syn(41002))[:36]
    assert not correlate(log, [*seen, cut_short], capture=_capture()).conclusive
    later = bytes(Ether() / IP(src="10.9.9.1", dst=DEST, frag=9, proto=6) / Raw(b"x" * 64))
    assert not correlate(log, [*seen, later], capture=_capture()).conclusive


def test_a_hole_stays_a_doubt_when_a_source_port_was_used_twice() -> None:
    joined = correlate(_with_a_hole(41001, 41003, 41001), [], capture=_capture())
    assert not joined.conclusive
    assert "a source port was used more than once" in " ".join(joined.problems)


@pytest.mark.parametrize("hole", [True, False])
def test_a_second_connection_from_a_logged_port_is_not_explained(hole: bool) -> None:
    """The missing attempt, or one after the last logged, may have had that port again."""
    log = _with_a_hole(41001, 41003)
    if not hole:
        attempts = [_tcp(s, 100.0 + 0.1 * s, 41000 + s) for s in (1, 2)]
        log = log.model_copy(update={"attempts": tuple(attempts)})
    first, again, second = _syn(41001), _syn(41001), _syn(41001)
    first[TCP].seq = again[TCP].seq = 1000  # a retransmission
    second[TCP].seq = 2000
    assert correlate(log, [first, again], capture=_capture()).conclusive
    joined = correlate(log, [first, again, second], capture=_capture())
    assert not joined.conclusive
    assert "1 connection(s) more than were logged" in " ".join(joined.problems)


def test_a_second_connection_to_another_destination_counts_only_behind_a_nat() -> None:
    log = _with_a_hole(41001, 41003)
    here, elsewhere = _syn(41001), _syn(41001)
    here[TCP].seq, elsewhere[TCP].seq, elsewhere[IP].dst = 1000, 2000, "192.0.2.99"
    assert correlate(log, [here, elsewhere], capture=_capture()).conclusive
    joined = correlate(log, [here, elsewhere], capture=_capture(), nat=True)
    assert "1 connection(s) more than were logged" in " ".join(joined.problems)


def test_a_connection_that_matches_no_attempt_leaves_receipts_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from nse import streams

    def connection(port: int, at: float) -> Receipt:
        return _receipt(1, None, port).model_copy(
            update={"transport": "tcp", "kind": "connection", "monotonic": at}
        )

    log = _log(_tcp(1, 100.0, 41000), _tcp(2, 100.1, 41001))
    stray = ReceiptLog(receipts=(connection(61000, 100.05),), complete=True)
    joined = correlate(log, [], stray, capture=_capture())
    assert [f.received for f in joined.fates] == [UNKNOWN, UNKNOWN]
    assert "match no attempt" in " ".join(joined.problems)
    # On this host the clocks compare: a connection of long before is another test's.
    monkeypatch.setattr(streams, "_own_boot_id", lambda: "here")
    local = log.model_copy(update={"boot_id": "here"})
    before = ReceiptLog(receipts=(connection(61000, 50.0),), complete=True)
    assert [f.received for f in correlate(local, [], before, capture=_capture()).fates] == [
        False,
        False,
    ]
    after = ReceiptLog(receipts=(connection(61000, 150.0),), complete=True)
    assert correlate(local, [], after, capture=_capture()).conclusive


def test_blank_lines_do_not_raise_what_a_log_may_claim() -> None:
    from nse.models.stream import _MAX_LOST

    claimed = _MAX_LOST + 1000
    log = _running(b"")._parse(
        START + _line(claimed) + b"\n" * 100_000, final=True, result=_result()
    )
    assert log.attempts == ()
    assert "beyond what this log" in " ".join(log.problems)


def test_attempts_sharing_a_source_port_make_the_log_incomplete() -> None:
    def line(seq: int, port: int) -> bytes:
        return _line(seq, source=["10.9.9.1", port])

    end = b'{"event": "end", "attempts": 2, "reason": "count"}\n'
    stream = StimulusStream(stimuli.tcp_connect(DEST, PORT), period=0.1)
    for ports, complete in (((41000, 41001), True), ((41000, 41000), False)):
        output = START + line(1, ports[0]) + line(2, ports[1]) + end
        log = StreamLog.parse(output, PREFIX, final=True, stream=stream)
        assert log.complete is complete, log.problems


@pytest.mark.asyncio
async def test_a_stream_somebody_else_stopped_is_incomplete(local_sandbox: Any) -> None:
    import os
    import signal

    with _udp_sink() as sink:
        stream = StimulusStream(stimuli.udp("127.0.0.1", sink.getsockname()[1]), period=0.01)
        for finish in ("stop", "wait"):
            running = await stream.start(local_sandbox)
            await asyncio.sleep(0.1)
            os.kill(running.process.pid, signal.SIGTERM)
            for _ in range(200):
                if running.log().ended is not None:
                    break
                await asyncio.sleep(0.01)
            log = await getattr(running, finish)()
            assert log.ended == "stopped"
            assert not log.complete
            assert "another process signalled it" in " ".join(log.problems)


def test_an_answered_attempt_the_capture_missed_is_a_contradiction() -> None:
    answered = _log(*_even(3, "answered"))
    blind = correlate(answered, [], capture=_capture())
    assert not blind.conclusive
    assert "the capture is blind to this path" in " ".join(blind.contradictions)
    seen = correlate(answered, [_packet(seq) for seq in (1, 2, 3)], capture=_capture())
    assert seen.conclusive, seen.describe()


def test_syns_a_complete_log_does_not_name_leave_its_attempts_unknown() -> None:
    """The log says which ports it used; a NAT, or a false log, makes that wrong."""
    log = _log(*(_tcp(seq, 100.0 + 0.1 * seq, 41000 + seq) for seq in (1, 2, 3)))
    assert correlate(log, [], capture=_capture()).conclusive  # the control: no SYN at all
    joined = correlate(log, [_syn(61000)], capture=_capture())
    assert not joined.conclusive
    assert {fate.on_wire for fate in joined.fates} == {UNKNOWN}
    assert "1 SYN(s) in the capture match no logged attempt" in " ".join(joined.problems)
    # Every attempt was found: another program's SYN hides none of them.
    found = [_syn(41000 + seq) for seq in (1, 2, 3)]
    assert correlate(log, [*found, _syn(61000)], capture=_capture()).conclusive


# --------------------------------------------------------------------------- absences not shown


def _absent(joined: Any, seq: int) -> bool:
    return any(f.seq == seq and f.on_wire is False for f in joined.fates)


def test_a_later_fragment_or_a_cut_frame_makes_absences_unknown() -> None:
    log = _log(*_even(2))
    assert _absent(correlate(log, [_packet(1)], capture=_capture()), 2)
    later = IP(bytes(IP(dst=DEST, id=7, frag=2, proto=17) / Raw(b"tail")))
    cut = IP(bytes(_packet(2))[:40])
    for hiding in (later, cut):
        joined = correlate(log, [_packet(1), hiding], capture=_capture())
        assert not joined.conclusive
        assert not _absent(joined, 2)
        assert any("later fragments or were cut" in p for p in joined.problems)


def test_an_attempt_on_its_way_elsewhere_is_not_absent() -> None:
    log = _log(*_even(2))
    rewritten = _packet(2, dest="192.0.2.7")
    joined = correlate(log, [_packet(1), rewritten], capture=_capture())
    assert not _absent(joined, 2)
    assert any("pass nat=True" in p for p in joined.problems)
    assert correlate(log, [_packet(1), rewritten], capture=_capture(), nat=True).conclusive


def test_attempts_outside_a_live_captures_time_are_not_absent() -> None:
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    attempts = [
        a.model_copy(update={"result": a.result.model_copy(update={"sent_at": at})})
        for a, at in zip(_even(2), (100.0, 300.0), strict=True)
    ]
    log = _log(*attempts).model_copy(update={"boot_id": boot})
    during = _capture(started_at=50.0, stop_requested_at=400.0)
    assert _absent(correlate(log, [_packet(1)], capture=during), 2)
    before = _capture(started_at=50.0, stop_requested_at=200.0)
    joined = correlate(log, [_packet(1)], capture=before)
    assert not _absent(joined, 2)
    assert any("after it was stopped" in p for p in joined.problems)


def test_a_receipt_that_joins_two_attempts_counts_for_both() -> None:
    receipt = _receipt(1, _probe(1)).model_copy(update={"probe_ids": (_probe(1), _probe(2))})
    receipts = ReceiptLog(receipts=(receipt,), complete=True)
    joined = correlate(
        _log(*_even(2)), [_packet(1), _packet(2)], receipts=receipts, capture=_capture()
    )
    assert [f.received for f in joined.fates] == [True, True]


# --------------------------------------------------------------------------- logs, bounded


def _parsed(stdout: bytes) -> StreamLog:
    return _running(b"")._parse(stdout, final=True, result=_result())


@pytest.mark.parametrize(
    "line",
    [
        _line(2, started_monotonic=float("nan")),
        _line(2, started_boottime=float("inf")),
        _line(2, sent_monotonic=float("nan")),
    ],
)
def test_an_attempt_with_no_time_makes_the_log_incomplete(line: bytes) -> None:
    log = _parsed(START + _line(1) + line + b'{"event": "end", "attempts": 2}\n')
    assert not log.complete


@pytest.mark.parametrize(
    "end", [b'{"event": "end"}\n', b'{"event": "end", "attempts": 1, "reason": "count"}\n']
)
def test_an_end_that_counts_fewer_attempts_than_logged_is_refused(end: bytes) -> None:
    log = _parsed(START + _line(1) + _line(2) + end)
    assert not log.complete
    assert any(p.startswith("the end:") for p in log.problems)


def test_unreadable_lines_are_quoted_up_to_a_number() -> None:
    log = _parsed(START + _line(1) + b"junk\n" * 5000)
    assert len(log.problems) < 20
    assert any("4990 more unreadable" in p for p in log.problems)


def test_a_stream_told_to_stop_by_another_process_is_not_complete() -> None:
    """Its end comes after the attempts in flight: when it was told says who told it."""

    async def stopped(at: float) -> StreamLog:
        end = json.dumps(
            {"event": "end", "attempts": 1, "reason": "stopped", "stopped_monotonic": at}
        )
        running = _running(START + _line(1))
        full = START + _line(1) + end.encode() + b"\n"

        async def terminate(grace: float) -> ProcessResult:
            running.process.stdout = full  # type: ignore[attr-defined]
            return _result().model_copy(update={"stdout": full})

        running.process.terminate = terminate  # type: ignore[method-assign, assignment]
        return await running.stop()

    assert asyncio.run(stopped(time.monotonic() + 60)).complete
    assert not asyncio.run(stopped(time.monotonic() - 60)).complete


# --------------------------------------------------------------------------- what a verdict rests on


def _clock_map() -> Any:
    """Monotonic, boot and capture time run together, from 100 to 110."""
    from nse import ClockMap
    from nse.models.capture_report import BeaconSighting, SenderClock

    return ClockMap.from_beacons(
        BeaconSighting(
            label="edge",
            token=token * 32,
            seen_at=at,
            index=0,
            clock=SenderClock(
                boot_id="boot",
                monotonic_before=at,
                boottime_before=at,
                monotonic_after=at,
                boottime_after=at,
            ),
        )
        for token, at in (("a", 100.0), ("b", 110.0))
    )


def _on_boot(*attempts: StreamAttempt) -> StreamLog:
    placed = [a.model_copy(update={"started_boottime": a.started_monotonic}) for a in attempts]
    return _log(*placed).model_copy(update={"boot_id": "boot"})


@pytest.mark.parametrize("missing_from", ["start", "end"])
def test_attempts_that_could_not_run_at_an_edge_are_a_gap_on_the_capture_clock(
    missing_from: str,
) -> None:
    idle, ran = (range(1, 7), range(7, 12)) if missing_from == "start" else (range(6, 12), range(1, 6))  # fmt: skip
    attempts = [_attempt(s, 101.0 + 0.1 * s, "could_not_run", "socket") for s in idle]
    attempts += [_attempt(s, 101.0 + 0.1 * s) for s in ran]
    log = _on_boot(*sorted(attempts, key=lambda a: a.seq))
    joined = correlate(log, [_packet(s) for s in ran], capture=_capture(), clock=_clock_map())
    [gap] = joined.gaps
    assert (gap.after_seq is None) == (missing_from == "start")
    assert (gap.before_seq is None) == (missing_from == "end")
    assert not joined.conclusive


def test_a_syn_from_before_the_beacon_is_not_the_attempts() -> None:
    """The port was another's then: a bare SYN has nothing else to be known by."""
    log = _on_boot(_tcp(1, 101.0, 41001))
    early, own = _syn(41001), _syn(41001)
    early.time, own.time = 50.0, 101.0
    facts = [
        correlate(log, [syn], capture=_capture(), clock=_clock_map()).fates[0].on_wire
        for syn in (early, own)
    ]
    assert facts[0] is not True
    assert facts[1] is True


def test_a_later_fragment_of_any_attempt_makes_absences_unknown() -> None:
    """It shows the ID of attempt 2, and attempt 1 is the one the search starts from."""
    marker = probe_packets.marker(_probe(2))
    later = IP(bytes(IP(dst=DEST, id=7, frag=2, proto=17) / Raw(marker)))
    joined = correlate(_log(*_even(2)), [_packet(1), later], capture=_capture())
    assert not _absent(joined, 2)
    assert not joined.conclusive


def test_a_syn_a_nat_sent_elsewhere_hides_whose_it_is() -> None:
    log = _log(*(_tcp(seq, 100.0 + 0.1 * seq, 41000 + seq) for seq in (1, 2)))
    rewritten = IP(src="203.0.113.5", dst="192.0.2.7") / TCP(sport=61000, dport=81, flags="S")
    joined = correlate(log, [rewritten], capture=_capture(), nat=True)
    assert "1 SYN(s) in the capture match no logged attempt" in " ".join(joined.problems)
    assert not joined.conclusive


def test_a_receipt_without_an_id_does_not_end_the_reading_of_the_others() -> None:
    receipts = ReceiptLog(
        receipts=(_receipt(1, None, 50000), _receipt(2, _probe(1))), complete=True
    )
    joined = correlate(_log(*_even(1)), [_packet(1)], receipts, capture=_capture())
    assert joined.fates[0].received is True


def test_connections_that_match_no_attempt_are_bounded_only_by_this_hosts_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from nse import streams

    monkeypatch.setattr(streams, "_own_boot_id", lambda: "here")
    log = _log(_tcp(1, 100.0, 41000), _tcp(2, 100.1, 41001))

    def facts(boot: str, at: float, port: int = PORT, nat: bool = False) -> set[Any]:
        receipt = _receipt(1, None, 61000).model_copy(
            update={
                "transport": "tcp",
                "kind": "connection",
                "monotonic": at,
                "destination": Endpoint(address=DEST, port=port),
            }
        )
        joined = correlate(
            log.model_copy(update={"boot_id": boot}),
            [],
            ReceiptLog(receipts=(receipt,), complete=True),
            capture=_capture(),
            nat=nat,
        )
        return {fate.received for fate in joined.fates}

    assert facts("here", 5.0) == {False}
    assert facts("elsewhere", 5.0) == {UNKNOWN}  # another machine's clock bounds nothing
    for at in (100.05, 100.5):  # between the attempts, and just after the last
        assert facts("here", at) == {UNKNOWN}
    assert facts("here", 100.05, port=81) == {False}
    assert facts("here", 100.05, port=81, nat=True) == {UNKNOWN}


@pytest.mark.asyncio
@pytest.mark.parametrize("finish", ["stop", "wait"])
async def test_a_stream_that_exited_with_an_error_is_incomplete(finish: str) -> None:
    end = b'{"event": "end", "attempts": 1, "reason": "count"}\n'

    class Ended(FakeProcess):
        async def terminate(self, grace: float) -> ProcessResult:
            return _result(returncode=self.status)

        async def wait(self, timeout: float | None) -> ProcessResult:
            return _result(returncode=self.status)

    for status, complete in ((0, True), (3, False)):
        process = Ended(START + _line(1) + end)
        process.status = status  # type: ignore[attr-defined]
        stream = StimulusStream(stimuli.udp(DEST, PORT), period=0.1)
        log = await getattr(RunningStream(stream, process, PREFIX), finish)()  # type: ignore[arg-type]
        assert log.complete is complete, log.problems


@pytest.mark.asyncio
async def test_a_stream_runs_as_the_identity_asked_for() -> None:
    from nse import ProcessIdentity

    asked: dict[str, Any] = {}

    class Process:
        async def wait_for_output(self, *args: Any, **kwargs: Any) -> None:
            return None

    class Sandbox:
        async def start_process(self, argv: list[str], **kwargs: Any) -> Process:
            asked.update(kwargs)
            return Process()

    identity = ProcessIdentity(uid=1234, gid=1234)
    await StimulusStream(stimuli.udp(DEST, PORT), period=1).start(Sandbox(), identity=identity)
    assert asked["identity"] is identity


@pytest.mark.parametrize("missing_from", ["start", "end"])
def test_one_attempt_that_could_not_run_long_before_or_after_is_a_gap(missing_from: str) -> None:
    first, last = ("could_not_run", "sent") if missing_from == "start" else ("sent", "could_not_run")  # fmt: skip
    log = _log(_attempt(1, 100.0, first), _attempt(2, 105.0, last))
    ran = 2 if missing_from == "start" else 1
    joined = correlate(log, [_packet(ran)], capture=_capture())
    [gap] = joined.gaps
    assert (gap.start, gap.end) == (100.0, 105.0)


def test_a_boottime_that_does_not_advance_hides_no_gap() -> None:
    attempts = [
        _attempt(seq, at).model_copy(update={"started_boottime": 500.0})
        for seq, at in ((1, 100.0), (2, 105.0))
    ]
    joined = correlate(_log(*attempts), [_packet(1), _packet(2)], capture=_capture())
    [gap] = joined.gaps
    assert gap.seconds == 5.0


def test_a_parsed_log_says_who_sent_each_attempt() -> None:
    identity = EffectiveIdentity.from_status(STATUS)
    stream = StimulusStream(stimuli.udp(DEST, PORT), period=0.1)
    log = StreamLog.parse(START + _line(1), PREFIX, final=False, stream=stream, identity=identity)
    assert log.attempts[0].result.identity == identity


# --------------------------------------------------------------------------- answered locally


def _connected(count: int = 3) -> list[StreamAttempt]:
    probe = stimuli.tcp_connect(DEST, PORT)
    return [
        _attempt(seq, 100.0 + 0.1 * seq, "answered", stimulus=probe, source_port=41000 + seq)
        for seq in range(1, count + 1)
    ]


def _attempt_syn(seq: int, dest: str = DEST) -> Any:
    return IP(src="10.9.9.1", dst=dest) / TCP(sport=41000 + seq, dport=PORT, flags="S")


def test_a_declared_local_proxy_may_answer_without_a_packet_on_the_wire() -> None:
    log = _log(*_connected())
    assert not correlate(log, [], capture=_capture()).conclusive  # the default stays
    joined = correlate(log, [], capture=_capture(), answered_locally=True)
    assert joined.conclusive, joined.describe()
    assert [fate.on_wire for fate in joined.fates] == [False] * 3
    assert joined.answered_locally
    assert "declared as answered by this machine" in joined.describe()
    assert joined.between(100.1, 100.3).answered_locally
    assert "declared" not in correlate(log, [], capture=_capture()).describe()


def test_a_declared_stream_still_reports_what_leaves() -> None:
    log = _log(*_connected())
    joined = correlate(log, [_attempt_syn(2)], capture=_capture(), answered_locally=True)
    assert [fate.on_wire for fate in joined.fates] == [False, True, False]
    elsewhere = correlate(
        log, [_attempt_syn(2, "192.0.2.1")], capture=_capture(), answered_locally=True
    )
    assert not elsewhere.conclusive


def test_a_declaration_does_not_excuse_the_instruments() -> None:
    log = _log(*_connected())
    for capture in (None, _capture(kernel_drops=1)):
        joined = correlate(log, [], capture=capture, answered_locally=True)
        assert not joined.conclusive
        assert all(fate.on_wire is UNKNOWN for fate in joined.fates)
    receipts = ReceiptLog(
        receipts=(_receipt(1, _probe(1)).model_copy(update={"transport": "tcp"}),), complete=True
    )
    blind = correlate(log, [], receipts, capture=_capture(), answered_locally=True)
    assert "the receiver logged it" in " ".join(blind.contradictions)


def test_a_link_that_was_not_captured_leaves_a_declared_absence_unknown() -> None:
    log = _log(*_connected())
    capture = _capture(uncaptured=["nic1"])
    joined = correlate(log, [], capture=capture, answered_locally=True)
    assert all(fate.on_wire is UNKNOWN for fate in joined.fates)
    assert "nic1" in " ".join(joined.problems)
    udp = correlate(_log(*_even(2)), [], capture=capture)  # says only what this link carried
    assert udp.conclusive, udp.describe()


def test_only_tcp_can_be_declared_answered_locally() -> None:
    with pytest.raises(ValueError, match="TCP"):
        correlate(_log(*_even(2)), [], capture=_capture(), answered_locally=True)


# --------------------------------------------------------------------------- one keep for several


_MAC = "52:54:00:aa:bb:cc"


def _pcap_of(path: Path, *frames: Any) -> Path:
    from nse.formats import pcap

    pcap.write(path, [(1000.0 + i, bytes(frame)) for i, frame in enumerate(frames)])
    return path


def test_one_keep_serves_several_streams(tmp_path: Path) -> None:
    udp = StimulusStream(stimuli.udp(DEST, PORT), period=1)
    tcp = StimulusStream(stimuli.tcp_connect(DEST, PORT), period=1)
    other = StimulusStream(stimuli.udp("10.9.9.8", PORT), period=1)
    path = _pcap_of(
        tmp_path / "x.pcap", Ether() / _packet(1), Ether() / _attempt_syn(1), Ether() / IP() / UDP()
    )
    report, packets = CaptureReport.from_pcap(path, keep=streams.keep_filter([udp, tcp]))
    assert len(packets) == 2
    assert report.keep_filter is not None
    for stimulus, conclusive in [(udp, True), (tcp, True), (other, False)]:
        attempt = _attempt(1, 100.0, stimulus=stimulus.stimulus, source_port=41001)
        joined = correlate(_log(attempt), [], capture=_capture(keep_filter=report.keep_filter))
        assert joined.conclusive is conclusive, joined.describe()
    wide = streams.keep_filter([udp, tcp], nat=True)
    assert correlate(
        _log(*_even(2)), [], capture=_capture(keep_filter=wide.nse_name), nat=True
    ).conclusive
    with pytest.raises(ValueError, match="at least one stream"):
        streams.keep_filter([])


def test_a_keep_for_one_mac_says_so_and_counts_what_others_sent(tmp_path: Path) -> None:
    stream = StimulusStream(stimuli.udp(DEST, PORT), period=1)
    path = _pcap_of(
        tmp_path / "x.pcap",
        Ether(src=_MAC) / _packet(1),
        Ether(src="02:00:00:00:00:01") / _packet(2),  # the stream's, under another address
        Ether(src="02:00:00:00:00:01") / IP(dst="10.9.9.8") / UDP(),  # somebody else's
    )
    for keep in (
        stream.keep_filter(source_mac=_MAC.upper()),
        streams.keep_filter([stream], source_mac=_MAC),
    ):
        report, packets = CaptureReport.from_pcap(path, keep=keep)
        assert [bytes(p)[6:12].hex(":") for p in packets] == [_MAC]
        assert report.keep_refused_other_mac == 1
        assert _MAC in str(report.keep_filter)
        capture = _capture(keep_filter=report.keep_filter, keep_refused_other_mac=1)
        joined = correlate(_log(*_even(2)), packets, capture=capture)
        assert [fate.on_wire for fate in joined.fates] == [True, False]
        assert joined.source_mac == _MAC
        assert f"only frames from {_MAC} were judged" in joined.describe()
        assert "1 more came from another address" in joined.describe()
    assert correlate(_log(*_even(2)), packets, capture=_capture()).source_mac is None
    with pytest.raises(ValueError, match="MAC"):
        stream.keep_filter(source_mac="eth0")


def test_a_frame_whose_mac_cannot_be_read_is_kept() -> None:
    keep = StimulusStream(stimuli.udp(DEST, PORT), period=1).keep_filter(source_mac=_MAC)
    assert keep(_packet(1))  # no Ethernet header
    raw = Frame(bytes(_packet(1)), time=1.0, index=0, link_type=101)
    assert keep(raw)
    assert keep(Ether(src=_MAC) / _packet(1))
    assert not keep(Ether(src="02:00:00:00:00:01") / _packet(1))
    assert keep(b"\x00" * 9)


@pytest.mark.asyncio
async def test_a_stream_does_not_wait_for_the_ports_of_the_one_before(local_sandbox: Any) -> None:
    """Answered connections hold their ports for a minute (TIME_WAIT)."""
    async with await receivers.tcp_echo("127.0.0.1").start(local_sandbox) as echo:
        logs = []
        for count in (100, 5):
            stream = StimulusStream(
                stimuli.tcp_connect("127.0.0.1", echo.port), period=0.005, count=count
            )
            logs.append(await (await stream.start(local_sandbox)).wait(30))
    assert [a.result.outcome for a in logs[1].attempts] == ["answered"] * 5


def test_streams_start_far_from_each_other_unless_told_where() -> None:
    starts = [
        StimulusStream(stimuli.tcp_connect("127.0.0.1", 9), period=0.2).plan("0" * 16)
        for _ in range(8)
    ]
    ports = sorted(plan["source_port"] for plan in starts)
    assert min(b - a for a, b in itertools.pairwise(ports)) > 2000
    told = StimulusStream(stimuli.tcp_connect("127.0.0.1", 9, source_port=5000), period=0.2)
    assert told.plan("0" * 16)["source_port"] == 5000


# --------------------------------------------------------------------------- a power-off


def _powered_off(problems: tuple[str, ...] = ()) -> Any:
    """Heartbeats from 109.0 to 110.0 on boot "boot", and the event at 110.5."""
    from nse import TerminalEvent
    from nse.models.capture_report import BeaconSighting, SenderClock

    def sighting(n: int, label: str, at: float) -> BeaconSighting:
        clock = SenderClock(
            boot_id="boot",
            monotonic_before=at,
            boottime_before=at,
            monotonic_after=at + 0.01,
            boottime_after=at + 0.01,
        )
        return BeaconSighting(
            label=label, token=f"{n:032x}", seen_at=at + 0.005, index=n, clock=clock
        )

    beats = tuple(sighting(n, "heartbeat", 109.0 + 0.2 * n) for n in range(6))
    terminal = TerminalEvent(
        event="SHUTDOWN",
        at=110.5,
        clock_error=0.1,
        heartbeat_interval=0.2,
        max_gap=1.0,
        heartbeats_seen=6,
        last_heartbeat_at=beats[-1].seen_at,
        largest_gap=0.5,
        frames_after=0,
        problems=list(problems),
        heartbeats=beats,
        survive_final_kill=True,
    )
    return _capture().model_copy(
        update={"beacons_seen": [sighting(9, "start", 100.0)], "terminal": terminal}
    )


def _until_power_off(last: Any, *seen: int) -> Any:
    from nse import ClockMap

    log = _on_boot(*(_attempt(s, 109.0 + 0.1 * s) for s in range(1, 10)), *last)
    report = _powered_off()
    packets = [_packet(s) for s in seen]
    return correlate(log, packets, capture=report, clock=ClockMap.from_report(report))


def test_the_attempts_after_the_last_heartbeat_are_unknown_and_the_rest_is_judged() -> None:
    joined = _until_power_off([_attempt(s, 109.0 + 0.1 * s) for s in range(10, 15)])
    assert joined.conclusive, joined.describe()
    assert joined.counts() == {"sent_not_seen": 9, "unknown": 5}
    assert [fate.seq for fate in joined.blind] == [10, 11, 12, 13, 14]  # 10: at the edge
    assert all(fate.on_wire is UNKNOWN and not fate.covers for fate in joined.blind)
    assert not any(fate.conclusive for fate in joined.blind)
    assert joined.window_end == pytest.approx(109.9, abs=0.02)
    assert "5 not judged" in joined.describe()
    placed = {fate.seq: fate.capture_uncertainty for fate in joined.fates}
    assert placed[14] == pytest.approx(2 * placed[1])


def test_without_any_heartbeat_no_absence_is_known() -> None:
    from nse import ClockMap

    report = _powered_off()
    clock = ClockMap.from_report(report)
    terminal = report.terminal.model_copy(update={"last_heartbeat_at": None})
    log = _on_boot(*(_attempt(s, 109.0 + 0.1 * s) for s in range(1, 10)))
    silent = report.model_copy(update={"terminal": terminal})
    joined = correlate(log, [], capture=silent, clock=clock)
    assert joined.counts() == {"unknown": 9}


@pytest.mark.parametrize("kind", ["udp", "tcp"])
def test_a_hole_that_may_be_after_the_last_heartbeat_is_unknown(kind: str) -> None:
    from nse import ClockMap

    def attempt(seq: int) -> StreamAttempt:
        at = 109.0 + 0.1 * seq
        return _tcp(seq, at, 41000 + seq) if kind == "tcp" else _attempt(seq, at)

    report = _powered_off()
    clock = ClockMap.from_report(report)
    for missing, last, blind in ((5, 9, []), (9, 10, [9, 10]), (11, 12, [10, 11, 12])):
        log = _on_boot(*(attempt(s) for s in range(1, last + 1) if s != missing))
        log = log.model_copy(update={"cut": "the machine is gone", "ended": None})
        joined = correlate(log, [], capture=report, clock=clock)
        assert joined.conclusive, joined.describe()
        assert [fate.seq for fate in joined.blind] == blind
        assert all(fate.on_wire is UNKNOWN and not fate.covers for fate in joined.blind)


def test_a_leak_after_the_last_heartbeat_is_a_leak() -> None:
    joined = _until_power_off([_attempt(s, 109.0 + 0.1 * s) for s in (10, 11, 12)], 11)
    assert [fate.seq for fate in joined.with_status("on_wire")] == [11]
    assert [fate.seq for fate in joined.blind] == [10, 12]


def test_an_attempt_the_guest_refused_stays_refused_and_covers_its_time() -> None:
    joined = _until_power_off(
        [_attempt(s, 109.0 + 0.1 * s, "refused", "send") for s in range(10, 14)]
    )
    assert joined.conclusive, joined.describe()
    assert joined.counts() == {"sent_not_seen": 9, "refused": 4}
    assert joined.blind == []
    assert joined.window_end == pytest.approx(110.3, abs=0.02)


@pytest.mark.parametrize(
    "case", ["after the event", "another boot", "the event vouches for nothing"]
)
def test_what_the_power_off_does_not_cover_is_not_placed(case: str) -> None:
    from nse import ClockMap

    report = _powered_off(("1 heartbeat(s) missing",) if "nothing" in case else ())
    clock = ClockMap.from_report(report)
    boot, at = ("other" if "boot" in case else "boot"), (110.6 if "after" in case else 110.3)
    assert clock.to_capture(boot, at) is None
    assert clock.to_capture("boot", 109.9) is not None  # the heartbeats are used all the same


def test_a_clock_map_from_a_report_without_a_power_off_is_that_of_its_beacons() -> None:
    from nse import ClockMap

    report = _powered_off().model_copy(update={"terminal": None})
    assert ClockMap.from_report(report) == ClockMap.from_beacons(report.beacons_seen)
