# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
Background stimuli at a fixed rate, and what became of each one.

A single probe says what happened at one instant. A rule change, a reload or a
teardown is a window of time, and what matters is what happened to the traffic
*throughout* it. A :class:`StimulusStream` sends the same stimulus once per
period from a process inside the sandbox, numbering every attempt;
:func:`correlate` then says, per sequence number, whether it was not sent,
refused, sent but not seen, seen on the wire or received, and whether the
stream covered the window without pausing::

    from nse import streams, stimuli

    stream = streams.StimulusStream(stimuli.udp("10.0.1.1", 9999), period=0.05)
    async with await stream.start(sandbox, identity=user) as running:
        await asyncio.sleep(0.5)
        reload_started = time.monotonic()
        RuleEngine().load(new_rules, sandbox.name)
        reload_done = time.monotonic()
        await asyncio.sleep(0.5)
    log = running.log()
    joined = streams.correlate(log, packets, receipts, capture=report)
    during = joined.between(reload_started, reload_done)
    assert during.conclusive, during.describe()
    assert not during.with_status("on_wire", "received")

Attempt times are ``CLOCK_MONOTONIC``, the clock :func:`time.monotonic` reads,
so they compare directly with times taken by the test.

A stream can also run somewhere NSE does not manage, a VM over ssh for
instance: :meth:`StimulusStream.command` gives the agent's command line, and
:meth:`~nse.models.stream.StreamLog.parse` reads what it printed. With a
:class:`~nse.models.clock.ClockMap` built from clocked beacons,
``correlate(..., clock=...)`` places the attempts on the capture's clock.
"""

from __future__ import annotations

import functools
import json
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nse import _agents
from nse.core import probe_packets
from nse.core.paths import BinaryNotFoundError
from nse.core.process import ManagedProcess, ProcessExitedError, ProcessStartError
from nse.formats import ip as ip_format
from nse.models.capture_report import CaptureReport, partial_sample
from nse.models.clock import ClockMap
from nse.models.fact import UNKNOWN, Fact
from nse.models.process import ProcessIdentity, ProcessResult
from nse.models.stimulus import Endpoint, Receipt, ReceiptLog, StimulusResult
from nse.models.stream import (
    Correlation,
    Fate,
    FateStatus,
    Gap,
    StreamAttempt,
    StreamLog,
    capture_gaps_between,
    capture_spans,
    covered_times,
    edge_gaps,
    gaps_between,
    parse_log,
)
from nse.stimuli import Stimulus, check_local, default_python, next_stream_port

__all__ = [
    "RunningStream",
    "StimulusStream",
    "StreamKeep",
    "StreamStartError",
    "correlate",
    "keep_filter",
]

_STARTED = b'"event": "started"'
_OUTPUT_LIMIT = 64 * 1024 * 1024
_DEFAULT_MAX_GAP_PERIODS = 3.0
_MAC = re.compile(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}")


class StreamStartError(RuntimeError):
    """The stream's program did not start; ``result`` holds what it left behind."""

    def __init__(self, message: str, result: ProcessResult | None = None) -> None:
        super().__init__(message)
        self.result = result


@dataclass(frozen=True)
class StimulusStream:
    """*stimulus*, once every *period* seconds, until stopped or a bound is reached.

    *count* stops after that many attempts and *duration* after that many
    seconds; with neither, the stream runs until :meth:`RunningStream.stop`.
    Each attempt opens its own socket in its own thread, so an attempt that
    waits (a TCP connect to a dropped port, a reply timeout) does not delay the
    next one. At most *max_in_flight* attempts run at once; a slot that would
    exceed it is skipped and shows as a gap.
    """

    stimulus: Stimulus
    period: float
    count: int | None = None
    duration: float | None = None
    max_in_flight: int = 256

    def __post_init__(self) -> None:
        if self.period <= 0:
            raise ValueError("period must be positive")
        if self.count is not None and self.count < 1:
            raise ValueError("count must be at least 1")
        if self.duration is not None and self.duration <= 0:
            raise ValueError("duration must be positive")
        if self.max_in_flight < 1:
            raise ValueError("max_in_flight must be at least 1")
        if self.stimulus.shape is not None:
            raise ValueError("a shape stimulus is sent once, not streamed")

    def plan(self, stream_id: str) -> dict[str, Any]:
        """What the agent is told to do: the stimulus's plan plus the schedule."""
        template = stream_id + "0" * 8
        plan = self.stimulus.plan(template)
        if self.stimulus.transport == "tcp" and self.stimulus.source_port is None:
            plan["source_port"] = next_stream_port()
        plan["stream"] = {
            "prefix": stream_id,
            "template_id": template,
            "period": self.period,
            "count": self.count,
            "duration": self.duration,
            "max_in_flight": self.max_in_flight,
        }
        return plan

    def command(self, python: str = "python3") -> tuple[list[str], str]:
        """The agent's command line, to run wherever the stream should run, and its stream ID.

        The program is standard-library Python, run with *python* (``-I -S``).
        It prints the log to standard output: read it with
        ``StreamLog.parse(output, stream_id, final=..., stream=self)``. It stops
        on SIGTERM, or by itself with *count* or *duration*.
        """
        plan, stream_id = self.agent_plan()
        return [python, "-I", "-S", "-c", _agents.source("stimulus"), plan], stream_id

    def keep_filter(self, *, nat: bool = False, source_mac: str | None = None) -> StreamKeep:
        """A ``keep`` for ``CaptureReport.from_pcap`` that loses no attempt of this stream.

        It keeps every frame of the stimulus's transport on its way to the
        destination (to any, with *nat*), and every frame that cannot be read:
        a DNS or STUN probe and a bare SYN carry no text marker to filter by.
        :func:`correlate` accepts packets narrowed by it, and by no other
        ``keep``, as grounds for an absence; pass both the same *nat*.

        With *source_mac* it keeps only frames sent from that address (a
        beacon's ``mac``), and those whose address cannot be read. An absence
        then holds for that address alone: a leak sent from another one is
        refused, and counted in :attr:`CaptureReport.keep_refused_other_mac`.

        For several streams in one capture, see :func:`keep_filter`.
        """
        return StreamKeep(self.stimulus, nat=nat, source_mac=source_mac)

    def agent_plan(self) -> tuple[str, str]:
        """The agent's plan (its one argument, JSON) for a new stream, and that stream's ID.

        For running the agent from a file (:func:`nse.agents.write_agents`):
        ``python3 -I -S stimulus-agent.py PLAN``. The plan's content is NSE's
        own and may change between versions; take it from here every time.
        """
        stream_id = probe_packets.new_probe_id()[:16]
        return json.dumps(self.plan(stream_id)), stream_id

    async def start(
        self,
        sandbox: Any,
        *,
        identity: ProcessIdentity | None = None,
        python: str | None = None,
        ready_timeout: float = 10.0,
    ) -> RunningStream:
        """Start the stream in *sandbox* as *identity*; return once it has begun.

        Raises :class:`StreamStartError` if the program does not say it started
        within *ready_timeout* seconds. A stream whose attempts all fail is
        still a started stream: each failure is in its log.
        """
        argv, stream_id = self.command(python or default_python())
        try:
            process = await sandbox.start_process(
                argv, identity=identity, max_output_bytes=_OUTPUT_LIMIT
            )
        except (ProcessStartError, BinaryNotFoundError) as exc:
            raise StreamStartError(
                f"stream of {self.stimulus.kind} could not start: {exc}", None
            ) from exc
        try:
            await process.wait_for_output(_STARTED, timeout=ready_timeout)
        except ProcessExitedError as exc:
            raise StreamStartError(
                f"stream of {self.stimulus.kind} did not start: {_stderr(exc.result)}",
                exc.result,
            ) from None
        except TimeoutError:
            result = await process.terminate()
            raise StreamStartError(
                f"stream of {self.stimulus.kind} did not start within {ready_timeout}s",
                result,
            ) from None
        return RunningStream(self, process, stream_id)


def _stderr(result: ProcessResult) -> str:
    text = (result.stderr or b"").decode(errors="replace").strip()
    return text[-400:] or f"exited with status {result.returncode}"


class RunningStream:
    """A started stream: read its log while it runs, stop it, or wait for its end."""

    def __init__(self, stream: StimulusStream, process: ManagedProcess, stream_id: str) -> None:
        self.stream = stream
        self.process = process
        self.stream_id = stream_id
        self._final: StreamLog | None = None

    def log(self) -> StreamLog:
        """The attempts so far (final once the stream has ended)."""
        if self._final is not None:
            return self._final
        return self._parse(self.process.output("stdout"), final=False, result=None)

    async def stop(self) -> StreamLog:
        """Stop the stream, let the attempts in flight finish, return the final log."""
        if self._final is None:
            early = self.log().ended == "stopped"
            budget = self.stream.stimulus._budget()
            asked = time.monotonic()
            result = await self.process.terminate(grace=budget)
            log = self._parse(self.process.output("stdout"), final=True, result=result)
            # The end is logged only after the attempts in flight: its own time says more.
            early = early or (log.stopped_monotonic is not None and log.stopped_monotonic < asked)
            self._final = _stopped_early(log) if early else log
        return self._final

    async def wait(self, timeout: float | None = None) -> StreamLog:
        """Wait for a stream with a *count* or *duration* to end on its own."""
        if self._final is None:
            result = await self.process.wait(timeout)
            log = self._parse(self.process.output("stdout"), final=True, result=result)
            self._final = _stopped_early(log) if log.ended == "stopped" else log
        return self._final

    async def __aenter__(self) -> RunningStream:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    def _parse(self, output: bytes, *, final: bool, result: ProcessResult | None) -> StreamLog:
        dropped = self.process.output_dropped("stdout")
        how = "was killed" if result is None else f"ended ({result.termination})"
        log = parse_log(
            output,
            self.stream_id,
            final=final,
            stream=self.stream,
            identity=None if result is None else result.identity,
            missing_end=f"the stream {how} without reporting its end",
            extra_problems=(
                ["the stream's output exceeded the limit and was cut"] if dropped else []
            )
            + (
                ["the stream's output was held open after it ended"]
                if result is not None and not result.output_complete
                else []
            ),
        )
        if final and result is not None and result.termination == "exited" and result.returncode:
            problem = f"the stream exited with status {result.returncode}: {_stderr(result)}"
            log = log.model_copy(update={"problems": (*log.problems, problem), "complete": False})
        return log


def _stopped_early(log: StreamLog) -> StreamLog:
    """*log*, incomplete: something other than NSE stopped the stream. A process with its
    UID can, and the log then vouches for less time than the test believes."""
    problem = "the stream was stopped, and not by stop(): another process signalled it"
    return log.model_copy(update={"problems": (*log.problems, problem), "complete": False})


def correlate(  # noqa: C901 - #68: may not grow; refactor only where mutants survive
    stream: StreamLog,
    packets: Iterable[Any] | None,
    receipts: ReceiptLog | None = None,
    *,
    capture: CaptureReport | None = None,
    max_gap_periods: float = _DEFAULT_MAX_GAP_PERIODS,
    nat: bool = False,
    clock: ClockMap | None = None,
    answered_locally: bool = False,
) -> Correlation:
    """Join a stream with a capture and a receiver's log, per sequence number.

    *packets* is what the capture returned (``None`` when there was no
    capture). A packet that was seen counts whatever the capture's health; an
    absence counts as ``False`` only with a *capture* report that is healthy
    and complete (``window_complete is True``), and ``None`` otherwise.
    *receipts* likewise counts an absence only when the log is complete.

    *nat* recognises attempts whose destination a NAT rewrote, as
    :func:`nse.stimuli.requests_in` does.

    An attempt missing from the stream's log (one sent just before its machine
    shut down, say) is still reported when a request packet or a receipt
    carries its probe ID: its fate is ``on_wire`` or ``received`` with no
    ``attempt`` (:attr:`Correlation.orphans`). With no attempt logged at all,
    nothing says where the stream's packets went, so a packet carrying its ID
    counts whichever way it travelled. If the log was complete and not cut by
    its machine, such a packet is a contradiction.

    *clock* places every attempt on the capture's clock (:attr:`Fate.capture_time`),
    from the stream's ``boot_id`` and each attempt's ``CLOCK_BOOTTIME``. The
    window and :meth:`Correlation.between` are then on the capture's clock, and
    an attempt the map cannot place makes the window inconclusive. A packet
    captured before the beacon that precedes an attempt
    (:meth:`~nse.models.clock.ClockMap.not_before`) is not matched to it by its
    source port, which another may have used before. One that carries the
    attempt's own probe ID is its packet whenever it was captured: the attempt
    was on the wire, and the times that disagree are a contradiction.

    *answered_locally* declares that this machine itself answers a TCP stream,
    as a transparent proxy does. An answer the capture did not see is then no
    contradiction. That contradiction is what finds a capture on the wrong
    link, so capture every way out: with a report that names links it did not
    cover (:attr:`CaptureReport.uncaptured`), absences are unknown. And show on
    each link, with a planted leak, that a packet there is seen. All the rest
    is judged as without it, and the result says that it was declared.

    The window is inconclusive (:attr:`Correlation.conclusive` is ``False``)
    when the stream's log is incomplete, when no attempt started for longer
    than *max_gap_periods* periods, when the capture or the receiver cannot
    vouch for an absence, or when they contradict each other.
    """
    if max_gap_periods < 1:
        raise ValueError("max_gap_periods must be at least 1")
    check_local([attempt.result for attempt in stream.attempts], answered_locally)
    packets = None if packets is None else list(packets)
    problems = [f"stream log: {problem}" for problem in stream.problems]
    if not stream.complete and not stream.problems:
        problems.append("stream log: not final (read it after stop() or wait())")
    index = (
        probe_packets.RequestIndex(stream.attempts[0].result, packets, nat=nat)
        if packets is not None and stream.attempts
        else None
    )
    floors = _floors(stream, clock)
    logged = {attempt.seq: attempt for attempt in stream.attempts}
    hidden = _hidden(stream, packets, index, floors, nat, capture)
    capture_doubts = _capture_doubts(stream, packets, capture, nat) + hidden
    capture_doubts += _uncaptured(capture, answered_locally)
    problems += capture_doubts + _unrecognisable(stream, packets)
    capture_conclusive = (
        capture is not None
        and capture.instrument_healthy
        and capture.window_complete is True
        and not capture_doubts
    )
    if packets is None:
        problems.append("no capture: nothing can be said about the wire")
    elif not capture_conclusive and not capture_doubts:
        problems.append(
            "the capture cannot vouch for an absence"
            if capture is not None
            else "no capture report: an absence on the wire cannot be vouched for"
        )
    if receipts is not None and not receipts.complete:
        problems.append("the receiver's log is incomplete: " + "; ".join(receipts.problems))

    by_probe: dict[str, int] = {}
    unmarked = ReceiptLog(complete=True)
    if receipts is not None:
        for receipt in receipts.receipts:
            if receipt.probe_id is None:
                continue
            for probe_id in {receipt.probe_id, *receipt.probe_ids}:
                by_probe[probe_id] = by_probe.get(probe_id, 0) + 1
        unmarked = ReceiptLog(
            receipts=tuple(r for r in receipts.receipts if r.probe_id is None), complete=True
        )
    strays = _stray_connections(stream, unmarked, problems, nat)

    fates: list[Fate] = []
    contradictions = _too_early(stream, index, floors)
    seen = _unlogged_packets(stream, packets, index, problems)
    receipted = {
        seq
        for probe_id in by_probe
        if (seq := _stream_seq(stream.stream_id, probe_id)) is not None and seq not in logged
    }
    last_logged = max(logged, default=0)
    for seq in sorted(set(range(1, last_logged + 1)) | set(seen) | receipted):
        attempt = logged.get(seq)
        if attempt is None:
            fates.append(
                _unlogged(stream, seq, seen.get(seq), by_probe, capture_conclusive, contradictions)
            )
            continue
        result = attempt.result
        if index is None:
            on_wire: Fact = UNKNOWN
        elif _found(index, attempt, floors):
            on_wire = True
        else:
            on_wire = False if capture_conclusive and _recognisable(result) else UNKNOWN
        received: Fact = UNKNOWN
        if receipts is not None:
            if by_probe.get(result.probe_id) or unmarked.matching(result):
                received = True
            elif receipts.complete and not strays:
                received = False
        contradictions += _contradictions(seq, result, on_wire, received, answered_locally)
        fates.append(
            Fate(
                seq=seq,
                status=_status(result.outcome, on_wire, received),
                attempt=attempt,
                on_wire=on_wire,
                received=received,
            )
        )
    times = covered_times(fates)
    if not times:
        problems.append("no attempt of the stream could run: nothing was tested")
    gaps = _gaps(fates, max_gap_periods * stream.period)
    window: tuple[float | None, float | None] = (
        (times[0][1], times[-1][1]) if times else (None, None)
    )
    if clock is not None:
        last_heartbeat = _last_heartbeat(capture)
        fates, window = _on_capture_clock(stream, fates, clock, problems, seen, last_heartbeat)
        gaps = _gaps(fates, max_gap_periods * stream.period, capture=True)
    return Correlation(
        period=stream.period,
        max_gap_periods=max_gap_periods,
        clock="monotonic" if clock is None else "capture",
        fates=tuple(fates),
        gaps=tuple(gaps),
        window_start=window[0],
        window_end=window[1],
        problems=tuple(problems),
        contradictions=tuple(contradictions),
        cut=stream.cut,
        answered_locally=answered_locally,
        source_mac=_kept(capture.keep_filter)[1] if capture and capture.keep_filter else None,
        other_mac_frames=capture.keep_refused_other_mac if capture is not None else 0,
    )


def _uncaptured(capture: CaptureReport | None, answered_locally: bool) -> list[str]:
    """Why a stream answered by its own machine may have left by a link nobody watched."""
    if not answered_locally or capture is None or not capture.uncaptured:
        return []
    return [
        f"{', '.join(capture.uncaptured)} not captured: the stream may have left there, "
        "and with answered_locally nothing else would show it"
    ]


def _contradictions(
    seq: int, result: StimulusResult, on_wire: Fact, received: Fact, answered_locally: bool
) -> list[str]:
    """What the instruments say of one attempt that cannot all be true."""
    found = []
    if received is True and on_wire is False:
        found.append(
            f"seq {seq}: the receiver logged it but the capture did not see it: "
            "the capture is blind to this path"
        )
    elif probe_packets.got_through(result) and on_wire is False and not answered_locally:
        found.append(
            f"seq {seq}: it was answered but the capture did not see it: "
            "the capture is blind to this path"
        )
    if on_wire is True and (
        result.outcome == "could_not_run"
        or (result.outcome == "refused" and result.stage == "send")
    ):
        found.append(
            f"seq {seq}: the capture saw it although the process reported "
            f"{result.outcome}: the probe's report is wrong"
        )
    return found


def _capture_doubts(
    stream: StreamLog, packets: Iterable[Any] | None, capture: CaptureReport | None, nat: bool
) -> list[str]:
    """Why an attempt may be in the capture and still not be found among *packets*."""
    if packets is None or not stream.attempts:
        return []
    doubts = []
    unreadable = probe_packets.unreadable(packets)
    if unreadable:
        doubts.append(f"{unreadable} captured frame(s) could not be read")
    template = stream.attempts[0].result
    if capture is not None:
        partial = partial_sample(capture)
        if partial is not None:
            doubts.append(partial)
        # A filter for any destination also keeps what goes to this one.
        safe = {_keep_name(template.transport, template.destination, nat=n) for n in (nat, True)}
        if capture.keep_filter is not None and not safe & _kept(capture.keep_filter)[0]:
            doubts.append(
                "from_pcap(keep=) refused frames, and nothing says none was an attempt's: "
                "use the stream's keep_filter()"
            )
    return doubts


def _recognisable(result: StimulusResult) -> bool:
    """Its packets would be told in a capture: a SYN carries no ID, and is known by its port."""
    if result.transport != "tcp" or result.source is not None:
        return True
    return result.outcome == "could_not_run"  # it sent none


def _holes(stream: StreamLog) -> int:
    """How many attempts before the last logged one are not in the log."""
    return max(attempt.seq for attempt in stream.attempts) - len(stream.attempts)


def _unrecognisable(stream: StreamLog, packets: Iterable[Any] | None) -> list[str]:
    """Problems when attempts of a TCP stream could not be told in the capture."""
    if packets is None or not stream.attempts or stream.attempts[0].result.transport != "tcp":
        return []
    problems = []
    if stream.cut is None and _holes(stream):  # of a cut log, _unnamed_syns() judges the SYNs
        problems.append(
            f"{_holes(stream)} attempt(s) are not in the stream's log, and a bare SYN carries no "
            "probe ID: the capture cannot say whether they left"
        )
    results = [attempt.result for attempt in stream.attempts]
    unknown = sum(not _recognisable(result) for result in results)
    if unknown:
        problems.append(
            f"{unknown} attempt(s) report no source port, and a bare SYN carries no probe ID: "
            "the capture cannot say whether they left"
        )
    return problems


def _found(
    index: probe_packets.RequestIndex, attempt: StreamAttempt, floors: dict[int, float]
) -> bool:
    """*attempt* is in the capture. Its probe ID is its own; a port was another's before."""
    return bool(
        index.by_probe.get(attempt.result.probe_id) and index.requests(attempt.result)
    ) or bool(_after(index.requests(attempt.result), floors.get(attempt.seq)))


def _too_early(
    stream: StreamLog, index: probe_packets.RequestIndex | None, floors: dict[int, float]
) -> list[str]:
    """Contradictions of attempts whose own packet was captured before the log says they began."""
    if index is None:
        return []
    return [
        f"seq {attempt.seq}: a packet with its probe ID was captured before the beacon that "
        "precedes it: the log's times, or the clock map, are wrong"
        for attempt in stream.attempts
        if (carrying := index.by_probe.get(attempt.result.probe_id))
        and len(_after(carrying, floors.get(attempt.seq))) < len(carrying)
    ]


def _hidden(
    stream: StreamLog,
    packets: list[Any] | None,
    index: probe_packets.RequestIndex | None,
    floors: dict[int, float],
    nat: bool,
    capture: CaptureReport | None,
) -> list[str]:
    """Why attempts that were not found may have been on the wire all the same."""
    if packets is None or index is None:
        return []
    missing = [
        attempt.result
        for attempt in stream.attempts
        if attempt.result.outcome != "could_not_run" and not _found(index, attempt, floors)
    ]
    doubts = _unnamed_syns(stream, packets, floors, nat, bool(missing))
    if not missing and not _holes(stream):
        return doubts
    template = stream.attempts[0].result
    unread = probe_packets.unreadable(packets)  # counted by _capture_doubts()
    unread = probe_packets.may_hide(template, packets, prefix=stream.stream_id) - unread
    if unread:
        doubts.append(
            f"{unread} captured frame(s) are later fragments or were cut before the place of a "
            "probe ID: any of them may be an attempt's"
        )
    if not nat:
        anywhere = probe_packets.RequestIndex(template, packets, nat=True)
        elsewhere = sum(bool(anywhere.requests(result)) for result in missing)
        if elsewhere:
            doubts.append(
                f"{elsewhere} attempt(s) are in the capture on their way to another "
                "destination: pass nat=True if a NAT rewrites it"
            )
    outside = _outside(stream, missing, capture)
    if outside:
        doubts.append(
            f"{outside} attempt(s) were sent before the capture started or after it was stopped"
        )
    return doubts


def _outside(
    stream: StreamLog, results: list[StimulusResult], capture: CaptureReport | None
) -> int:
    """How many of *results* this host sent while its live capture was not running."""
    if capture is None or capture.source != "live" or capture.started_at is None:
        return 0
    if stream.boot_id is None or stream.boot_id != _own_boot_id():
        return 0  # another machine's clock
    start, stop = capture.started_at, capture.stop_requested_at
    sent = [result.sent_at for result in results if result.sent_at is not None]
    return sum(at < start or (stop is not None and at > stop) for at in sent)


def _unnamed_syns(
    stream: StreamLog,
    packets: list[Any],
    floors: dict[int, float],
    nat: bool,
    missing: bool,
) -> list[str]:
    """Doubts about SYNs the log does not account for: whose are they?

    A bare SYN is known only by the port the log gives, and a NAT or a false log
    makes that wrong. When no attempt is *missing* they are somebody else's,
    unless the log was cut and the stream went on. An attempt a cut log lacks
    left no such SYN if none is here, whether it is a hole or after the end.
    """
    if stream.attempts[0].result.transport != "tcp":
        return []
    results = [attempt.result for attempt in stream.attempts]
    if stream.cut is None and not missing:
        return []
    packets = _after(packets, min(floors.values(), default=None))
    doubts = []
    syns = probe_packets.unclaimed_syns(results, packets, nat=nat)
    if syns:
        doubts.append(
            f"{len(syns)} SYN(s) in the capture match no logged attempt: a source NAT may hide "
            "whose they are, the log may be wrong, or the stream may have gone on after its last "
            "logged one"
        )
    if stream.cut is None:
        return doubts
    more = probe_packets.unlogged_connections(results, packets, nat=nat)
    if more:
        doubts.append(
            f"the capture has {more} connection(s) more than were logged from the same source "
            "ports: they may be of attempts the log lacks"
        )
    ports = [result.source.port for result in results if result.source is not None]
    if _holes(stream) and len(set(ports)) < len(ports):
        doubts.append(
            f"{_holes(stream)} attempt(s) are not in the stream's log, and a source port was used "
            "more than once: a SYN from it may be theirs"
        )
    return doubts


@functools.cache
def _own_boot_id() -> str | None:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return None


def _stray_connections(
    stream: StreamLog, receipts: ReceiptLog, problems: list[str], nat: bool
) -> list[Receipt]:
    """The receiver's connections that may be an attempt's and match none.

    The receiver may have served others before and after the stream. Its clock
    is this host's, so the stream's times bound them only if it ran here.
    """
    if not stream.attempts or stream.attempts[0].result.transport != "tcp":
        return []
    since = until = None
    if stream.boot_id is not None and stream.boot_id == _own_boot_id():
        since = stream.attempts[0].started_monotonic
        if stream.cut is None:
            ends = [a.result.ended_monotonic or a.started_monotonic for a in stream.attempts]
            until = max(ends) + 1.0
    port = stream.attempts[0].result.destination.port
    found = [
        receipt
        for receipt in receipts.unclaimed(
            (attempt.result for attempt in stream.attempts), since=since, until=until
        )
        if nat or receipt.destination.port == port
    ]
    if found:
        problems.append(
            f"the receiver logged {len(found)} connection(s) that match no attempt, first from "
            f"{found[0].source}: a source NAT may hide whose they are"
        )
    return found


def _gaps(fates: list[Fate], limit: float, *, capture: bool = False) -> list[Gap]:
    """The stretches without an attempt that ran, those at the stream's two ends included."""
    if capture:
        spans, every = capture_spans(fates), capture_spans(fates, every=True)
        return capture_gaps_between(spans, limit) + edge_gaps(
            every, spans, lambda pair: capture_gaps_between(pair, limit)
        )
    times, all_times = covered_times(fates), covered_times(fates, every=True)
    return gaps_between(times, limit) + edge_gaps(
        all_times, times, lambda pair: gaps_between(pair, limit)
    )


def _keep_name(transport: str, destination: Endpoint, *, nat: bool) -> str:
    where = "anywhere" if nat else f"{destination.address} port {destination.port}"
    return f"nse: {transport} to {where}"


_KEEP_ANY = " or "
_KEEP_FROM = ", from "


def _kept(name: str) -> tuple[set[str], str | None]:
    """What the filter that calls itself *name* keeps, and the one MAC it keeps it from."""
    kept, _, source_mac = name.partition(_KEEP_FROM)
    return set(kept.split(_KEEP_ANY)), source_mac or None


def keep_filter(
    streams: Iterable[StimulusStream], *, nat: bool = False, source_mac: str | None = None
) -> StreamKeep:
    """One ``keep`` for ``CaptureReport.from_pcap`` that serves every one of *streams*.

    It keeps what :meth:`StimulusStream.keep_filter` would for any of them, so
    one reading of a capture is enough: :func:`correlate` accepts it for each.
    *nat* and *source_mac* are those of that method.
    """
    stimuli = [stream.stimulus for stream in streams]
    if not stimuli:
        raise ValueError("keep_filter needs at least one stream")
    return StreamKeep(*stimuli, nat=nat, source_mac=source_mac)


class StreamKeep:
    """The ``keep`` of :func:`keep_filter`: every frame that may be an attempt's."""

    #: from_pcap() may ask before Scapy dissects the frame.
    nse_frames = True

    def __init__(
        self, *stimuli: Stimulus, nat: bool = False, source_mac: str | None = None
    ) -> None:
        if source_mac is not None and not _MAC.fullmatch(source_mac):
            raise ValueError(f"not a MAC address: {source_mac!r}")
        templates = [stimulus._failed("0" * 24, "launch", "") for stimulus in stimuli]
        named = {_keep_name(t.transport, t.destination, nat=nat): t for t in templates}
        self._templates = list(named.values())
        self._nat = nat
        self._source_mac = None if source_mac is None else source_mac.lower()
        self.nse_name = _KEEP_ANY.join(named)
        if self._source_mac is not None:
            self.nse_name += _KEEP_FROM + self._source_mac

    def __call__(self, packet: Any) -> bool:
        return not self._from_another(packet) and self._matches(packet)

    def other_mac(self, packet: Any) -> bool:
        """*packet* was refused for its source address alone."""
        return self._from_another(packet) and self._matches(packet)

    def _matches(self, packet: Any) -> bool:
        return any(
            probe_packets.may_be_request(template, packet, nat=self._nat)
            for template in self._templates
        )

    def _from_another(self, packet: Any) -> bool:
        if self._source_mac is None:
            return False
        source = ip_format.source_mac(packet)
        return source is not None and source != self._source_mac


def _stream_seq(stream_id: str, probe_id: str) -> int | None:
    """The sequence number of *probe_id* if it is an attempt of the stream *stream_id*."""
    if len(probe_id) != len(stream_id) + 8 or not probe_id.startswith(stream_id):
        return None
    seq = int(probe_id[len(stream_id) :], 16)
    return seq or None


def _floors(stream: StreamLog, clock: ClockMap | None) -> dict[int, float]:
    """Per logged sequence number, the capture time its packets cannot precede."""
    if clock is None:
        return {}
    floors = {}
    for attempt in stream.attempts:
        floor = clock.not_before(stream.boot_id, attempt.started_boottime)
        if floor is not None:
            floors[attempt.seq] = floor
    return floors


def _after(packets: list[Any], floor: float | None) -> list[Any]:
    """*packets* not captured before *floor*; one without a time cannot be judged and is kept."""
    if floor is None:
        return packets
    return [p for p in packets if not hasattr(p, "time") or float(p.time) >= floor]


def _unlogged_packets(
    stream: StreamLog,
    packets: Iterable[Any] | None,
    index: probe_packets.RequestIndex | None,
    problems: list[str],
) -> dict[int, list[Any]]:
    """The captured packets of attempts the log lacks, per sequence number."""
    if packets is None:
        return {}
    found: dict[int, list[Any]] = {}
    if index is not None:
        template = stream.attempts[0].result
        logged = {attempt.seq for attempt in stream.attempts}
        for probe_id in index.probe_ids(stream.stream_id):
            seq = _stream_seq(stream.stream_id, probe_id)
            if seq is None or seq in logged:
                continue
            requests = index.requests(
                template.model_copy(update={"probe_id": probe_id, "source": None})
            )
            if requests:
                found[seq] = requests
        return found
    for probe_id, carrying in probe_packets.probe_ids_anywhere(packets).items():
        seq = _stream_seq(stream.stream_id, probe_id)
        if seq is not None:
            found[seq] = carrying
    if found:
        problems.append(
            "no attempt is logged, so nothing says where the stream's packets went: "
            "packets carrying its ID count whichever way they travelled"
        )
    return found


def _unlogged(
    stream: StreamLog,
    seq: int,
    seen: list[Any] | None,
    by_probe: dict[str, int],
    capture_conclusive: bool,
    contradictions: list[str],
) -> Fate:
    """The fate of a sequence number missing from the log: what the instruments saw of it."""
    received: Fact = True if by_probe.get(f"{stream.stream_id}{seq:08x}") else UNKNOWN
    on_wire: Fact = True if seen else UNKNOWN
    if received is True and not seen and capture_conclusive:
        on_wire = False
        contradictions.append(
            f"seq {seq}: the receiver logged it but the capture did not see it: "
            "the capture is blind to this path"
        )
    if (seen or received is True) and stream.complete and stream.cut is None:
        contradictions.append(
            f"seq {seq}: {'the capture saw' if seen else 'the receiver logged'} it, but the "
            "stream's complete log has no such attempt"
        )
    status = _status("could_not_run", on_wire, received)
    return Fate(seq=seq, status=status, attempt=None, on_wire=on_wire, received=received)


def _last_heartbeat(capture: CaptureReport | None) -> float:
    """After it, a guest that powered off no longer showed that its packets are captured."""
    if capture is None or capture.terminal is None:
        return float("inf")
    last = capture.terminal.last_heartbeat_at
    return float("-inf") if last is None else last


def _may_start_after(moment: float, seq: int, stream: StreamLog, clock: ClockMap) -> bool:
    """The attempt *seq*, which the log lacks, may have started after *moment*. It started no
    later than the next logged one."""
    after = min((a for a in stream.attempts if a.seq > seq), key=lambda a: a.seq)
    mapped = clock.to_capture(stream.boot_id, after.started_boottime)
    return mapped is None or mapped.time + mapped.uncertainty > moment


def _on_capture_clock(
    stream: StreamLog,
    fates: list[Fate],
    clock: ClockMap,
    problems: list[str],
    seen: dict[int, list[Any]],
    last_heartbeat: float,
) -> tuple[list[Fate], tuple[float | None, float | None]]:
    """*fates* with their capture times, and the window they span on the capture clock.

    The absence of one that may have started after *last_heartbeat* is not known, logged or not.
    """
    if stream.boot_id is None:
        problems.append("the stream's log has no boot_id: it cannot be placed on the capture clock")
    elif clock.boot(stream.boot_id) is None:
        problems.append(
            f"the clock map has no mapping for the stream's boot {stream.boot_id[:8]}"
            + (": " + "; ".join(clock.problems) if clock.problems else "")
        )
    placed: list[Fate] = []
    unplaced: list[int] = []
    for fate in fates:
        if fate.attempt is None:
            # An orphan's own packet is on the capture clock already: it is placed
            # exactly. One only a receiver logged cannot be placed.
            times = [float(p.time) for p in seen.get(fate.seq, ()) if hasattr(p, "time")]
            if times:
                fate = fate.model_copy(
                    update={"capture_time": min(times), "capture_uncertainty": 0.0}
                )
            elif fate.orphan:
                unplaced.append(fate.seq)
            elif _may_start_after(last_heartbeat, fate.seq, stream, clock):
                fate = fate.model_copy(update={"status": "unknown"})
            placed.append(fate)
            continue
        mapped = clock.to_capture(stream.boot_id, fate.attempt.started_boottime)
        if mapped is None:
            unplaced.append(fate.seq)
            placed.append(fate)
            continue
        update: dict[str, Any] = {
            "capture_time": mapped.time,
            "capture_uncertainty": mapped.uncertainty,
        }
        if fate.on_wire is not True and mapped.time + mapped.uncertainty > last_heartbeat:
            update["on_wire"] = UNKNOWN
            if fate.status == "sent_not_seen":
                update["status"] = "unknown"
        placed.append(fate.model_copy(update=update))
    if unplaced:
        problems.append(
            f"{len(unplaced)} attempt(s) cannot be placed on the capture clock "
            f"(outside the beacons of their boot, or seen only by the receiver), "
            f"first seq {min(unplaced)}"
        )
    times = sorted(f.capture_time for f in placed if f.capture_time is not None and f.covers)
    return placed, ((times[0], times[-1]) if times else (None, None))


def _status(outcome: str, on_wire: Fact, received: Fact) -> FateStatus:
    # The strongest evidence wins: what a receiver logged or a capture saw
    # happened, whatever the process says.
    if received is True:
        return "received"
    if on_wire is True:
        return "on_wire"
    if outcome == "could_not_run":
        return "not_sent"
    if outcome == "refused":
        return "refused"
    return "sent_not_seen"
