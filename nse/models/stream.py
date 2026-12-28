# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
A stream of stimuli and what became of each one.

A :class:`StreamLog` is what a background :class:`~nse.streams.StimulusStream`
did: one :class:`StreamAttempt` per sequence number, with the time it started
and its :class:`~nse.models.stimulus.StimulusResult`. A :class:`Correlation`
joins the log with a capture and a receiver's log and says, per sequence
number, how far the attempt got (:data:`FateStatus`), and whether the stream
itself can vouch for the window it covers: a stream that stopped sending for a
while (a :class:`Gap`) says nothing about that while.
"""

from __future__ import annotations

import bisect
import itertools
import json
import math
import uuid
from collections.abc import Callable, Iterable
from typing import Any, Literal, Protocol, TypeVar, get_args

from pydantic import BaseModel, ConfigDict, Field

from nse.models.fact import UNKNOWN, Fact
from nse.models.stimulus import StimulusResult

#: How far one attempt of a stream got, from least to most evidence of travel.
#:
#: - ``not_sent``: no packet can have been produced (``could_not_run``), or
#:   the attempt's record is missing from the stream's log and nothing saw it;
#: - ``refused``: a socket call failed, and the packet was not seen on the wire;
#: - ``sent_not_seen``: it left the socket and the capture does not have it;
#: - ``on_wire``: the capture has it, the receiver does not;
#: - ``received``: the receiver logged it.
#:
#: The last two hold even for an attempt missing from the stream's log (an
#: *orphan*, such as one sent just before its machine shut down): a packet or
#: a receipt carrying its probe ID is evidence of its own.
FateStatus = Literal["not_sent", "refused", "sent_not_seen", "unknown", "on_wire", "received"]

EndReason = Literal["stopped", "count", "duration"]

#: The clock a :class:`Correlation`'s times are on: the stream's own
#: ``CLOCK_MONOTONIC``, or the capture's, through a :class:`~nse.models.clock.ClockMap`.
TimeBase = Literal["monotonic", "capture"]

#: A suspend shorter than this (seconds) is clock noise between two readings.
_SUSPEND_NOISE = 1e-3
_MAX_LOST = 10_000  # attempt lines a log may lose; a seq further on is not believed
_MAX_UNREADABLE = 10  # lines quoted one by one; the rest are counted
_STREAM_PORTS = 65536 - 1024  # what a stream takes its source ports from, one by one


class _Stimulus(Protocol):
    def _from_report(
        self, probe_id: str, report: dict[str, Any], identity: Any
    ) -> StimulusResult: ...

    def _budget(self) -> float: ...


class StreamSource(Protocol):
    """What :meth:`StreamLog.parse` needs of the stream that wrote the log:
    a :class:`~nse.streams.StimulusStream`."""

    @property
    def stimulus(self) -> _Stimulus: ...

    @property
    def period(self) -> float: ...


class StreamAttempt(BaseModel):
    """One attempt of a stream: its sequence number, when it started, what happened."""

    model_config = ConfigDict(frozen=True)

    seq: int = Field(ge=1)
    started_monotonic: float = Field(
        description="CLOCK_MONOTONIC when the attempt started, comparable with time.monotonic()."
    )
    started_boottime: float | None = Field(
        default=None,
        description="CLOCK_BOOTTIME at the same moment; it also counts time spent suspended. "
        "None from an agent that did not report it.",
    )
    result: StimulusResult


class StreamLog(BaseModel):
    """Every attempt a stream made, and whether that record is complete."""

    model_config = ConfigDict(frozen=True)

    stream_id: str = Field(description="Prefix of every attempt's probe ID.")
    period: float = Field(gt=0)
    started_monotonic: float | None = Field(
        default=None, description="When the stream began, before its first attempt."
    )
    started_boottime: float | None = Field(
        default=None, description="CLOCK_BOOTTIME when the stream began."
    )
    boot_id: str | None = Field(
        default=None,
        description="The /proc/sys/kernel/random/boot_id of the machine the stream ran on; "
        "None if it could not be read. A log spanning boots is never complete.",
    )
    attempts: tuple[StreamAttempt, ...] = ()
    ended: EndReason | None = Field(
        default=None,
        description="Why the stream ended; None if it did not say (still running, killed).",
    )
    stopped_monotonic: float | None = Field(
        default=None,
        description="CLOCK_MONOTONIC when the stream was told to stop (SIGTERM); None if it "
        "was not, or did not say.",
    )
    complete: bool = Field(
        description="Every attempt started is in the log: sequence numbers from 1 with no "
        "gap, the stream said how many it started, and nothing was dropped. For a log its "
        "machine cut short (see cut), every attempt up to the last one logged, except those "
        "that may still have been in flight when the machine went down."
    )
    cut: str | None = Field(
        default=None,
        description="Why the log ends early when its machine ended the stream (it rebooted, or "
        "is gone), and what the log is judged up to; None otherwise. A cut is not a problem: "
        "the log vouches for the attempts before it.",
    )
    problems: tuple[str, ...] = ()

    def attempt(self, seq: int) -> StreamAttempt | None:
        for attempt in self.attempts:
            if attempt.seq == seq:
                return attempt
        return None

    @classmethod
    def parse(
        cls,
        output: bytes,
        stream_id: str,
        *,
        final: bool,
        stream: StreamSource,
        identity: Any = None,
        boot_id_after: str | None = None,
        machine_gone: bool = False,
    ) -> StreamLog:
        """The log in a stream agent's *output*, wherever it ran.

        *stream* is the :class:`~nse.streams.StimulusStream` whose
        :meth:`~nse.streams.StimulusStream.command` produced it, and *stream_id*
        the ID that call returned. Pass ``final=True`` once no more output will
        come: only then can a cut line or a missing end make the log incomplete.
        A log that ends without the stream's end event (the stream was killed,
        or its machine shut down or rebooted), or that holds more than one run
        of the stream, is never complete.

        Unless its machine ended it: pass the machine's boot ID read after the
        stream died as *boot_id_after*, or ``machine_gone=True`` once the
        machine is off. If the boot ID changed (or the machine is gone), a log
        without its end is judged up to its last logged attempt, and
        :attr:`cut` says so. Attempts missing from it are tolerated only if
        they may still have been in flight when the machine went down: the
        next logged attempt started within one attempt's longest duration of
        the last one. A last line cut off by the machine is tolerated too. A
        boot ID that did not change, or a log without one, leaves the log
        incomplete, with the reason in :attr:`problems`. ``ValueError`` if
        *boot_id_after* is not a boot ID (white space around it is ignored).
        """
        if boot_id_after is not None and machine_gone:
            raise ValueError("pass boot_id_after or machine_gone, not both")
        if (boot_id_after is not None or machine_gone) and not final:
            raise ValueError("a machine's end is judged on the final log: pass final=True")
        if boot_id_after is not None:
            boot_id_after = str(uuid.UUID(boot_id_after.strip()))
        return parse_log(
            output,
            stream_id,
            final=final,
            stream=stream,
            identity=identity,
            missing_end="the log ends before the stream reported its end: it was killed, "
            "or its machine shut down or rebooted",
            boot_id_after=boot_id_after,
            machine_gone=machine_gone,
        )


def parse_log(
    output: bytes,
    stream_id: str,
    *,
    final: bool,
    stream: StreamSource,
    identity: Any,
    missing_end: str,
    extra_problems: Iterable[str] = (),
    boot_id_after: str | None = None,
    machine_gone: bool = False,
) -> StreamLog:
    """:meth:`StreamLog.parse`, with what a caller that ran the stream knows added."""
    text = output.decode(errors="replace")
    events = _Events(stream_id, stream, identity)
    start, cut_at = 0, text.rfind("\n") + 1
    while start < cut_at:  # line by line: a list of them could take many times the text's memory
        stop = text.index("\n", start)
        if line := text[start:stop].strip():
            events.take(line)
        start = stop + 1
    # Unfinished: only a problem once nothing more will come, unless the
    # machine went down while the line was written (judged below).
    unfinished = bool(text[cut_at:].strip()) and final
    problems, attempts = events.close(), events.attempts
    runs, end = events.runs, events.end
    if len(runs) > 1:
        boots = list(dict.fromkeys(str(run["boot_id"]) for run in runs))
        if len(boots) > 1:
            problems.append(
                f"the log spans {len(boots)} boots ({', '.join(b[:8] for b in boots)}): "
                "the machine rebooted while the stream ran"
            )
        else:
            problems.append(f"the log holds {len(runs)} runs of the stream, not one")
    problems.extend(_order_problems(attempts))
    problems.extend(extra_problems)
    expected = _expected_attempts(end, attempts, problems)
    missing = sorted(set(range(1, expected + 1)) - set(attempts))
    cut: str | None = None
    if final and end is None and (boot_id_after is not None or machine_gone):
        cut = _machine_end(runs, boot_id_after, problems)
    if cut is not None:
        in_flight = _in_flight(missing, attempts, stream.stimulus._budget())
        missing = [seq for seq in missing if seq not in in_flight]
        last = max(attempts, default=0)
        cut += (
            f": the log is judged up to seq {last}, its last logged attempt"
            if last
            else ": the stream logged no attempt before it"
        )
        if in_flight:
            cut += (
                f"; {len(in_flight)} attempt(s) that may have been in flight then were never "
                f"logged, first seq {min(in_flight)}"
            )
        if unfinished:
            cut += "; its last line was cut off"
    elif unfinished:
        problems.append("the stream's last line was cut off")
    if missing:
        problems.append(f"{len(missing)} attempt(s) missing from the log, first seq {missing[0]}")
    if final and end is None and cut is None:
        problems.append(missing_end)
    first = runs[0] if runs else {}
    return StreamLog(
        stream_id=stream_id,
        period=stream.period,
        started_monotonic=first.get("monotonic"),
        started_boottime=first.get("boottime"),
        boot_id=first.get("boot_id"),
        attempts=tuple(attempts[seq] for seq in sorted(attempts)),
        ended=None if end is None else end.get("reason"),
        stopped_monotonic=None if end is None else end["stopped_monotonic"],
        complete=final and not problems,
        cut=cut,
        problems=tuple(problems),
    )


class _Events:
    """What a stream's output says, line by line."""

    def __init__(self, stream_id: str, stream: StreamSource, identity: Any) -> None:
        self.stream_id, self.stream, self.identity = stream_id, stream, identity
        self.attempts: dict[int, StreamAttempt] = {}
        self.runs: list[dict[str, Any]] = []
        self.end: dict[str, Any] | None = None
        self._problems: list[str] = []
        self._unreadable = 0
        self._repeated: set[int] = set()
        self._after_end = False

    def take(self, line: str) -> None:
        self._after_end = self._after_end or self.end is not None
        try:
            event = json.loads(line)
            kind = event["event"]
            if kind == "started":
                self.runs.append(_started(event))
            elif kind == "end":
                self.end = _end(event)
            elif kind == "attempt":
                seq = int(event["seq"])
                attempt = _attempt(event, seq, self.stream_id, self.stream, self.identity)
                if seq in self.attempts:
                    self._repeated.add(seq)
                self.attempts[seq] = attempt
            else:
                raise ValueError(f"unknown event {kind!r}")
        except (LookupError, TypeError, ValueError, OverflowError, RecursionError) as exc:
            self._unreadable += 1
            if self._unreadable <= _MAX_UNREADABLE:
                self._problems.append(
                    f"unreadable line in the stream's output ({exc}): {line[:200]!r}"
                )

    def close(self) -> list[str]:
        """The problems of the lines, taken together. Attempts numbered beyond what as
        many lines can account for are not believed, and dropped."""
        problems = self._problems
        if self._unreadable > _MAX_UNREADABLE:
            problems.append(f"{self._unreadable - _MAX_UNREADABLE} more unreadable line(s)")
        beyond = [seq for seq in self.attempts if seq > len(self.attempts) + _MAX_LOST]
        for seq in beyond:
            del self.attempts[seq]
        if beyond:
            problems.append(
                f"seq {min(beyond)} is beyond what this log can account for "
                f"({len(beyond)} such attempt(s))"
            )
        if self._repeated:
            problems.append(f"{len(self._repeated)} sequence number(s) appear more than once")
        if self._after_end:
            problems.append("the log goes on after the stream's end")
        return problems


def _attempt(
    event: dict[str, Any], seq: int, stream_id: str, stream: StreamSource, identity: Any
) -> StreamAttempt:
    probe_id = str(event["probe_id"])
    if probe_id != f"{stream_id}{seq:08x}":  # the agent derives one from the other
        raise ValueError(f"probe ID {probe_id!r} is not attempt {seq}'s of stream {stream_id}")
    return StreamAttempt(
        seq=seq,
        started_monotonic=_time(event["started_monotonic"]),
        started_boottime=_optional_float(event.get("started_boottime")),
        result=stream.stimulus._from_report(probe_id, event, identity),
    )


def _started(event: dict[str, Any]) -> dict[str, Any]:
    boot_id = event.get("boot_id")
    if boot_id is not None and not isinstance(boot_id, str):
        raise TypeError(f"boot_id is {boot_id!r}")
    return {
        "monotonic": _time(event["monotonic"]),
        "boottime": _optional_float(event.get("boottime")),
        "boot_id": boot_id,
    }


def _end(event: dict[str, Any]) -> dict[str, Any]:
    if event.get("reason") not in (None, *get_args(EndReason)):
        raise ValueError(f"unknown end reason {event.get('reason')!r}")
    return {**event, "stopped_monotonic": _optional_float(event.get("stopped_monotonic"))}


def _machine_end(
    runs: list[dict[str, Any]], boot_id_after: str | None, problems: list[str]
) -> str | None:
    """Why the machine ended the stream, or None (and a problem) if that is not shown."""
    if not runs:
        return None  # the stream never said it started: the missing end stays a problem
    boot = runs[-1]["boot_id"]
    if boot_id_after is None:
        return "the stream's machine is gone"
    if boot is None:
        problems.append(
            "the log has no boot_id: a reboot of its machine cannot be told from a killed stream"
        )
        return None
    if boot_id_after == str(boot).strip().lower():
        problems.append(
            f"the stream's machine is still on boot {str(boot)[:8]}: it did not end the stream"
        )
        return None
    return f"the stream's machine rebooted (boot {str(boot)[:8]} to {boot_id_after[:8]})"


def _in_flight(missing: list[int], attempts: dict[int, StreamAttempt], budget: float) -> set[int]:
    """The *missing* sequence numbers that may still have been running when the log was cut.

    Attempts start in sequence order, so a missing one started no later than
    the next logged one. The cut came after the last logged attempt started;
    an attempt that started more than *budget* (its longest duration) before
    that had ended, and its line should be in the log.
    """
    if not attempts:
        return set()
    last_start = max(attempt.started_monotonic for attempt in attempts.values())
    logged = sorted(attempts)
    flight: set[int] = set()
    for seq in missing:
        after = bisect.bisect(logged, seq)
        if after == len(logged) or attempts[logged[after]].started_monotonic > last_start - budget:
            flight.add(seq)
    return flight


def _expected_attempts(
    end: dict[str, Any] | None, attempts: dict[int, Any], problems: list[str]
) -> int:
    """How many attempts the log should hold: what its end says, else the last one logged."""
    last = max(attempts, default=0)
    if end is None:
        return last
    try:
        count = int(end["attempts"])
        if not last <= count <= len(attempts) + _MAX_LOST:
            raise ValueError(f"attempts {count} is beyond what this log can account for")
    except (LookupError, TypeError, ValueError, OverflowError) as exc:
        problems.append(f"the end: {exc!r}")
        return last
    return count


def _order_problems(attempts: dict[int, StreamAttempt]) -> list[str]:
    """What the agent cannot have written: time going back, a source port used twice."""
    problems = []
    starts = [attempts[seq].started_monotonic for seq in sorted(attempts)]
    if any(later < earlier for earlier, later in itertools.pairwise(starts)):
        problems.append("attempt sequence numbers do not follow their start times")
    ports = [
        attempt.result.source.port
        for attempt in attempts.values()
        if attempt.result.transport == "tcp" and attempt.result.source is not None
    ]
    if len(ports) <= _STREAM_PORTS and len(set(ports)) < len(ports):
        problems.append("attempts share a source port, which the stream gives to one only")
    return problems


def _time(value: Any) -> float:
    """*value* as a clock reading. No comparison with NaN holds, so it would pass them all."""
    reading = float(value)
    if not math.isfinite(reading):
        raise ValueError(f"{value!r} is not a time")
    return reading


def _optional_float(value: Any) -> float | None:
    return None if value is None else _time(value)


class Gap(BaseModel):
    """A stretch of time with no attempt that could run, longer than the correlation allows."""

    model_config = ConfigDict(frozen=True)

    start: float = Field(description="Start of the last covering attempt before the gap.")
    end: float = Field(description="Start of the first covering attempt after it.")
    after_seq: int | None = Field(
        description="The attempt before the gap; None at a window's edge."
    )
    before_seq: int | None = Field(
        description="The attempt after the gap; None at a window's edge."
    )
    suspended: float = Field(
        default=0.0,
        description="Seconds the machine was suspended within the gap: CLOCK_BOOTTIME "
        "advanced by that much more than CLOCK_MONOTONIC, which stops while suspended.",
    )

    @property
    def seconds(self) -> float:
        """How long the stream did not cover, suspended time included."""
        return self.end - self.start + self.suspended


class Fate(BaseModel):
    """What became of one sequence number."""

    model_config = ConfigDict(frozen=True)

    seq: int
    status: FateStatus
    attempt: StreamAttempt | None = Field(
        description="None when the log lacks this attempt; it may still be on_wire or "
        "received (an orphan) when a packet or a receipt carries its probe ID."
    )
    on_wire: Fact = Field(
        description="The capture has it (True), a complete capture does not (False), "
        "or the capture cannot say (UNKNOWN, which raises if read as a bool)."
    )
    received: Fact = Field(
        description="As for on_wire, from the receiver's log; UNKNOWN without a receiver."
    )
    capture_time: float | None = Field(
        default=None,
        description="When the attempt started, on the capture's clock (correlate(clock=...)); "
        "None without a clock map, or when the map cannot place it.",
    )
    capture_uncertainty: float | None = Field(
        default=None, description="capture_time is within this many seconds of the truth."
    )

    @property
    def conclusive(self) -> bool:
        """The status rests only on facts the instruments could vouch for."""
        if self.attempt is None:
            return False
        if self.status == "received":
            return True
        if self.status == "on_wire":
            return self.received is not UNKNOWN
        return self.on_wire is False and self.received is not True

    @property
    def started_monotonic(self) -> float | None:
        return None if self.attempt is None else self.attempt.started_monotonic

    @property
    def orphan(self) -> bool:
        """Seen on the wire or by the receiver, with no attempt in the stream's log."""
        return self.attempt is None and (self.on_wire is True or self.received is True)

    @property
    def covers(self) -> bool:
        """The attempt exercised the path: it is logged and its socket could be used.

        An attempt that ``could_not_run`` produced no packet, so it covers no
        time: a stream of them is a stream of gaps. Nor does one that is ``unknown``.
        """
        return self.ran and self.status != "unknown"

    @property
    def ran(self) -> bool:
        """The attempt is logged and its socket could be used: the stream had not stopped."""
        return self.attempt is not None and self.attempt.result.outcome != "could_not_run"


class Correlation(BaseModel):
    """A stream, its capture and its receiver, joined per sequence number.

    :attr:`conclusive` is ``False`` whenever any instrument cannot vouch for the
    window: the stream's log is incomplete, the stream paused for longer than
    ``max_gap_periods`` periods, the capture was unhealthy or not complete, the
    receiver's log was incomplete, or the instruments contradict each other.
    A test should assert it before asserting on any absence.
    """

    model_config = ConfigDict(frozen=True)

    period: float
    max_gap_periods: float
    clock: TimeBase = Field(
        default="monotonic",
        description="The clock of window_start, window_end, the gaps and between(): the "
        "stream's CLOCK_MONOTONIC, or the capture's when correlated with a clock map.",
    )
    fates: tuple[Fate, ...]
    gaps: tuple[Gap, ...]
    window_start: float | None = Field(description="Start of the first attempt considered.")
    window_end: float | None = Field(description="Start of the last attempt considered.")
    problems: tuple[str, ...] = Field(
        default=(), description="Why the window is inconclusive, apart from the gaps."
    )
    contradictions: tuple[str, ...] = ()
    cut: str | None = Field(
        default=None,
        description="The stream log's cut (StreamLog.cut): its machine ended the stream, and "
        "the window ends at the last logged attempt.",
    )
    answered_locally: bool = Field(
        default=False,
        description="The caller declared that this machine itself answers the stream "
        "(correlate(answered_locally=True)): an answer the capture did not see was not "
        "taken as a sign that it is blind.",
    )
    source_mac: str | None = Field(
        default=None,
        description="The capture was read with a keep_filter(source_mac=): the absences hold "
        "for frames from this address only.",
    )
    other_mac_frames: int = Field(
        default=0,
        description="Frames that filter refused although they may be a stream's, because they "
        "came from another address (CaptureReport.keep_refused_other_mac).",
    )

    @property
    def conclusive(self) -> bool:
        return not self.gaps and not self.problems and not self.contradictions

    @property
    def orphans(self) -> list[Fate]:
        """Attempts missing from the stream's log that a packet or a receipt shows were sent."""
        return [fate for fate in self.fates if fate.orphan]

    @property
    def blind(self) -> list[Fate]:
        """Attempts nobody can judge: not seen, and started, or may have, after the last
        heartbeat of a machine that powered off (status ``unknown``). They cover no time, so
        :attr:`window_end` is before them, and they do not make the rest inconclusive."""
        return [fate for fate in self.fates if fate.status == "unknown"]

    def counts(self) -> dict[str, int]:
        """How many sequence numbers ended in each status."""
        counts: dict[str, int] = {}
        for fate in self.fates:
            counts[fate.status] = counts.get(fate.status, 0) + 1
        return counts

    def with_status(self, *statuses: FateStatus) -> list[Fate]:
        return [fate for fate in self.fates if fate.status in statuses]

    def between(self, start: float, end: float) -> Correlation:
        """The attempts that started between *start* and *end*.

        The times are on :attr:`clock`: monotonic seconds, or the capture's
        clock for a correlation made with a clock map. A gap is reported where
        the stream did not cover the interval: before the first attempt in it,
        after the last one, between two of them, or over the whole interval
        when no attempt started in it.

        On the capture's clock an attempt is in the interval only if its whole
        uncertainty is. One whose uncertainty crosses *start* or *end* cannot
        be placed on either side, and makes the result inconclusive.
        """
        if end < start:
            raise ValueError("end is before start")
        if self.clock == "capture":
            return self._between_capture(start, end)
        limit = self.max_gap_periods * self.period
        problems = list(self.problems)
        fates = tuple(
            fate
            for fate in self.fates
            if (fate.started_monotonic is not None and start <= fate.started_monotonic <= end)
            or (fate.orphan and self._orphan_may_be_in(fate, start, end, problems))
        )
        times = covered_times(fates)
        gaps: list[Gap] = []
        if not times:
            gaps.append(Gap(start=start, end=end, after_seq=None, before_seq=None))
        else:
            first_seq, first, _ = times[0]
            last_seq, last, _ = times[-1]
            if first - start > limit:
                gaps.append(Gap(start=start, end=first, after_seq=None, before_seq=first_seq))
            gaps.extend(gaps_between(times, limit))
            if end - last > limit:
                gaps.append(Gap(start=last, end=end, after_seq=last_seq, before_seq=None))
        # Sequence numbers missing from the log cannot be placed in time, so a
        # log with holes keeps its problem (in ``problems``) here too.
        return self.model_copy(
            update={
                "fates": fates,
                "gaps": tuple(gaps),
                "window_start": start,
                "window_end": end,
                "problems": tuple(problems),
            }
        )

    def _orphan_may_be_in(
        self, orphan: Fate, start: float, end: float, problems: list[str]
    ) -> bool:
        """Whether *orphan*, which has no start time, may have started in [start, end].

        Attempts start in sequence order, so it started between the logged
        attempts around it. If that span meets the interval, it is kept, and
        the interval is inconclusive: the orphan cannot be placed on either side.
        """
        before = [f.started_monotonic for f in self.fates if f.seq < orphan.seq]
        after = [f.started_monotonic for f in self.fates if f.seq > orphan.seq]
        low = max((t for t in before if t is not None), default=float("-inf"))
        high = min((t for t in after if t is not None), default=float("inf"))
        if high < start or low > end:
            return False
        problems.append(
            f"seq {orphan.seq} was seen with no logged attempt, so no start time: it may "
            "have started in this interval"
        )
        return True

    def _between_capture(self, start: float, end: float) -> Correlation:
        limit = self.max_gap_periods * self.period
        fates: list[Fate] = []
        problems = list(self.problems)
        for fate in self.fates:
            if fate.capture_time is None or fate.capture_uncertainty is None:
                continue  # unplaced attempts are already a problem of the whole correlation
            low = fate.capture_time - fate.capture_uncertainty
            high = fate.capture_time + fate.capture_uncertainty
            if high < start or low > end:
                continue
            if low < start or high > end:
                edge = start if low < start else end
                problems.append(
                    f"seq {fate.seq} started at {fate.capture_time:.6f} \u00b1 "
                    f"{fate.capture_uncertainty:.6f}s on the capture clock: across the edge "
                    f"{edge:.6f}, so it cannot be placed on either side"
                )
                continue
            fates.append(fate)
        spans = capture_spans(fates)
        gaps: list[Gap] = []
        if not spans:
            gaps.append(Gap(start=start, end=end, after_seq=None, before_seq=None))
        else:
            first_seq, _, first_high = spans[0]
            last_seq, last_low, _ = spans[-1]
            if first_high - start > limit:
                gaps.append(Gap(start=start, end=first_high, after_seq=None, before_seq=first_seq))
            gaps.extend(capture_gaps_between(spans, limit))
            if end - last_low > limit:
                gaps.append(Gap(start=last_low, end=end, after_seq=last_seq, before_seq=None))
        return self.model_copy(
            update={
                "fates": tuple(fates),
                "gaps": tuple(gaps),
                "window_start": start,
                "window_end": end,
                "problems": tuple(problems),
            }
        )

    def describe(self) -> str:
        parts = [f"{len(self.fates)} attempt(s)"]
        parts += [f"{status}: {n}" for status, n in sorted(self.counts().items())]
        orphans = self.orphans
        if orphans:
            parts.append(
                f"{len(orphans)} seen with no logged attempt (seq "
                + ", ".join(str(f.seq) for f in orphans[:5])
                + (", ..." if len(orphans) > 5 else "")
                + ")"
            )
        if self.blind:
            parts.append(
                f"{len(self.blind)} not judged: after the last heartbeat before the power-off"
            )
        if self.cut:
            parts.append(f"cut: {self.cut}")
        if self.answered_locally:
            parts.append(
                "declared as answered by this machine: an absence holds for the captured "
                "link, and nothing here shows that it is the way out"
            )
        if self.source_mac is not None:
            parts.append(
                f"only frames from {self.source_mac} were judged"
                + (
                    f": {self.other_mac_frames} more came from another address"
                    if self.other_mac_frames
                    else ""
                )
            )
        if self.gaps:
            parts.append(
                "gaps: "
                + ", ".join(
                    f"{gap.seconds:.3f}s after seq {gap.after_seq}"
                    + (f" ({gap.suspended:.3f}s suspended)" if gap.suspended else "")
                    for gap in self.gaps
                )
            )
        parts += [f"INCONCLUSIVE: {problem}" for problem in self.problems]
        parts += [f"CONTRADICTION: {problem}" for problem in self.contradictions]
        return "; ".join(parts)


def gaps_between(times: list[tuple[int, float, float | None]], limit: float) -> list[Gap]:
    """Gaps longer than *limit* seconds between consecutive ``(seq, monotonic, boottime)``.

    The time elapsed between two attempts is measured on CLOCK_BOOTTIME when
    both have it, so a suspend, which CLOCK_MONOTONIC does not count, is a gap
    too, with its length in :attr:`Gap.suspended`.
    """
    gaps = []
    for (seq_a, a, boot_a), (seq_b, b, boot_b) in itertools.pairwise(times):
        elapsed = b - a
        suspended = 0.0
        if boot_a is not None and boot_b is not None:
            suspended = (boot_b - boot_a) - elapsed
            suspended = suspended if suspended > _SUSPEND_NOISE else 0.0
        if elapsed + suspended > limit:
            gaps.append(Gap(start=a, end=b, after_seq=seq_a, before_seq=seq_b, suspended=suspended))
    return gaps


_T = TypeVar("_T")


def edge_gaps(
    every: list[_T], covering: list[_T], between: Callable[[list[_T]], list[Gap]]
) -> list[Gap]:
    """The gaps before the first and after the last *covering* attempt, out of *every* one logged."""
    if not covering:
        return []
    before = between([every[0], covering[0]]) if every[0] != covering[0] else []
    after = between([covering[-1], every[-1]]) if every[-1] != covering[-1] else []
    return [g.model_copy(update={"after_seq": None}) for g in before] + [
        g.model_copy(update={"before_seq": None}) for g in after
    ]


def covered_times(
    fates: Iterable[Fate], *, every: bool = False
) -> list[tuple[int, float, float | None]]:
    """``(seq, monotonic, boottime)`` of the attempts that cover time (of all, with
    *every*), in time order."""
    return sorted(
        (
            (fate.seq, fate.attempt.started_monotonic, fate.attempt.started_boottime)
            for fate in fates
            if fate.attempt and (every or fate.covers)
        ),
        key=lambda triple: triple[1],
    )


def capture_spans(fates: Iterable[Fate], *, every: bool = False) -> list[tuple[int, float, float]]:
    """``(seq, earliest, latest)`` on the capture clock of the placed attempts that
    ran (of all, with *every*), in time order: each attempt's capture time widened by its
    uncertainty. A gap is a pause of the stream, so those that are unknown are here too."""
    return sorted(
        (
            (
                fate.seq,
                fate.capture_time - fate.capture_uncertainty,
                fate.capture_time + fate.capture_uncertainty,
            )
            for fate in fates
            if (fate.ran or (every and fate.attempt is not None))
            and fate.capture_time is not None
            and fate.capture_uncertainty is not None
        ),
        key=lambda span: span[1],
    )


def capture_gaps_between(spans: list[tuple[int, float, float]], limit: float) -> list[Gap]:
    """Gaps longer than *limit* between consecutive *spans*, measured so that an
    uncertainty can only lengthen a gap, never hide one."""
    return [
        Gap(start=low_a, end=high_b, after_seq=seq_a, before_seq=seq_b)
        for (seq_a, low_a, _), (seq_b, _, high_b) in itertools.pairwise(spans)
        if high_b - low_a > limit
    ]
