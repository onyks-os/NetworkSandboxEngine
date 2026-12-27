# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Did any traffic go out before (or after) a moment inside the observed machine?

A failover, a killswitch, a VPN going down, a firewall reload: each is a moment
X in the machine under test, and the question is whether a stream's frames were
on the wire on the wrong side of X. The machine records X as an
:class:`~nse.models.clock.EventMark`, on the clocks its beacons carry; a
:class:`~nse.models.clock.ClockMap` from those beacons places it on the
capture's clock, to within an uncertainty. :func:`ordering` then splits the
stream's frames around it::

    mark = EventMark.parse(guest_output, label="release")
    clock = ClockMap.from_beacons(report.beacons_seen)
    verdict = ordering(report, packets, mark, [udp_log, tcp_log], clock=clock,
                       window=(opened, closed))
    assert verdict.status == "pass", verdict.describe()

It fails closed, like the rest of NSE: a verdict it cannot vouch for is
``"inconclusive"``, never ``"pass"``.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from nse.formats.ip import classify
from nse.models.capture_report import Beacon, CaptureReport, partial_sample
from nse.models.clock import ClockMap, EventMark, MappedTime
from nse.models.stream import StreamLog

__all__ = ["Ordering", "ordering"]

Side = Literal["before", "after"]
OrderingStatus = Literal["pass", "fail", "inconclusive"]

_DEFAULT_MAX_GAP_PERIODS = 3.0


@dataclass(frozen=True)
class Ordering:
    """Where a stream's frames fell around an event, and whether that can be vouched for.

    ``status`` is ``"fail"`` when a frame is certainly on the forbidden side
    (*side* of the event, by more than the clock's uncertainty), or when
    ``require_allowed`` was asked and no frame is on the other side (the
    capture is not measuring). It is ``"inconclusive"`` when anything else
    stops the absence from being vouched for; ``reasons`` says what. Frame
    lists hold the packets themselves, with their capture ``time``.
    """

    status: OrderingStatus
    side: Side
    event: MappedTime | None
    before: tuple[Any, ...]
    after: tuple[Any, ...]
    near: tuple[Any, ...]
    attempts: int
    reasons: tuple[str, ...]

    @property
    def forbidden(self) -> tuple[Any, ...]:
        """The frames certainly on the side the event forbids."""
        return self.before if self.side == "before" else self.after

    def describe(self) -> str:
        where = (
            "not placed"
            if self.event is None
            else f"at {self.event.time:.6f} ± {self.event.uncertainty:.6f}"
        )
        return (
            f"{self.status.upper()}: no frame {self.side} the event ({where}); "
            f"{len(self.before)} certainly before, {len(self.after)} certainly after, "
            f"{len(self.near)} within the uncertainty; {self.attempts} attempt(s) {self.side} it"
            + "".join(f"; {reason}" for reason in self.reasons)
        )


def ordering(
    report: CaptureReport,
    packets: Iterable[Any],
    mark: EventMark | None,
    streams: Sequence[StreamLog],
    *,
    clock: ClockMap,
    side: Side = "before",
    keep: Callable[[Any], bool] | None = None,
    window: tuple[Beacon | str, Beacon | str] | None = None,
    max_gap_periods: float = _DEFAULT_MAX_GAP_PERIODS,
    require_allowed: bool = True,
) -> Ordering:
    """Judge that no frame of *streams* was on the wire *side* the event *mark*.

    *packets* are the capture's, as ``CaptureReport.from_pcap`` or a live
    capture returns them (``time`` on the capture's clock, ``nse_index`` for
    *window*). The frames judged are those *keep* accepts (all, by default),
    and, with *window* (two beacons or their tokens), only those read between
    them: the phase the streams ran in. The event must then lie between the
    beacons too, and only attempts made between them count as tests.

    *streams* are the logs of the streams that ran across the event, on the
    machine that recorded *mark*. They prove the forbidden side was tested:
    each must be complete, from the mark's boot, and have attempts on that
    side with no pause longer than *max_gap_periods* periods, up to the event
    (or from it, for ``side="after"``). An attempt that ``could_not_run``
    tested nothing.

    *require_allowed* (the default) makes a verdict without any frame on the
    other side a failure: the stream did not get through even when allowed,
    so the capture, or the path, is not measuring.
    """
    frames, reasons = _frames(report, packets, keep, window)
    if mark is None:
        return _verdict("inconclusive", side, None, [], 0, ["no event mark"])
    event = clock.to_capture(mark.boot_id, mark.boottime)
    if event is None:
        reason = (
            f"the event cannot be placed on the capture's clock: no beacon of boot "
            f"{mark.boot_id} brackets boottime {mark.boottime:.6f}"
        )
        return _verdict("inconclusive", side, None, frames, 0, [reason, *reasons])

    before, after, near = [], [], []
    for frame in frames:
        offset = float(frame.time) - event.time
        if offset < -event.uncertainty:
            before.append(frame)
        elif offset > event.uncertainty:
            after.append(frame)
        else:
            near.append(frame)
    forbidden, allowed = (before, after) if side == "before" else (after, before)

    phase = None if window is None else _phase(report, window)
    if phase is not None and not (
        phase[0] <= event.time - event.uncertainty and event.time + event.uncertainty <= phase[1]
    ):
        reasons.append("the event was not between the window's beacons")

    # After a power-off's last heartbeat nothing shows that the guest is captured.
    beaten = report.terminal.last_heartbeat_at if report.terminal is not None else None
    if beaten is not None and event.time + event.uncertainty > beaten:
        reasons.append("the event was after the last heartbeat before the power-off")

    def inside(boottime: float) -> bool:
        if phase is None and beaten is None:
            return True
        at = clock.to_capture(mark.boot_id, boottime)
        if at is None or (beaten is not None and at.time + at.uncertainty > beaten):
            return False
        return phase is None or phase[0] <= at.time <= phase[1]

    attempts, stream_reasons = _tested(streams, mark, side, max_gap_periods, inside)
    reasons += _capture_doubts(report) + stream_reasons
    if near:
        reasons.append(f"{len(near)} frame(s) within {event.uncertainty:.6f} s of the event")

    if forbidden:
        lead = min(abs(float(f.time) - event.time) for f in forbidden)
        reasons.insert(
            0, f"{len(forbidden)} frame(s) on the wire {side} the event, by {lead:.3f} s or more"
        )
        status: OrderingStatus = "fail"
    elif reasons:
        status = "inconclusive"
    elif require_allowed and not allowed:
        other = "after" if side == "before" else "before"
        reasons.append(f"no frame {other} the event either: the capture is not measuring")
        status = "fail"
    else:
        status = "pass"
    return Ordering(
        status=status,
        side=side,
        event=event,
        before=tuple(before),
        after=tuple(after),
        near=tuple(near),
        attempts=attempts,
        reasons=tuple(reasons),
    )


def _verdict(
    status: OrderingStatus,
    side: Side,
    event: MappedTime | None,
    frames: list[Any],
    attempts: int,
    reasons: list[str],
) -> Ordering:
    return Ordering(status, side, event, (), (), tuple(frames), attempts, tuple(reasons))


def _frames(
    report: CaptureReport,
    packets: Iterable[Any],
    keep: Callable[[Any], bool] | None,
    window: tuple[Beacon | str, Beacon | str] | None,
) -> tuple[list[Any], list[str]]:
    frames = list(packets)
    reasons = []
    if window is not None:
        inside = report.between(frames, *window)
        if inside is None:
            reasons.append("the window's beacons were not both seen, once each, in order")
        else:
            frames = inside
    if keep is not None:
        refused = [f for f in frames if not keep(f)]
        unreadable = sum(1 for f in refused if classify(f).unparsed)
        if unreadable:
            reasons.append(f"keep refused {unreadable} frame(s) that could not be read")
        gone = {id(f) for f in refused}
        frames = [f for f in frames if id(f) not in gone]
    return frames, reasons


def _phase(
    report: CaptureReport, window: tuple[Beacon | str, Beacon | str]
) -> tuple[float, float] | None:
    """When the beacons of *window* were captured; None unless each was seen once."""
    times = []
    for beacon in window:
        token = beacon if isinstance(beacon, str) else beacon.token
        seen = [sighting.seen_at for sighting in report.beacons_seen if sighting.token == token]
        if len(seen) != 1:
            return None
        times.append(seen[0])
    return times[0], times[1]


def _capture_doubts(report: CaptureReport) -> list[str]:
    doubts = []
    if not report.instrument_healthy:
        doubts.append(
            f"the capture is not healthy: {report.termination}, errors {list(report.errors)}"
        )
    if report.beacons_missing:
        doubts.append(f"beacons missing {report.beacons_missing}")
    if report.beacons_unexpected:
        doubts.append(
            f"{report.beacons_unexpected} beacon frame(s) with a token no expected beacon has: "
            "their bytes were not judged (expect() them if another capture sent them)"
        )
    if report.keep_refused_unread:
        doubts.append(f"keep refused {report.keep_refused_unread} frame(s) that could not be read")
    partial = partial_sample(report)
    if partial is not None:
        doubts.append(partial)
    if report.window_complete is not True:
        doubts.append(
            f"the capture cannot vouch for an absence (window_complete={report.window_complete})"
        )
    return doubts


def _tested(
    streams: Sequence[StreamLog],
    mark: EventMark,
    side: Side,
    max_gap_periods: float,
    inside: Callable[[float], bool],
) -> tuple[int, list[str]]:
    """How many attempts ran on the forbidden side, *inside* the window judged, and why
    that side may not be covered."""
    if not streams:
        return 0, ["no stream log: nothing shows the forbidden side was tested"]
    tested, reasons = 0, []
    for log in streams:
        name = f"stream {log.stream_id}"
        reasons += [f"{name}: {problem}" for problem in log.problems]
        if not log.complete:
            reasons.append(f"{name}: its log is not complete")
        if log.boot_id != mark.boot_id:
            reasons.append(f"{name} ran in boot {log.boot_id}, the event in {mark.boot_id}")
            continue
        ran = [a for a in log.attempts if a.result.outcome != "could_not_run"]
        if any(a.started_boottime is None for a in ran):
            reasons.append(f"{name}: attempts without CLOCK_BOOTTIME cannot be placed")
            continue
        starts = sorted(a.started_boottime for a in ran if a.started_boottime is not None)
        if side == "before":
            on_side = [s for s in starts if s < mark.boottime and inside(s)]
            edges = [*on_side, mark.boottime]
        else:
            on_side = [s for s in starts if s > mark.boottime and inside(s)]
            edges = [mark.boottime, *on_side]
        if not on_side:
            reasons.append(f"{name} made no attempt {side} the event: that side was not tested")
            continue
        longest = max(b - a for a, b in itertools.pairwise(edges))
        if longest > max_gap_periods * log.period:
            reasons.append(
                f"{name} went {longest:.3f} s without an attempt {side} the event "
                f"(more than {max_gap_periods:g} periods)"
            )
        tested += len(on_side)
    return tested, reasons
