# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
Placing a sender's clock on a capture's clock, from clocked beacons.

A stream that runs elsewhere, in a VM for instance, logs its attempts on that
machine's clocks. A capture written by someone else, for instance QEMU, has
its own. A clocked beacon is seen in the capture at a known capture time, and
it carries the sender's ``CLOCK_BOOTTIME`` read just before and just after it
was sent. Each beacon gives the offset between the two clocks to within that
before/after bracket. :class:`ClockMap` combines them, one boot at a time.

``CLOCK_BOOTTIME`` is used rather than ``CLOCK_MONOTONIC`` because it keeps
counting while the machine is suspended, as the capturing host's clock does.
A reboot starts both clocks again, so a mapping is only valid for the boot
its beacons came from.

The map never guesses. A time is mapped only when the boot has a mapping and
the time lies between that boot's first and last beacon, or, with
:meth:`ClockMap.from_report`, between the last one and the machine's power-off;
anything else is ``None``. In particular, a boot with a single beacon maps only the instant
of that beacon.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field

from nse.models.capture_report import BeaconSighting, CaptureReport


class MappedTime(BaseModel):
    """A time on the capture's clock, and how far from the truth it may be."""

    model_config = ConfigDict(frozen=True)

    time: float = Field(description="Seconds on the capture's clock.")
    uncertainty: float = Field(ge=0, description="The truth is within this many seconds.")


class BootClock(BaseModel):
    """The offset from one boot's CLOCK_BOOTTIME to the capture's clock."""

    model_config = ConfigDict(frozen=True)

    boot_id: str
    offset: float = Field(description="capture time = boottime + offset.")
    uncertainty: float = Field(
        ge=0,
        description="The widest before/after bracket of a beacon, plus the spread between "
        "the offsets the beacons give.",
    )
    beacons: int = Field(ge=1, description="Bracketed beacons this offset rests on.")
    first_boottime: float = Field(description="CLOCK_BOOTTIME just before the first beacon.")
    last_boottime: float = Field(description="CLOCK_BOOTTIME just after the last beacon.")
    sent: tuple[tuple[float, float], ...] = Field(
        default=(),
        description="Each beacon's CLOCK_BOOTTIME just after it was sent, and the capture "
        "time it was seen at, in sending order.",
    )
    ended_at: float | None = Field(
        default=None,
        description="When the machine powered off, on the capture's clock, if a report "
        "vouches for it: the map covers the time from the last beacon to it too.",
    )

    def covers(self, boottime: float) -> bool:
        """*boottime* lies between this boot's first and last beacon."""
        return self.first_boottime <= boottime <= self.last_boottime

    def place(self, boottime: float) -> MappedTime | None:
        """*boottime* on the capture's clock; None where the map does not reach."""
        time = boottime + self.offset
        if self.covers(boottime):
            return MappedTime(time=time, uncertainty=self.uncertainty)
        if self.ended_at is None or not self.last_boottime < boottime or time > self.ended_at:
            return None
        # No later beacon bounds the offset there: allow it to move as much again.
        return MappedTime(time=time, uncertainty=2 * self.uncertainty)


class ClockMap(BaseModel):
    """Offsets from each sender boot's clock to the capture's clock."""

    model_config = ConfigDict(frozen=True)

    boots: tuple[BootClock, ...] = ()
    problems: tuple[str, ...] = Field(
        default=(), description="Beacons that could not be used, and boots mapped only weakly."
    )

    @classmethod
    def from_beacons(cls, sightings: Iterable[BeaconSighting]) -> ClockMap:
        """The map the clocked beacons among *sightings* support.

        A beacon is used only when its follow-up was seen too, so that its
        sending time is bracketed, and only when it was seen once: anything on
        the link can send a token again with other clocks. For each boot, the offset is the midpoint of
        the range the beacons give, and its uncertainty is the widest bracket
        plus the spread of the beacons' offsets.
        """
        problems: list[str] = []
        by_boot: dict[str, list[tuple[float, float, float]]] = {}
        sightings = list(sightings)
        times_seen = Counter(sighting.token for sighting in sightings)
        problems += [
            f"beacon token {token[:8]} was seen {count} times: none of them is used"
            for token, count in times_seen.items()
            if count > 1
        ]
        for sighting in sightings:
            if times_seen[sighting.token] > 1:
                continue
            clock = sighting.clock
            if clock is None:
                problems.append(f"beacon {sighting.label!r} carries no clock")
                continue
            if clock.boottime_after is None:
                problems.append(
                    f"beacon {sighting.label!r}: its follow-up was not seen, so its sending "
                    "time is not bracketed"
                )
                continue
            before, after = clock.boottime_before, clock.boottime_after
            if after < before:
                problems.append(f"beacon {sighting.label!r}: its clock ran backwards")
                continue
            by_boot.setdefault(clock.boot_id, []).append((sighting.seen_at, before, after))
        boots = []
        for boot_id, beacons in by_boot.items():
            offsets = [seen - (before + after) / 2 for seen, before, after in beacons]
            bracket = max(after - before for _, before, after in beacons)
            spread = max(offsets) - min(offsets)
            if len(beacons) == 1:
                problems.append(
                    f"boot {boot_id[:8]}: a single beacon, so the map covers only its instant"
                )
            boots.append(
                BootClock(
                    boot_id=boot_id,
                    offset=(max(offsets) + min(offsets)) / 2,
                    uncertainty=bracket + spread,
                    beacons=len(beacons),
                    first_boottime=min(before for _, before, _ in beacons),
                    last_boottime=max(after for _, _, after in beacons),
                    sent=tuple(sorted((after, seen) for seen, _, after in beacons)),
                )
            )
        return cls(boots=tuple(boots), problems=tuple(problems))

    @classmethod
    def from_report(cls, report: CaptureReport) -> ClockMap:
        """The map *report* supports: its beacons, and the heartbeats of a power-off.

        When the power-off closes the window (``terminal.problems`` is empty), the
        map of the boot it ended reaches to it, past the last heartbeat. A time
        there is placed with twice the uncertainty.
        """
        terminal = report.terminal
        beats = () if terminal is None else terminal.heartbeats
        clock = cls.from_beacons([*report.beacons_seen, *beats])
        times_seen = Counter(beat.token for beat in beats)
        once = [beat.clock for beat in beats if beat.clock and times_seen[beat.token] == 1]
        last = once[-1] if once else None
        if terminal is None or terminal.problems or last is None:
            return clock
        return clock.model_copy(
            update={
                "boots": tuple(
                    boot.model_copy(update={"ended_at": terminal.at})
                    if boot.boot_id == last.boot_id
                    else boot
                    for boot in clock.boots
                )
            }
        )

    def boot(self, boot_id: str | None) -> BootClock | None:
        """The mapping for *boot_id*, or None."""
        for boot in self.boots:
            if boot.boot_id == boot_id:
                return boot
        return None

    def not_before(self, boot_id: str | None, boottime: float | None) -> float | None:
        """The capture time before which nothing sent at *boottime* of boot *boot_id* was seen.

        It is the capture time of the last beacon of that boot that was
        certainly sent before *boottime* (its follow-up's clock is no later):
        a packet sent after it cannot have been captured before it. None when
        no such beacon is known.
        """
        boot = self.boot(boot_id)
        if boot is None or boottime is None:
            return None
        seen = [at for after, at in boot.sent if after <= boottime]
        return max(seen) if seen else None

    def to_capture(self, boot_id: str | None, boottime: float | None) -> MappedTime | None:
        """*boottime* of boot *boot_id* on the capture's clock; None if it cannot be placed."""
        boot = self.boot(boot_id)
        return None if boot is None or boottime is None else boot.place(boottime)


class EventMark(BaseModel):
    """A moment in the observed machine, on the clocks its beacons carry.

    The machine records it where the moment happens: the beacon agent prints
    it with the plan ``{"mark": LABEL}``, or a program prints the same JSON line
    itself (see ``nse/_agents/beacon.py``'s ``mark()``, standard library only)::

        {"event": "mark", "label": "release", "boot_id": "...",
         "boottime": 1234.5, "monotonic": 1230.1}

    :class:`ClockMap` places it on the capture's clock through ``boot_id`` and
    ``boottime``, as it places a stream's attempts.
    """

    model_config = ConfigDict(frozen=True)

    label: str
    boot_id: str = Field(description="/proc/sys/kernel/random/boot_id of the machine.")
    boottime: float = Field(description="CLOCK_BOOTTIME, in seconds, at the moment.")
    monotonic: float | None = Field(
        default=None, description="CLOCK_MONOTONIC at the same moment, if recorded."
    )

    @classmethod
    def parse(cls, output: bytes | str, label: str | None = None) -> EventMark:
        """The last mark in *output* (with *label*, if given).

        Give it the output of the program that marks the moment and of nothing
        else: whoever can write a later line there can move the event.
        A line may carry text before the JSON object, such as a log prefix.
        ``ValueError`` when there is none: a missing mark is never a default.
        """
        text = output.decode(errors="replace") if isinstance(output, bytes) else output
        for line in reversed(text.splitlines()):
            start = line.find("{")
            if start < 0:
                continue
            try:
                event = json.loads(line[start:])
            except ValueError:
                continue
            if not isinstance(event, dict) or event.get("event") != "mark":
                continue
            if label is not None and event.get("label") != label:
                continue
            return cls.model_validate({k: v for k, v in event.items() if k != "event"})
        raise ValueError(
            "no event mark"
            + (f" labelled {label!r}" if label is not None else "")
            + " in the output"
        )
