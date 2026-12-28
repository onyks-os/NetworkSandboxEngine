# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
CaptureReport: what a packet capture could see, what it saw, and how it ended.

An empty packet list cannot tell "nothing matched" apart from "the instrument was
not working". The report carries the evidence needed to tell them apart. It
describes the **instrument**; whether that evidence is sufficient for a given
assertion (for example a positive control on the same path) is decided by the
test, never by the report.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from nse.formats.beacon import BeaconFrame

Termination = Literal[
    "stopped",  # stop requested and the capture loop drained and exited in time
    "limit_reached",  # the capture ended itself at max_packets or max_duration
    "start_failed",  # the backend could not be armed; see start_failure
    "start_timeout",  # the backend did not confirm readiness before the deadline
    "start_cancelled",  # the caller cancelled start(); resources were released
    "backend_terminated",  # the capture loop ended before stop was requested
    "stop_timeout",  # the capture loop did not exit before the stop deadline
]

StartFailure = Literal[
    "interface_missing",
    "filter_invalid",
    "permission_denied",
    "backend_unavailable",
    "backend_error",
    "output_unavailable",  # the PCAP file could not be created (exists, no permission, ...)
]

OutputMode = Literal["memory", "file"]

CaptureSource = Literal["live", "pcap_file"]

LimitName = Literal[
    "max_packets",
    "max_duration",
    "max_file_bytes",
    "max_stored_packets",
    "max_stored_bytes",
]

#: Size of the PCAP global header; a PCAP file is never smaller.
PCAP_HEADER_BYTES = 24
#: Size of each PCAP record header, written before the packet bytes.
PCAP_RECORD_HEADER_BYTES = 16

#: Limits that only bound the in-memory sample when the record is the file.
_SAMPLE_LIMITS: frozenset[str] = frozenset({"max_stored_packets", "max_stored_bytes"})


class CaptureLimits(BaseModel):
    """Bounds on how long a capture runs and how much it keeps.

    Every limit is optional; ``None`` means unbounded. Reaching a limit is never
    silent: it is listed in :attr:`CaptureReport.limits_reached` and, unless it
    only bounds the in-memory sample of a file capture, it makes
    :attr:`CaptureReport.window_complete` ``False``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_packets: int | None = Field(
        default=None,
        gt=0,
        description="The capture ends itself after reading this many packets "
        "(termination 'limit_reached'); later packets are not read.",
    )
    max_duration: float | None = Field(
        default=None,
        gt=0,
        allow_inf_nan=False,
        description="The capture ends itself this many seconds after readiness, after "
        "draining what was already queued (termination 'limit_reached').",
    )
    max_file_bytes: int | None = Field(
        default=None,
        ge=PCAP_HEADER_BYTES,
        description="File mode only. The first packet that would grow the PCAP file past "
        "this size, and every packet after it, is counted but not written: the file "
        "stays a readable prefix of the capture.",
    )
    max_stored_packets: int | None = Field(
        default=None,
        ge=0,
        description="Keep at most this many packets in memory. Later packets are counted "
        "(and written, in file mode) but not kept.",
    )
    max_stored_bytes: int | None = Field(
        default=None,
        ge=0,
        description="Keep at most this many bytes of packet data in memory. The first "
        "packet that would exceed it, and every packet after it, is not kept.",
    )


class SenderClock(BaseModel):
    """The sender's clocks around one clocked (version 2) beacon.

    The beacon frame carries the values read just before it was sent; its
    follow-up frame carries those read just after. Until the follow-up is seen
    the ``*_after`` fields are None, and the sending time is not bracketed.
    """

    model_config = ConfigDict(frozen=True)

    boot_id: str = Field(description="The sender's /proc/sys/kernel/random/boot_id.")
    monotonic_before: float = Field(description="CLOCK_MONOTONIC just before sending, seconds.")
    boottime_before: float = Field(description="CLOCK_BOOTTIME just before sending, seconds.")
    monotonic_after: float | None = Field(
        default=None, description="CLOCK_MONOTONIC just after sending; None without a follow-up."
    )
    boottime_after: float | None = Field(
        default=None, description="CLOCK_BOOTTIME just after sending; None without a follow-up."
    )

    @property
    def bracketed(self) -> bool:
        """Both sides of the send are known."""
        return self.monotonic_after is not None and self.boottime_after is not None


class Beacon(BaseModel):
    """A beacon frame that was sent: a marker the capture is expected to see.

    A beacon is a non-IP Ethernet frame (EtherType 0x88B5, IEEE 802 local
    experimental) carrying a random token and a label. No firewall rule for IP
    traffic touches it, so seeing it proves only that the capture was reading
    that link at that moment. Two beacons around a window, both seen, prove the
    capture was open for all of it.
    """

    model_config = ConfigDict(frozen=True)

    label: str
    token: str = Field(description="32 hex digits, unique to this beacon.")
    iface: str = Field(description="Interface the frame was sent from.")
    netns: str | None = Field(description="Namespace of that interface; None for NSE's own.")
    sent_at: float = Field(description="Unix time the frame was sent.")
    sent_monotonic: float = Field(description="time.monotonic() when the frame was sent.")
    clock: SenderClock | None = Field(
        default=None, description="The sender's clocks, for a clocked beacon; None otherwise."
    )
    mac: str | None = Field(
        default=None,
        description="Source MAC the frame was sent from (aa:bb:...); None if the sender "
        "did not say (an agent older than NSE 2.8.0).",
    )


class BeaconSighting(BaseModel):
    """A beacon frame the capture read."""

    model_config = ConfigDict(frozen=True)

    label: str
    token: str
    seen_at: float = Field(description="Unix time the capture read it.")
    index: int = Field(description="How many frames the capture had read before it.")
    mac: str | None = Field(
        default=None, description="Source MAC of the frame as read (aa:bb:...)."
    )
    clock: SenderClock | None = Field(
        default=None,
        description="The sender's clocks a clocked beacon carried (and its follow-up, "
        "if seen); None for a version 1 beacon.",
    )


class TerminalEvent(BaseModel):
    """The end of a window that no closing beacon can mark: the machine powered off, or reset.

    The guest sent heartbeats, beacons every ``heartbeat_interval`` seconds,
    until it died, and the window ends at an event seen from outside it, on
    the capture's clock. It vouches for the window only when :attr:`problems`
    is empty; even then the last :attr:`blind_interval` seconds before the
    event were not covered by a heartbeat.
    """

    model_config = ConfigDict(frozen=True)

    event: str = Field(description="What ended the window, e.g. QEMU's SHUTDOWN QMP event.")
    at: float = Field(description="When it happened on the capture's clock, at the latest.")
    clock_error: float = Field(ge=0, description="Seconds by which *at* may be too late.")
    heartbeat_interval: float = Field(description="Seconds the guest waited between heartbeats.")
    max_gap: float = Field(
        description="Longest gap allowed between heartbeats, and before the event."
    )
    heartbeats_seen: int = Field(ge=0, description="Heartbeats the capture read.")
    last_heartbeat_at: float | None = Field(
        default=None,
        description="When the capture read the last heartbeat, on its clock; None if none.",
    )
    largest_gap: float | None = Field(
        default=None,
        description="Longest time between two heartbeats read, or the last one and the event.",
    )
    frames_after: int = Field(ge=0, description="Frames the capture read after the event.")
    heartbeats: tuple[BeaconSighting, ...] = Field(
        default=(),
        repr=False,
        description="Every heartbeat frame the capture read, in order: a token that is there "
        "twice was repeated or forged. ClockMap.from_report() places the guest's clock by them.",
    )
    survive_final_kill: bool = Field(
        default=False,
        description="The guest's systemd was told to leave the heartbeats alive when it kills "
        "what is left at the end of a shutdown (SurviveFinalKillSignal, systemd 255). If "
        "False, they may have died well before the machine did.",
    )
    problems: list[str] = Field(
        default_factory=list, description="Why the event cannot close the window; empty if it can."
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def blind_interval(self) -> float | None:
        """Seconds between the last heartbeat read and the event, at most: the claim is
        "nothing left, apart from at most this long before power-off"."""
        return None if self.last_heartbeat_at is None else self.at - self.last_heartbeat_at

    @property
    def began_at(self) -> float | None:
        """When the first heartbeat was captured: NSE asks for the shutdown right after it."""
        return self.heartbeats[0].seen_at if self.heartbeats else None


class CaptureReport(BaseModel):
    """Result of one capture session, produced once and shared by stop()/stop_report()."""

    model_config = ConfigDict(frozen=True)

    source: CaptureSource = Field(
        default="live",
        description="'live' for a capture NSE ran; 'pcap_file' for a file it only read "
        "(CaptureReport.from_pcap), whose kernel counters are unknown.",
    )
    iface: str = Field(description="Interface the capture was armed on.")
    netns: str | None = Field(
        default=None,
        description="Network namespace holding the interface; None for the namespace NSE runs in.",
    )
    requested_filter: str | None = Field(description="Filter passed by the caller, if any.")
    effective_filter: str = Field(description="BPF expression actually attached in the kernel.")
    default_filter_replaced: bool = Field(
        description="True when the caller's filter replaced DEFAULT_FILTER instead of narrowing it."
    )
    backend: str = Field(description="Capture backend, e.g. 'scapy-l2listen'.")
    backend_version: str = Field(description="Version of the backend library.")
    output_mode: OutputMode = Field(
        default="memory",
        description="'memory': the record is the packet list returned by stop(). 'file': "
        "the record is the PCAP artifact; memory only holds a bounded sample.",
    )
    limits: CaptureLimits = Field(
        default_factory=CaptureLimits,
        description="Limits in force, including the defaults applied by file mode.",
    )

    termination: Termination
    start_failure: StartFailure | None = Field(
        default=None, description="Classified cause when the capture could not start."
    )
    errors: list[str] = Field(
        default_factory=list, description="Backend errors, in the order they occurred."
    )

    start_requested_at: float = Field(description="Unix time start() was called.")
    started_at: float | None = Field(
        default=None,
        description="Unix time the kernel socket was bound with its filter: from here on, "
        "matching packets are queued for the capture.",
    )
    stop_requested_at: float | None = None
    stopped_at: float | None = Field(
        default=None, description="Unix time the capture loop exited (None if it did not)."
    )

    packets_observed: int = Field(description="Packets read from the kernel socket.")
    bytes_observed: int = Field(description="Bytes of the packets read from the kernel socket.")
    packets_stored: int = Field(description="Packets kept in memory and returned by stop().")
    bytes_stored: int = Field(default=0, description="Bytes of the packets kept in memory.")
    packets_written: int | None = Field(
        default=None, description="Packets written to the PCAP file; None when no file output."
    )
    bytes_written: int | None = Field(
        default=None,
        description="Size of the PCAP file as written, headers included; None when no file output.",
    )
    artifacts: list[str] = Field(
        default_factory=list,
        description="Paths of files produced by the capture, including partial ones.",
    )
    artifact_complete: bool | None = Field(
        default=None,
        description="File mode: every packet read was written and the file was flushed and "
        "closed without error. None in memory mode.",
    )
    limits_reached: list[LimitName] = Field(
        default_factory=list, description="Limits that were reached, in the order they were hit."
    )

    kernel_packets: int | None = Field(
        default=None,
        description="Packets that passed the BPF filter after readiness, including dropped ones "
        "(PACKET_STATISTICS tp_packets). None when unavailable.",
    )
    kernel_drops: int | None = Field(
        default=None,
        description="Packets the kernel dropped because the socket buffer was full "
        "(PACKET_STATISTICS tp_drops). None when unavailable - never a guessed zero.",
    )
    stats_unavailable_reason: str | None = Field(
        default=None, description="Why kernel_packets/kernel_drops are None."
    )

    hardware_type: int | None = Field(
        default=None, description="Linux ARPHRD_* type of the interface; None if never opened."
    )
    link_type: int | None = Field(
        default=None,
        description="PCAP LINKTYPE_* of the frames read (1: Ethernet, 101: raw IP); None "
        "when the hardware type has no known mapping.",
    )
    uncaptured: list[str] = Field(
        default_factory=list,
        description="Other links of the captured machine that this capture says nothing "
        "about, when NSE knows them (nse.vm: the NICs that were not captured).",
    )
    snaplen: int | None = Field(
        default=None, description="Most bytes of one frame the capture reads; None if never opened."
    )
    required_bytes: int | None = Field(
        default=None,
        description="Bytes of each frame the caller said it needs (PCAPAsserter(required_bytes=)).",
    )
    packets_truncated: int = Field(
        default=0,
        description="Frames read at exactly snaplen bytes: possibly cut short. For a pcap "
        "file, the records holding fewer bytes than the packet had.",
    )
    beacons_expected: list[Beacon] = Field(
        default_factory=list, description="Beacons sent for this capture, in order."
    )
    beacons_seen: list[BeaconSighting] = Field(
        default_factory=list,
        description="Beacon frames the capture read, in order: only the expected ones when "
        "any is expected. They count in packets_observed but are never in the list "
        "stop() returns.",
    )
    terminal: TerminalEvent | None = Field(
        default=None,
        description="For a window closed by the machine powering off instead of a "
        "closing beacon (nse.vm.Machine.power_off): how it ended, and whether that "
        "can vouch for it.",
    )
    keep_filter: str | None = Field(
        default=None,
        description="For a pcap file whose keep= refused frames: which filter it was. "
        "'caller' for a function NSE does not know, else the name of NSE's own "
        "(StimulusStream.keep_filter). None when every packet was returned.",
    )
    keep_refused_unread: int = Field(
        default=0,
        ge=0,
        description="Of the frames keep= refused, those nobody could read "
        "(classify() says unparsed): any of them may be what a verdict looks for.",
    )
    keep_refused_other_mac: int = Field(
        default=0,
        ge=0,
        description="Of the frames keep= refused, those that only their source address told "
        "apart from a stream's (keep_filter(source_mac=)): a leak under another address is "
        "among them.",
    )
    beacons_unexpected: int = Field(
        default=0,
        ge=0,
        description="Beacon frames read whose token no expected beacon has: anything on the "
        "link can send them, so they are neither sightings nor judged packets.",
    )
    beacons_foreign: int | None = Field(
        default=None,
        description="Of those, the ones this process did not send for another capture. None "
        "when that is not known: for a file NSE only read.",
    )
    packets_short: int = Field(
        default=0,
        ge=0,
        description="Of the frames cut, those that hold fewer than required_bytes.",
    )

    @property
    def beacons_unjudged(self) -> int:
        """Beacon frames nobody accounts for: in no list of packets, and possibly forged."""
        if self.beacons_foreign is None:
            return self.beacons_unexpected
        return self.beacons_foreign

    @classmethod
    def from_pcap(
        cls,
        path: str | os.PathLike[str],
        *,
        required_bytes: int | None = None,
        expected_beacons: Iterable[Beacon] = (),
        keep: Callable[[Any], bool] | None = None,
        dissect: bool = True,
    ) -> tuple[CaptureReport, list[Any]]:
        """The report and the packets of a pcap file NSE did not capture.

        The file is refused, record by record, on any structural damage: an
        empty or cut file header, a wrong magic or version, a record header or
        frame cut short, or a record claiming more bytes than the packet had or
        than the snap length allows. The records before the damage are
        returned, and the damage is in ``errors``, so the window is not
        complete. Beacon frames become ``beacons_seen``, never packets.

        Kernel drops are unknown (``kernel_drops`` is None). See
        :attr:`window_complete` for when such a window counts as complete.

        The file is read one record at a time. *keep*, given each decoded
        packet (its ``time`` set), says which to return: memory then grows with
        the packets kept, not with the file. The report is computed over every
        record whatever *keep* says, except ``packets_stored`` and
        ``bytes_stored``, which count the packets returned. A frame that a
        ``keep`` of NSE's own refuses is never dissected.

        With ``dissect=False`` the packets are :class:`~nse.Frame`\\ s: the
        records' bytes, never dissected by Scapy, which every function that
        judges captured packets takes in their place.
        """
        from nse.models._pcap_report import report_from_pcap

        return report_from_pcap(
            path,
            required_bytes=required_bytes,
            expected_beacons=expected_beacons,
            keep=keep,
            dissect=dissect,
        )

    def between(
        self, packets: Iterable[Any], start: Beacon | str, end: Beacon | str
    ) -> list[Any] | None:
        """The *packets* this capture read after beacon *start* and before beacon *end*.

        Order is by frame, not timestamp: a packet is inside when its
        ``nse_index`` (set on every packet ``from_pcap`` or a live capture
        returns) falls strictly between the two beacons' ``index``. A packet
        stamped with the same time as a beacon is placed by where it was read.
        *start* and *end* are beacons or their tokens.

        ``None``, never ``[]``, when either beacon was not seen, was seen more
        than once, or *end* was not read after *start*: a missing landmark is
        not an empty interval. This says where a packet that was read lies; it
        does not say none were missed, which is :attr:`window_complete`'s job.
        ``ValueError`` for a packet without ``nse_index``.
        """
        if partial_sample(self) is not None:
            return None
        bounds = []
        for beacon in (start, end):
            token = beacon if isinstance(beacon, str) else beacon.token
            seen = [sighting.index for sighting in self.beacons_seen if sighting.token == token]
            if len(seen) != 1:
                return None
            bounds.append(seen[0])
        first, last = bounds
        if last <= first:
            return None
        inside = []
        for packet in packets:
            index = getattr(packet, "nse_index", None)
            if index is None:
                raise ValueError("a packet has no nse_index: it was not read by a capture report")
            if first < index < last:
                inside.append(packet)
        return inside

    @computed_field  # type: ignore[prop-decorator]
    @property
    def beacons_missing(self) -> list[str]:
        """Labels of the expected beacons the capture did not read."""
        seen = {sighting.token for sighting in self.beacons_seen}
        return [beacon.label for beacon in self.beacons_expected if beacon.token not in seen]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def snaplen_sufficient(self) -> bool | None:
        """Whether every frame was read in full up to required_bytes; None if none was required."""
        if self.required_bytes is None:
            return None
        if self.packets_short:  # cut below what the file's header promises
            return False
        return self.snaplen is not None and self.snaplen >= self.required_bytes

    @computed_field  # type: ignore[prop-decorator]
    @property
    def instrument_healthy(self) -> bool:
        """The capture was armed, ran until asked to stop or until a declared limit ended
        it, and reported no backend or file error."""
        return (
            self.started_at is not None
            and self.termination in ("stopped", "limit_reached")
            and not self.errors
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def completeness_basis(self) -> Literal["counters", "beacons"]:
        """The evidence :attr:`window_complete` rests on.

        ``"counters"``: the kernel's drop counters, which show that no packet
        was lost. ``"beacons"``: without counters (a pcap file, or a kernel
        that gave none), the expected beacons only show that the capture was
        open across the window they bracket, not that nothing between them
        was dropped - a weaker guarantee.
        """
        if (
            self.source == "live"
            and self.kernel_packets is not None
            and self.kernel_drops is not None
        ):
            return "counters"
        return "beacons"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def window_complete(self) -> bool | None:
        """Whether every packet matching the filter between start and stop was read
        and kept in the record: the PCAP file in file mode, the list otherwise.

        ``False`` if the instrument was unhealthy, a limit truncated the window or
        the record, the file is incomplete, the kernel dropped packets, packets
        remained unread, an expected beacon was not seen, or the snaplen is below
        the bytes the caller required; ``None`` when frames were cut and the caller
        did not say how many bytes it needs (``required_bytes``), or when neither drop counters nor
        beacons are there to show completeness either way. In
        file mode the in-memory sample is not the record, so its limits do not
        count here.

        A report read from a pcap file NSE did not capture (``source`` is
        ``"pcap_file"``) has no drop counters, nor has a live capture whose
        kernel gave none. Their beacons stand in for them: it is ``True`` only
        when the record is intact, the snap length covers ``required_bytes``,
        and at least one beacon was expected and every expected beacon was
        seen. Without expected beacons it is ``None``: nothing shows the record
        covers the window. :attr:`completeness_basis` says which evidence a
        ``True`` rests on. A window closed by a power-off (:attr:`terminal`)
        is ``None`` whenever that event cannot vouch for it.
        """
        if not self.instrument_healthy:
            return False
        if self.artifact_complete is False:
            return False
        if self.beacons_missing or self.snaplen_sufficient is False:
            return False
        if any(
            not (self.output_mode == "file" and name in _SAMPLE_LIMITS)
            for name in self.limits_reached
        ):
            return False
        if self.terminal is not None and self.terminal.problems:
            return None
        if self.packets_truncated and self.required_bytes is None:
            return None  # what the cut bytes held, and whether it matters, nobody said
        if self.kernel_packets is None or self.kernel_drops is None or self.source != "live":
            return True if self.beacons_expected else None  # completeness_basis "beacons"
        if self.kernel_drops:
            return False
        return self.packets_observed >= self.kernel_packets


def partial_sample(report: CaptureReport) -> str | None:
    """Why the packets a file-mode capture returned are not all it read; None if they are.

    The window can be complete, in the file, while the list is only a sample.
    """
    if report.output_mode != "file" or not _SAMPLE_LIMITS.intersection(report.limits_reached):
        return None
    return (
        f"the packets are a sample ({report.packets_stored} of {report.packets_observed} frames "
        "read): the record is the capture's file, read it with CaptureReport.from_pcap"
    )


MAX_SIGHTINGS = 4096
"""Beacon frames kept per capture; a capture that reads more says so in its errors."""
_FOLLOW_UP_REACH = 64  # a follow-up is sent right after its beacon


def expected_sightings(
    sightings: list[BeaconSighting], expected: Iterable[Beacon]
) -> tuple[list[BeaconSighting], int]:
    """The *sightings* of *expected* beacons, and how many others there were.

    With nothing expected every sighting is kept, and every one is unexpected.
    So is an expected beacon seen again, or seen with another label.
    """
    labels = {beacon.token: beacon.label for beacon in expected}
    if not labels:
        return list(sightings), len(sightings)
    kept = [sighting for sighting in sightings if sighting.token in labels]
    as_sent = {s.token for s in kept if s.label == labels[s.token]}
    return kept, len(sightings) - len(as_sent)


def record_sighting(
    sightings: list[BeaconSighting], frame: BeaconFrame, seen_at: float, index: int
) -> Literal["recorded", "stray", "over"]:
    """Add the beacon *frame* to *sightings*, or complete the clock of the beacon it follows.

    A follow-up only fills the ``*_after`` clocks of the latest sighting with
    its token among the last few, and only once and from the same boot. Any
    other is ``"stray"``: it says nothing of a beacon, and nobody judged its
    bytes. ``"over"`` when *sightings* already holds :data:`MAX_SIGHTINGS`.
    """
    if frame.follow_up:
        for at in range(len(sightings) - 1, max(-1, len(sightings) - 1 - _FOLLOW_UP_REACH), -1):
            if sightings[at].token != frame.token:
                continue
            clock = sightings[at].clock
            if clock is not None and clock.boot_id == frame.boot_id and not clock.bracketed:
                after = {"monotonic_after": frame.monotonic, "boottime_after": frame.boottime}
                sightings[at] = sightings[at].model_copy(
                    update={"clock": clock.model_copy(update=after)}
                )
                return "recorded"
            break
        return "stray"
    if len(sightings) >= MAX_SIGHTINGS:
        return "over"
    clock = None
    if frame.boot_id is not None and frame.monotonic is not None and frame.boottime is not None:
        clock = SenderClock(
            boot_id=frame.boot_id,
            monotonic_before=frame.monotonic,
            boottime_before=frame.boottime,
        )
    sightings.append(
        BeaconSighting(
            label=frame.label,
            token=frame.token,
            seen_at=seen_at,
            index=index,
            clock=clock,
            mac=frame.mac,
        )
    )
    return "recorded"
