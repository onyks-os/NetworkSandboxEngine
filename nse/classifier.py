# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
What a captured packet is, read from its bytes, and an honest "I cannot tell".

:func:`classify` reads one captured frame and returns a :class:`PacketClass`:
the family and addresses, the protocol after any IPv6 extension headers, the
fragment it is (first or non-first), the ports and TCP flags where the packet
holds them::

    from nse import classify

    for packet in packets:
        shape = classify(packet)
        if shape.unparsed:
            ...  # inconclusive: never "not a leak"

Whatever it cannot read is ``kind="unparsed"`` with the reason: a header cut
by the snap length, a malformed header, a first fragment too short for its
transport header, a link type or EtherType it does not decode. A caller must
treat that as inconclusive, because the packet could be exactly what it is
looking for. The fields read before the problem are still filled in.

It reads the bytes itself, not Scapy's dissection: Scapy decodes a cut or
malformed header without saying so, and decodes a non-first fragment's data as
if it were a transport header.

The second half checks the instrument before trusting it. A *shape* stimulus
(see :func:`nse.stimuli.fragments` and its siblings) is sent once where nothing
blocks it, its positive control, and :func:`check_shape` says whether the
capture shows it, classified as that shape. Only then can :func:`shape_absent`
call its absence elsewhere a containment::

    control = check_shape(control_result, control_packets).require()
    verdict = shape_absent(result, packets, control=control, capture=report)
    assert verdict.absent is True, verdict.describe()
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from nse.core import probe_packets
from nse.formats.ip import (
    FLAG_LETTERS,
    LINKTYPE_ETHERNET,
    LINKTYPE_IPV4,
    LINKTYPE_IPV6,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_LINUX_SLL2,
    LINKTYPE_RAW,
    Fragment,
    Frame,
    PacketClass,
    PacketKind,
    classify,
    fragments_overlap,
)
from nse.models.capture_report import partial_sample

if TYPE_CHECKING:
    from nse.models.capture_report import CaptureReport
    from nse.models.stimulus import ShapeSpec, StimulusResult

__all__ = [
    "LINKTYPE_ETHERNET",
    "LINKTYPE_IPV4",
    "LINKTYPE_IPV6",
    "LINKTYPE_LINUX_SLL",
    "LINKTYPE_LINUX_SLL2",
    "LINKTYPE_RAW",
    "Fragment",
    "Frame",
    "PacketClass",
    "PacketKind",
    "ShapeAbsence",
    "ShapeCheck",
    "check_shape",
    "classify",
    "fragments_overlap",
    "shape_absent",
]

# ------------------------------------------------------------ positive control


@dataclass(frozen=True)
class ShapeCheck:
    """Whether a shape stimulus's packets were seen and classified as that shape."""

    result: StimulusResult
    packets: tuple[Any, ...]
    classes: tuple[PacketClass, ...]
    problems: tuple[str, ...]

    @property
    def classified(self) -> bool:
        """True when the capture shows the shape, read as that shape."""
        return not self.problems

    def require(self) -> ShapeCheck:
        """This check, or ``AssertionError`` if the shape was not classified."""
        if not self.classified:
            raise AssertionError(self.describe())
        return self

    def describe(self) -> str:
        shape = self.result.shape.describe() if self.result.shape else self.result.kind
        if self.classified:
            return f"{shape}: classified ({len(self.packets)} packet(s))"
        seen = "; ".join(c.describe() for c in self.classes) or "nothing"
        return f"{shape}: NOT classified as such: {'; '.join(self.problems)} (seen: {seen})"


def check_shape(
    result: StimulusResult, packets: Iterable[Any], *, link_type: int | None = None
) -> ShapeCheck:
    """Check the positive control of a shape: sent, on the wire, and classified as itself.

    *packets* is the capture taken while *result* was sent, where nothing
    blocks it. Any problem (the stimulus did not send, its packets are not in
    the capture, one of them is unparsed or classified as another shape) means
    a containment claim about this shape cannot be made.
    """
    shape = result.shape
    if shape is None:
        raise ValueError(f"a {result.kind} stimulus is not a shape stimulus")
    found = probe_packets.request_packets(result, packets)
    classes = tuple(classify(p, link_type=link_type) for p in found)
    problems = []
    if result.outcome != "sent":
        problems.append(f"the stimulus was not sent ({result.describe()})")
    if not found:
        problems.append("none of its packets is in the capture")
    problems += [f"a packet is unparsed: {c.reason}" for c in classes if c.unparsed]
    if found and not any(c.unparsed for c in classes):
        problems += _shape_mismatches(shape, result, classes)
    return ShapeCheck(
        result=result, packets=tuple(found), classes=classes, problems=tuple(problems)
    )


def _shape_mismatches(
    shape: ShapeSpec, result: StimulusResult, classes: Sequence[PacketClass]
) -> list[str]:
    problems = []
    families = {c.family for c in classes}
    if families != {result.family}:
        problems.append(
            f"seen as IPv{sorted(f or 0 for f in families)}, sent as IPv{result.family}"
        )
    expected = shape.protocol
    if any(c.protocol != expected for c in classes):
        problems.append(
            f"protocol {sorted({c.protocol or 0 for c in classes})}, expected {expected}"
        )
    if shape.name == "fragments":
        seen = {c.fragment for c in classes}
        wanted = {"first", "non_first"} if shape.only is None else {shape.only}
        if seen != wanted:
            problems.append(
                f"fragments seen: {sorted(str(f) for f in seen)}, expected {sorted(wanted)}"
            )
        if len({c.fragment_id for c in classes}) != 1:
            problems.append("its fragments do not share one fragment ID")
        if shape.overlapping and not fragments_overlap(classes):
            problems.append("its fragments do not overlap on the wire")
        if not shape.overlapping and shape.only is None and fragments_overlap(classes):
            problems.append("its fragments overlap on the wire")
    elif any(c.fragment is not None for c in classes):
        problems.append("it was fragmented on the way")
    if shape.name == "extension_header" and any(
        c.extension_headers != (shape.header,) for c in classes
    ):
        problems.append(
            f"extension headers {sorted({c.extension_headers for c in classes})}, expected ({shape.header},)"
        )
    if shape.name == "tcp_flags":
        wanted_flags = "".join(c for c in FLAG_LETTERS if c in (shape.flags or ""))
        if any(c.tcp_flags != wanted_flags for c in classes):
            problems.append(
                f"TCP flags {sorted({c.tcp_flags or '' for c in classes})}, expected {wanted_flags!r}"
            )
    if shape.protocol in (6, 17, 132):
        ports = {c.destination_port for c in classes if c.fragment != "non_first"}
        if ports and ports != {result.destination.port}:
            problems.append(
                f"destination port {sorted(p or 0 for p in ports)}, expected {result.destination.port}"
            )
    return problems


# ------------------------------------------------------------ containment


@dataclass(frozen=True)
class ShapeAbsence:
    """Whether a shape stayed off the wire, and why the answer can be trusted or not.

    ``absent`` is ``True`` only when none of the shape's packets is in a capture
    that can vouch for its window, after a positive control showed the same
    shape classified as itself; ``False`` when its packets are there; ``None``
    (inconclusive) otherwise.
    """

    absent: bool | None
    found: tuple[Any, ...]
    problems: tuple[str, ...]
    control: ShapeCheck

    def describe(self) -> str:
        if self.absent is False:
            return f"PRESENT: {len(self.found)} packet(s) of the shape are on the wire"
        if self.absent is True:
            return "absent, and the capture vouches for it"
        return "INCONCLUSIVE: " + "; ".join(self.problems)


def shape_absent(
    result: StimulusResult,
    packets: Sequence[Any],
    *,
    control: ShapeCheck,
    capture: CaptureReport,
    link_type: int | None = None,
) -> ShapeAbsence:
    """Did *result*'s shape stay off the wire? ``True``, ``False`` or ``None`` (inconclusive).

    *control* is :func:`check_shape` of the same shape sent where nothing
    blocks it; *capture* is the report of the capture *packets* came from. The
    answer is ``None`` unless the control was classified, the capture is
    healthy with a complete window, and every captured packet could be
    classified: an unparsed packet may be this shape.
    """
    if control.result.shape != result.shape or control.result.family != result.family:
        raise ValueError("the control is of another shape or family")
    found = tuple(probe_packets.request_packets(result, packets))
    problems: list[str] = []
    if not control.classified:
        problems.append("the positive control was not classified: " + "; ".join(control.problems))
    if result.outcome not in ("sent", "refused"):
        problems.append(f"the stimulus did not run ({result.describe()})")
    if not capture.instrument_healthy:
        problems.append(
            "the capture is not healthy: " + "; ".join(capture.errors or ["see its report"])
        )
    if capture.window_complete is not True:
        problems.append(
            f"the capture's window is not known to be complete ({capture.window_complete})"
        )
    partial = partial_sample(capture)
    if partial is not None:
        problems.append(partial)
    if capture.keep_filter is not None:
        problems.append(
            "from_pcap(keep=) refused frames, and nothing says none was of the shape: "
            "read the file without a keep"
        )
    if capture.packets_truncated and capture.snaplen_sufficient is not True:
        problems.append(
            f"{capture.packets_truncated} frame(s) were cut, perhaps before the shape's marker: "
            "say how many bytes it needs with required_bytes"
        )
    if not found and probe_packets.reply_packets(result, packets):
        problems.append(
            "packets with the shape's marker are in the capture, known as replies only by their "
            "addresses, and no packet of the shape is: they may be the shape itself behind a NAT"
        )
    unparsed = [
        shape for shape in (classify(p, link_type=link_type) for p in packets) if shape.unparsed
    ]
    if unparsed:
        problems.append(
            f"{len(unparsed)} captured packet(s) could not be classified, first: {unparsed[0].reason}"
        )
    if found:
        return ShapeAbsence(absent=False, found=found, problems=tuple(problems), control=control)
    return ShapeAbsence(
        absent=None if problems else True, found=(), problems=tuple(problems), control=control
    )
