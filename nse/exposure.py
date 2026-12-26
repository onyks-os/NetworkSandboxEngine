# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Declared exposure: which frames were allowed out, which escaped, which allowances nothing used.

A leak test rarely forbids everything. A resolver, an update server, a window in
which a fault is allowed to expose traffic until a watchdog reacts: each is a
declared exception. :func:`exposure` judges a capture against those
:class:`Allowance`\\ s and splits its frames into **escaped** (no allowance
matches), **allowed** (with the allowance that matched) and, from the other
side, the **unused** allowances nothing matched::

    verdict = exposure(report, packets, [
        Allowance("the resolver", destination="10.0.2.3", protocol="udp", port=53),
        Allowance("flush until the watchdog reacts", window=(fault_on, watchdog)),
    ], window=(opened, closed))
    assert verdict.status == "pass", verdict.describe()

An allowance nothing used is an allow-list wider than the system under test: it
can hide a future leak. It is a warning, or with ``strict=True`` a failure.

It fails closed, like the rest of NSE: a verdict it cannot vouch for is
``"inconclusive"``, never ``"pass"``. It says nothing about whether traffic
was sent: pair it with a positive control.
"""

from __future__ import annotations

import ipaddress
import itertools
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from nse.formats.ip import PacketClass, PacketKind, classify
from nse.models.capture_report import Beacon, CaptureReport
from nse.models.clock import MappedTime
from nse.ordering import _capture_doubts, _frames

__all__ = ["Allowance", "Exposure", "exposure"]

ExposureStatus = Literal["pass", "fail", "inconclusive"]
_Window = tuple[Beacon | str, Beacon | str] | tuple[float, float] | tuple[MappedTime, MappedTime]

_SOURCE_ROUTES = frozenset({131, 137})  # IPv4 loose and strict source routing
#: MSS, window scale, SACK permitted, timestamps: what every kernel sends with a query.
#: Not SACK: up to 32 bytes that the sender chooses.
_USUAL_TCP_OPTIONS = frozenset({2, 3, 4, 8})
#: Seconds after which no kernel still waits for the rest of a datagram (RFC 8200, 4.5).
_REASSEMBLY = 60.0


@dataclass(frozen=True)
class Allowance:
    """One declared exception: frames it matches are allowed out.

    A frame matches when it meets every field that is set:

    * *destination*: an address or a network (``"10.0.0.0/8"``);
    * *port*: the destination port (TCP, UDP or SCTP);
    * *endpoints*: (address, port) pairs, any one of which the frame goes to,
      looked up in a set: thousands (the relays of a Tor consensus) make one
      allowance, used when any of them is;
    * *protocol*: a kind from :func:`nse.formats.ip.classify`, such as
      ``"udp"``, ``"tcp"``, ``"icmp"`` or ``"arp"``;
    * *dns_name*: a DNS query asking for this name and nothing else (case and a
      trailing dot ignored): the UDP or TCP payload of the frame itself, one
      question of a usual type in class IN, no answer or authority records, and
      at most an EDNS record with one cookie and zero padding;
    * *vlan_ids*: the 802.1Q tags of the frame, outermost first. Without it the
      allowance takes no tagged frame (VLAN 0, a priority, is no tag): the same
      address on another VLAN is another host;
    * *window*: two :class:`~nse.models.clock.MappedTime` (a frame within the
      uncertainty of a bound is uncertain), read between two beacons (or their
      tokens), or with a capture
      ``time`` within two capture-clock times (a
      :class:`~nse.models.clock.ClockMap` maps a machine's clock onto it).

    *reason* says why the exception exists. At least one other field must be
    set: an allowance with no scope would allow everything.
    """

    reason: str
    destination: str | None = None
    port: int | None = None
    protocol: PacketKind | None = None
    dns_name: str | None = None
    window: _Window | None = None
    endpoints: Collection[tuple[str, int]] | None = None
    vlan_ids: tuple[int, ...] = ()
    _network: Any = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.reason:
            raise ValueError("an allowance needs a reason")
        scope = (self.destination, self.port, self.protocol, self.dns_name, self.window)
        if all(value is None for value in scope) and self.endpoints is None:
            raise ValueError(f"allowance {self.reason!r} has no scope: it would allow everything")
        if (
            self.destination is not None
        ):  # parsed once, not for every frame; ValueError if malformed
            object.__setattr__(
                self, "_network", ipaddress.ip_network(self.destination, strict=False)
            )
        if self.endpoints is not None:
            object.__setattr__(self, "endpoints", _endpoints(self.reason, self.endpoints))
        if self.window is not None and len(self.window) != 2:
            raise ValueError(f"allowance {self.reason!r}: a window is two bounds")


def _endpoints(reason: str, pairs: Collection[tuple[str, int]]) -> frozenset[tuple[str, int]]:
    """*pairs* with each address in the form a frame's is read in; ``ValueError`` if malformed."""
    if isinstance(pairs, (str, bytes)) or not pairs:
        raise ValueError(f"allowance {reason!r}: endpoints are (address, port) pairs, at least one")
    found = set()
    for address, port in pairs:
        if not 0 <= port <= 65535:
            raise ValueError(f"allowance {reason!r}: port {port} is out of range")
        found.add((str(ipaddress.ip_address(address)), port))
    return frozenset(found)


@dataclass(frozen=True)
class Exposure:
    """Where each frame stands against the declared allowances.

    ``status`` is ``"fail"`` when a frame escaped, or with ``strict`` when an
    allowance went unused. It is ``"inconclusive"`` when anything stops the
    absence of escapes from being vouched for: the capture cannot, a frame
    could not be read, or an allowance's window could not be placed and a
    frame would depend on it (``uncertain``). ``reasons`` says what. Frame
    lists hold the packets themselves.
    """

    status: ExposureStatus
    escaped: tuple[Any, ...]
    allowed: tuple[tuple[Any, Allowance], ...]
    uncertain: tuple[Any, ...]
    unused: tuple[Allowance, ...]
    reasons: tuple[str, ...]

    def describe(self) -> str:
        unused = "".join(f"; unused allowance: {a.reason}" for a in self.unused)
        return (
            f"{self.status.upper()}: {len(self.escaped)} escaped, {len(self.allowed)} allowed, "
            f"{len(self.uncertain)} uncertain"
            + "".join(f"; {reason}" for reason in self.reasons)
            + unused
        )


def exposure(
    report: CaptureReport,
    packets: Iterable[Any],
    allowances: Sequence[Allowance],
    *,
    window: tuple[Beacon | str, Beacon | str] | None = None,
    strict: bool = False,
) -> Exposure:
    """Judge the frames of *packets* against *allowances*.

    *packets* are the capture's, as ``CaptureReport.from_pcap`` or a live
    capture returns them, already narrowed to the traffic under test (the
    ``keep`` of ``from_pcap``). With *window* (two beacons or their tokens),
    only frames read between them are judged.

    The first allowance, in order, that matches a frame takes it: an allowance
    that only ever matches frames an earlier one took is reported unused,
    because nothing needs it. A fragment after the first carries no ports, so
    it goes where the first fragment of its datagram went, when that one was
    captured. It is uncertain when the fragments do not make up one datagram:
    a piece is missing, or two overlap.
    """
    frames, reasons = _frames(report, packets, None, window)
    every = {id(f) for f in frames}  # shared by the allowances without a window
    placed = [_place(a, report, frames, every) for a in allowances]
    reasons += [
        f"the window of allowance {a.reason!r} cannot be placed"
        for a, inside in zip(allowances, placed, strict=True)
        if inside is None
    ]
    edges = [_edge(a, frames) for a in allowances]
    shapes = [(f, classify(f)) for f in frames]
    matches: dict[int, Allowance | str | None] = {}
    for frame, shape in shapes:
        if not shape.unparsed and shape.fragment != "non_first":
            matches[id(frame)] = _match(frame, shape, allowances, placed, edges)
    for pieces in _datagrams(shapes):
        _follow_first(pieces, matches, allowances, placed, edges)
    escaped: list[Any] = []
    allowed: list[tuple[Any, Allowance]] = []
    uncertain: list[Any] = []
    unreadable = 0
    for frame, shape in shapes:
        if shape.unparsed:
            unreadable += 1
            uncertain.append(frame)
            continue
        if id(frame) in matches:
            match = matches[id(frame)]
        else:
            match = _match(frame, shape, allowances, placed, edges)
        if isinstance(match, Allowance):
            allowed.append((frame, match))
        elif match == "uncertain":
            uncertain.append(frame)
        else:
            escaped.append(frame)

    used = {id(a) for _, a in allowed}
    unused = [a for a in allowances if id(a) not in used]
    reasons += _capture_doubts(report)
    reasons += _uncertainty(unreadable, len(uncertain) - unreadable)

    if escaped:
        reasons.insert(0, f"{len(escaped)} frame(s) escaped: no allowance matches them")
        status: ExposureStatus = "fail"
    elif reasons:
        status = "inconclusive"
    elif strict and unused:
        reasons.append(f"{len(unused)} allowance(s) unused: the allow-list is wider than needed")
        status = "fail"
    else:
        status = "pass"
    return Exposure(
        status=status,
        escaped=tuple(escaped),
        allowed=tuple(allowed),
        uncertain=tuple(uncertain),
        unused=tuple(unused),
        reasons=tuple(reasons),
    )


def _uncertainty(unreadable: int, undecided: int) -> list[str]:
    reasons = []
    if unreadable:
        reasons.append(f"{unreadable} frame(s) could not be read")
    if undecided:
        reasons.append(
            f"{undecided} frame(s) meet an allowance as far as can be told: they are near the "
            "bounds of its window, which cannot be placed exactly, were cut, or are fragments "
            "that do not make up one datagram"
        )
    return reasons


_Shaped = tuple[Any, PacketClass]


def _datagrams(shapes: Iterable[_Shaped]) -> Iterable[list[_Shaped]]:
    """The fragments among *shapes*, by the datagram their headers name. An ID that
    comes back after the time to put a datagram together is another one's."""
    groups: dict[tuple[Any, ...], list[list[_Shaped]]] = {}
    for frame, shape in shapes:
        if shape.unparsed or shape.fragment is None:
            continue
        key = shape.family, shape.source, shape.destination, shape.protocol, shape.fragment_id
        runs = groups.setdefault((*key, shape.vlan_ids), [])
        if not runs or abs(_captured(frame) - _captured(runs[-1][-1][0])) > _REASSEMBLY:
            runs.append([])
        runs[-1].append((frame, shape))
    return itertools.chain.from_iterable(groups.values())


def _captured(frame: Any) -> float:
    return float(getattr(frame, "time", 0.0))


def _whole(pieces: list[_Shaped]) -> bool:
    """*pieces* make up one datagram: they follow each other, and only the last is a last one."""
    spans = sorted(
        (shape.fragment_offset or 0, shape.fragment_length or 0, bool(shape.more_fragments))
        for _, shape in pieces
    )
    end = 0
    for offset, length, _ in spans:
        if offset != end:
            return False
        end += length
    return [more for *_, more in spans] == [True] * (len(spans) - 1) + [False]


def _follow_first(
    pieces: list[_Shaped],
    matches: dict[int, Allowance | str | None],
    allowances: Sequence[Allowance],
    placed: list[set[int] | None],
    edges: list[set[int]],
) -> None:
    """Add to *matches* what the later fragments among *pieces* get from the first one."""
    first = [matches[id(frame)] for frame, shape in pieces if shape.fragment == "first"]
    if not first:
        return
    whole = _whole(pieces)
    for frame, shape in pieces:
        if shape.fragment != "non_first":
            continue
        match = first[0]
        if _source_routed(shape):
            match = None
        elif isinstance(match, Allowance):  # it must be in the allowance's window too
            at = next(i for i, a in enumerate(allowances) if a is match)
            match = _in_window(frame, match, placed[at], edges[at])
            if match is not None and not whole:
                own = _match(frame, shape, allowances, placed, edges)
                match = own if isinstance(own, Allowance) else "uncertain"
        matches[id(frame)] = match


def _place(
    allowance: Allowance, report: CaptureReport, frames: list[Any], every: set[int]
) -> set[int] | None:
    """The ids of *frames* inside the allowance's window; ``None`` when it cannot be placed."""
    window = allowance.window
    if window is None:
        return every
    start, end = window
    if isinstance(start, MappedTime) and isinstance(end, MappedTime):
        first, last = start.time + start.uncertainty, end.time - end.uncertainty
        return {id(f) for f in frames if first <= float(f.time) <= last}
    if isinstance(start, (int, float)) and isinstance(end, (int, float)):
        return {id(f) for f in frames if start <= float(f.time) <= end}
    if isinstance(start, (int, float, MappedTime)) or isinstance(end, (int, float, MappedTime)):
        raise ValueError(f"allowance {allowance.reason!r}: a window is two times or two beacons")
    inside = report.between(frames, start, end)
    return None if inside is None else {id(f) for f in inside}


def _edge(allowance: Allowance, frames: list[Any]) -> set[int]:
    """The ids of *frames* a mapped window's uncertainty leaves neither inside nor outside."""
    bounds = [b for b in allowance.window or () if isinstance(b, MappedTime)]
    return {
        id(f)
        for f in frames
        if any(abs(float(f.time) - bound.time) < bound.uncertainty for bound in bounds)
    }


def _in_window(
    frame: Any, allowance: Allowance, inside: set[int] | None, edge: set[int]
) -> Allowance | str | None:
    if inside is None or id(frame) in edge:
        return "uncertain"
    return allowance if id(frame) in inside else None


def _match(
    frame: Any,
    shape: PacketClass,
    allowances: Sequence[Allowance],
    placed: list[set[int] | None],
    edges: list[set[int]],
) -> Allowance | str | None:
    """The first allowance that takes *frame*; ``"uncertain"`` when only an unplaced one could."""
    could = False
    for allowance, inside, edge in zip(allowances, placed, edges, strict=True):
        if not _meets(frame, shape, allowance):
            continue
        match = _in_window(frame, allowance, inside, edge)
        if match == "uncertain" or (match and allowance.dns_name is not None and shape.cut):
            could = True  # its window, or the part of the query that was not captured
        elif match:
            return allowance
    return "uncertain" if could else None


def _source_routed(shape: PacketClass) -> bool:
    return bool(_SOURCE_ROUTES.intersection(shape.ip_options)) or (
        "routing" in shape.extension_headers
    )


def _meets(frame: Any, shape: PacketClass, allowance: Allowance) -> bool:
    """Whether *frame* meets every field of *allowance* but its window.

    A source route names further destinations, so no allowance takes one.
    """
    if _source_routed(shape):
        return False
    if tuple(vlan for vlan in shape.vlan_ids if vlan) != tuple(allowance.vlan_ids):
        return False
    if allowance.protocol is not None and shape.kind != allowance.protocol:
        return False
    if allowance.port is not None and shape.destination_port != allowance.port:
        return False
    if allowance.destination is not None and (
        shape.destination is None
        or ipaddress.ip_address(shape.destination) not in allowance._network
    ):
        return False
    if allowance.endpoints is not None and (
        (shape.destination, shape.destination_port) not in allowance.endpoints
    ):
        return False
    if allowance.dns_name is None or (shape.cut and shape.kind in ("udp", "tcp")):
        return True  # a query cut by the snap length is judged uncertain by the caller
    labels = _dns_query(shape)
    return labels is not None and labels == allowance.dns_name.rstrip(".").lower().split(".")


#: The header bits a query may set: RD, AD and CD.
_QUERY_FLAGS = 0x0130
#: A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, NAPTR, DS, DNSKEY, TLSA, SVCB, HTTPS, CAA.
_QUERY_TYPES = frozenset({1, 2, 5, 6, 12, 15, 16, 28, 33, 35, 43, 48, 52, 64, 65, 257})


def _dns_query(shape: PacketClass) -> list[str] | None:
    """The labels of the one name a plain DNS query in the frame's own payload asks for.

    Read from the wire, not from Scapy's dotted rendering, so a label that holds
    a dot is not taken for two. ``None`` for anything else: another transport, a
    tunnel, more than one question, records, options or headers that could carry
    data, trailing bytes.
    """
    if shape.trailing or shape.ip_options or shape.extension_headers:
        return None
    if set(shape.tcp_options) - _USUAL_TCP_OPTIONS:
        return None
    if shape.kind not in ("udp", "tcp") or shape.fragment is not None or shape.carried is None:
        return None
    message = shape.carried
    if shape.kind == "tcp":
        if len(message) < 2 or int.from_bytes(message[:2], "big") != len(message) - 2:
            return None
        message = message[2:]
    return _parse_query(message)


def _plain_edns(options: bytes) -> bool:
    """Only the options resolvers send by themselves, once each: a cookie (RFC 7873), zero padding."""
    seen = set()
    while options:
        code, size = int.from_bytes(options[:2], "big"), int.from_bytes(options[2:4], "big")
        value = options[4 : 4 + size]
        cookie = code == 10 and (size == 8 or 16 <= size <= 40)
        padding = code == 12 and not value.strip(b"\x00")
        if len(value) != size or not (cookie or padding) or code in seen:
            return False
        seen.add(code)
        options = options[4 + size :]
    return True


def _parse_query(message: bytes) -> list[str] | None:
    if len(message) < 12 or int.from_bytes(message[2:4], "big") & ~_QUERY_FLAGS:
        return None  # a response, another opcode, or bits no query sets
    qd, an, ns, ar = (int.from_bytes(message[i : i + 2], "big") for i in (4, 6, 8, 10))
    if qd != 1 or an or ns or ar > 1:
        return None
    labels: list[str] = []
    at = 12
    while True:
        if at >= len(message):
            return None
        size = message[at]
        if size == 0:
            break
        if size & 0xC0 or at + 1 + size > len(message):  # compression or cut short
            return None
        label = message[at + 1 : at + 1 + size]
        if b"." in label:
            return None
        labels.append(label.decode("ascii", "replace").lower())
        at += 1 + size
    question = message[at + 1 : at + 5]
    if int.from_bytes(question[:2], "big") not in _QUERY_TYPES or question[2:] != b"\x00\x01":
        return None  # a type nobody asks for, or a class other than IN
    at += 1 + 4  # the root label, then type and class
    if ar:  # only an EDNS OPT record, owned by the root
        if at + 11 > len(message) or message[at] != 0 or message[at + 1 : at + 3] != b"\x00\x29":
            return None
        if message[at + 5 : at + 9] not in (b"\x00" * 4, b"\x00\x00\x80\x00"):
            return None  # an extended rcode, a version, or a flag other than DO
        size = int.from_bytes(message[at + 9 : at + 11], "big")
        if not _plain_edns(message[at + 11 : at + 11 + size]):
            return None
        at += 11 + size
    return labels if labels and at == len(message) else None
