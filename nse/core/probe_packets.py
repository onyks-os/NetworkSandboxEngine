# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
The bytes of NSE's stimuli, and how to recognise them again.

Every stimulus carries a **probe ID** (24 hex digits, 96 random bits):

* UDP, TCP and ICMP payloads contain the marker ``nse-probe:<id>``;
* a DNS query's name starts with the label ``nse-<id>``;
* a STUN Binding Request's transaction ID *is* the ID (12 bytes);
* a QUIC-shaped Initial carries the marker in its (unencrypted) payload.

A bare TCP SYN has no payload: it is identified by the source port the probe
bound, recorded with the result. :func:`extract_probe_id` finds the ID in data a
receiver logged; :func:`request_packets` and :func:`reply_packets` find a
stimulus and its reply in a capture.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from typing import Any

from nse.formats import ip as ip_format
from nse.models.stimulus import DnsAnswer, Endpoint, StimulusResult

MARKER = b"nse-probe:"
STUN_COOKIE = 0x2112A442
QUIC_INITIAL_SIZE = 1200  # RFC 9000 14.1: a client Initial is padded to 1200 bytes

_MARKER_RE = re.compile(rb"nse-probe:([0-9a-f]{24})")
#: In any case: a resolver may randomise it (0x20) in the queries it forwards.
_DNS_LABEL_RE = re.compile(rb"\x1cnse-([0-9a-f]{24})", re.IGNORECASE)
_RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}
QTYPES = {"A": 1, "AAAA": 28}


def new_probe_id() -> str:
    return secrets.token_hex(12)


def marker(probe_id: str) -> bytes:
    return MARKER + probe_id.encode("ascii")


def unscoped(address: str) -> str:
    """*address* without its IPv6 scope (``fe80::1%eth0``): a packet's header holds none."""
    return address.partition("%")[0]


def family_of(address: str) -> int:
    """4 or 6 for an IP literal; ``ValueError`` for anything else (no name lookup)."""
    return ipaddress.ip_address(address).version


def extract_probe_id(data: bytes) -> str | None:
    """The probe ID carried by *data*, wherever this module puts one; the first of several."""
    return next(iter(probe_ids(data)), None)


def probe_ids(data: bytes) -> tuple[str, ...]:
    """Every probe ID carried by *data*: a relay may put several payloads into one packet."""
    found = [match.group(1).decode("ascii") for match in _MARKER_RE.finditer(data)]
    if (
        len(data) >= 20
        and int.from_bytes(data[0:2], "big") in (0x0001, 0x0101)
        and int.from_bytes(data[4:8], "big") == STUN_COOKIE
    ):
        found.append(data[8:20].hex())
    found += [match.group(1).decode("ascii").lower() for match in _DNS_LABEL_RE.finditer(data)]
    return tuple(dict.fromkeys(found))


def probe_ids_anywhere(packets: Iterable[Any]) -> dict[str, list[Any]]:
    """The packets carrying each probe ID anywhere in their bytes, whichever way they went.

    For when no stimulus says where its packets went: a reply that echoes a
    probe ID is found as well as the request.
    """
    found: dict[str, list[Any]] = {}
    for packet in packets:
        try:
            data = bytes(packet)
        except Exception:  # a packet that cannot be built carries nothing readable
            continue
        ids = {m.group(1).decode("ascii") for m in _MARKER_RE.finditer(data)}
        ids |= {m.group(1).decode("ascii").lower() for m in _DNS_LABEL_RE.finditer(data)}
        for probe_id in sorted(ids):
            found.setdefault(probe_id, []).append(packet)
    return found


# --------------------------------------------------------------------------- ICMP


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total >> 16) + (total & 0xFFFF)
    return ~total & 0xFFFF


def icmp_echo(probe_id: str, family: int) -> bytes:
    """An echo request whose data is the probe marker.

    For ICMPv6 the kernel fills in the checksum (it covers a pseudo-header the
    socket cannot see); for ICMPv4 it is computed here.
    """
    identifier = int(probe_id[:4], 16)
    data = marker(probe_id)
    kind = 128 if family == 6 else 8
    header = bytes([kind, 0]) + b"\x00\x00" + identifier.to_bytes(2, "big") + b"\x00\x01"
    if family == 6:
        return header + data
    total = checksum(header + data)
    return header[:2] + total.to_bytes(2, "big") + header[4:] + data


# --------------------------------------------------------------------------- DNS


def _encode_name(name: str) -> bytes:
    encoded = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError(f"invalid DNS label {label!r} in {name!r}")
        encoded += bytes([len(raw)]) + raw
    return encoded + b"\x00"


def dns_qname(probe_id: str, zone: str) -> str:
    return f"nse-{probe_id}.{zone.strip('.')}"


def dns_query(probe_id: str, qname: str, qtype: str) -> bytes:
    """A recursive query for *qname*; the ID is taken from the probe ID."""
    header = bytes.fromhex(probe_id[:4]) + b"\x01\x00" + b"\x00\x01" + b"\x00" * 6
    return header + _encode_name(qname) + QTYPES[qtype].to_bytes(2, "big") + b"\x00\x01"


def _read_name(message: bytes, offset: int) -> tuple[str, int]:
    """A possibly compressed name at *offset*; returns it and the offset after it."""
    labels: list[str] = []
    end: int | None = None
    for _ in range(128):  # bounded: a pointer loop is a malformed message
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | message[offset + 1]
            continue
        if length == 0:
            return ".".join(labels), (end if end is not None else offset + 1)
        labels.append(message[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    raise ValueError("DNS name compression loop")


def parse_dns(message: bytes) -> DnsAnswer:
    """The rcode, question and A/AAAA answers of *message*; ``ValueError`` if malformed."""
    try:
        if len(message) < 12:
            raise ValueError("shorter than a DNS header")
        rcode = message[3] & 0x0F
        qdcount = int.from_bytes(message[4:6], "big")
        ancount = int.from_bytes(message[6:8], "big")
        offset = 12
        qname = None
        for _ in range(qdcount):
            qname, offset = _read_name(message, offset)
            offset += 4
        addresses = []
        for _ in range(ancount):
            _, offset = _read_name(message, offset)
            rtype = int.from_bytes(message[offset : offset + 2], "big")
            length = int.from_bytes(message[offset + 8 : offset + 10], "big")
            rdata = message[offset + 10 : offset + 10 + length]
            if len(rdata) != length:
                raise ValueError("truncated resource record")
            if rtype in (1, 28) and length in (4, 16):
                addresses.append(str(ipaddress.ip_address(rdata)))
            offset += 10 + length
    except IndexError:
        raise ValueError("truncated DNS message") from None
    return DnsAnswer(
        id=int.from_bytes(message[0:2], "big"),
        rcode=rcode,
        rcode_name=_RCODE_NAMES.get(rcode, f"RCODE{rcode}"),
        qname=qname,
        addresses=tuple(addresses),
    )


# --------------------------------------------------------------------------- STUN and QUIC


def stun_binding_request(probe_id: str) -> bytes:
    """A Binding Request (RFC 8489) with no attributes; transaction ID = probe ID."""
    return b"\x00\x01\x00\x00" + STUN_COOKIE.to_bytes(4, "big") + bytes.fromhex(probe_id)


def parse_stun_mapped_address(message: bytes) -> Endpoint | None:
    """XOR-MAPPED-ADDRESS from a Binding Success Response, if there is one."""
    if len(message) < 20 or int.from_bytes(message[0:2], "big") != 0x0101:
        return None
    transaction = message[8:20]
    offset = 20
    end = 20 + int.from_bytes(message[2:4], "big")
    while offset + 4 <= min(end, len(message)):
        kind = int.from_bytes(message[offset : offset + 2], "big")
        length = int.from_bytes(message[offset + 2 : offset + 4], "big")
        value = message[offset + 4 : offset + 4 + length]
        if kind == 0x0020 and len(value) >= 8:
            port = int.from_bytes(value[2:4], "big") ^ (STUN_COOKIE >> 16)
            size = 16 if value[1] == 0x02 else 4
            mask = STUN_COOKIE.to_bytes(4, "big") + (transaction if size == 16 else b"")
            raw = bytes(a ^ b for a, b in zip(value[4 : 4 + size], mask, strict=False))
            if len(raw) == size:
                return Endpoint(address=str(ipaddress.ip_address(raw)), port=port)
        offset += 4 + length + (-length % 4)
    return None


def quic_initial(probe_id: str) -> bytes:
    """A datagram shaped like a QUIC v1 client Initial (RFC 9000 17.2.2).

    Long header, version 1, an 8-byte destination connection ID, padded to 1200
    bytes. The payload is *not* encrypted: this is the shape a middlebox
    recognises QUIC by, not a connection attempt a server could accept.
    """
    dcid = bytes.fromhex(probe_id[:16])
    body = marker(probe_id)
    header_fixed = b"\xc3" + (1).to_bytes(4, "big") + b"\x08" + dcid + b"\x00" + b"\x00"
    # Length (2-byte varint) covers the 4-byte packet number and the payload.
    length = QUIC_INITIAL_SIZE - len(header_fixed) - 2
    payload = body + b"\x00" * (length - 4 - len(body))
    return header_fixed + (0x4000 | length).to_bytes(2, "big") + b"\x00\x00\x00\x00" + payload


# --------------------------------------------------------------------------- captures


def _shape(packet: Any) -> ip_format.PacketClass | None:
    """What *packet* is, read from its bytes by :mod:`nse.formats.ip`; None if not IP.

    Scapy's dissection is never consulted: a frame from the sandbox is read by
    the one parser NSE fuzzes, and a frame it cannot read matches nothing.
    """
    shape = ip_format.classify(packet)
    return shape if shape.is_ip and shape.carried is not None else None


def unreadable(packets: Iterable[Any]) -> int:
    """How many of *packets* no function here can read: any of them may be the probe.

    A match in the rest is still a match, but its absence is not shown.
    """
    return sum(1 for packet in packets if ip_format.classify(packet).unparsed)


def may_hide(result: StimulusResult, packets: Iterable[Any], *, prefix: str | None = None) -> int:
    """How many of *packets* may be *result*'s without showing it.

    Besides those nobody can read: a later fragment, which has no transport
    header; a transport header that does not say where its data starts; and a
    frame the capture cut before the place of the probe ID. One that carries
    another probe's ID is that probe's. *prefix*, a stream's ID, stands for the
    IDs of all its attempts.
    """
    reach = _reach(result.payload)
    count = 0
    for packet in packets:
        shape = ip_format.classify(packet)
        if shape.unparsed:
            count += 1
        elif not _transport_matches(result, shape):
            continue
        elif shape.carried is None:
            ids = probe_ids(bytes(packet)) if reach else ()
            count += not ids or any(i.startswith(prefix or result.probe_id) for i in ids)
        elif shape.cut and len(shape.carried) < reach:
            count += not _carried_ids(shape)
    return count


def _reach(payload: bytes) -> int:
    """How many bytes of *payload* it takes to read its probe ID; 0 when it has none."""
    found = _MARKER_RE.search(payload) or _DNS_LABEL_RE.search(payload)
    if found:
        return found.end()
    return 20 if probe_ids(payload) else 0  # STUN: the transaction ID


def _transport_matches(result: StimulusResult, shape: ip_format.PacketClass) -> bool:
    if result.transport in ("udp", "tcp"):
        return shape.kind == result.transport
    return shape.kind == ("icmp" if result.family == 4 else "icmpv6")


def _carried_ids(shape: ip_format.PacketClass) -> tuple[str, ...]:
    # For ICMP the whole message is searched (the type is checked by the caller).
    return () if shape.carried is None else probe_ids(shape.carried)


def _is_probes(result: StimulusResult, shape: ip_format.PacketClass, port: int | None) -> bool:
    """*shape* is *result*'s: it carries its probe ID, or it carries none and
    *port* (the packet's port on the probe's side) is the one the probe bound.

    A packet that carries another probe's ID is never matched by its port: an
    ephemeral port is reused, by a later probe or by an earlier stream in the
    same capture.
    """
    carried = _carried_ids(shape)
    if carried:
        return result.probe_id in carried
    return result.source is not None and port == result.source.port


def got_through(result: StimulusResult) -> bool:
    """Something answered: data, an echo reply, or the SYN-ACK of a handshake."""
    return result.answered or result.connected is True


def request_packets(
    result: StimulusResult, packets: Iterable[Any], *, nat: bool = False
) -> list[Any]:
    """The captured packets that are *result*'s stimulus, travelling to its destination.

    A packet counts when it goes to the destination's address (and port) and
    carries the probe ID, or, for TCP without a payload, leaves from the source
    port the probe bound. A packet that carries another probe ID never counts
    by its port: the port may have been reused.

    With *nat*, the destination is not compared: a packet counts wherever it
    goes. One that carries the probe ID counts whatever its source, so a source
    NAT does not hide it, unless it travels back: to the probe's own source, or
    from the destination the probe was sent to (an echo of the ID). One that
    carries no ID (a bare SYN) must leave from the probe's source, so a NAT that
    rewrites the source of a bare SYN still hides it. The packets' own addresses
    say where the probe went. A packet that answers an earlier one of the probe
    (from its destination to its source) is a reply, not a request.
    """
    if result.shape is not None:
        return _shape_directions(result, packets)[0]
    found = []
    flows: set[_Flow] = set()
    for packet in packets:
        shape = _shape(packet)
        if shape is None or not _transport_matches(result, shape):
            continue
        if not nat and shape.destination != unscoped(result.destination.address):
            continue
        if result.transport == "icmp":
            if shape.icmp_type in (8, 128) and result.probe_id in _carried_ids(shape):
                found.append(packet)
            continue
        if nat:
            if not _nat_request(result, shape) or _flow(shape)[::-1] in flows:
                continue
        elif shape.destination_port != result.destination.port:
            continue
        if _is_probes(result, shape, shape.source_port):
            found.append(packet)
            flows.add(_flow(shape))
    return found


def may_be_request(result: StimulusResult, packet: Any, *, nat: bool = False) -> bool:
    """*packet* could be a request like *result*'s, whatever ID or port it has, or is unreadable."""
    shape = ip_format.classify(packet)
    if shape.unparsed:
        return True
    if not _transport_matches(result, shape):
        return False
    if nat:
        return True
    if shape.destination != unscoped(result.destination.address):
        return False
    if result.transport == "icmp" or shape.fragment == "non_first":  # it has no ports
        return True
    return shape.destination_port == result.destination.port


def shape_packets(result: StimulusResult, packets: Iterable[Any]) -> list[Any]:
    """The packets carrying *result*'s probe ID anywhere in their bytes, either way.

    Every packet of a shape stimulus carries it, fragments included, so this
    finds them wherever they went and however they are cut. A reply that echoes
    the probe carries it too: :func:`request_packets` and :func:`reply_packets`
    tell them apart by direction.
    """
    marker = result.payload
    found = []
    for packet in packets:
        try:
            data = packet if isinstance(packet, bytes) else bytes(packet)
        except Exception:
            continue
        if marker in data:
            found.append(packet)
    return found


_Flow = tuple[tuple[Any, Any], tuple[Any, Any]]


def _flow(shape: ip_format.PacketClass) -> _Flow:
    return (shape.source, shape.source_port), (shape.destination, shape.destination_port)


def _shape_directions(
    result: StimulusResult, packets: Iterable[Any]
) -> tuple[list[Any], list[Any]]:
    """*result*'s own packets, and those that echo them back.

    Back is to the probe's address, from the one it was sent to, or against an
    earlier packet of the probe: a NAT may have rewritten either address.
    """
    requests: list[Any] = []
    replies: list[Any] = []
    flows = set()
    for packet in shape_packets(result, packets):
        shape = ip_format.classify(packet)
        ends = shape.source, shape.destination
        back = _toward_source(result, packet) or (
            ends[0] is not None
            and ends[0] != ends[1]
            and (ends[0] == unscoped(result.destination.address) or ends[::-1] in flows)
        )
        (replies if back else requests).append(packet)
        if not back:
            flows.add(ends)
    return requests, replies


def unclaimed_syns(
    results: Sequence[StimulusResult], packets: Iterable[Any], *, nat: bool = False
) -> list[Any]:
    """The SYNs to the destination of *results* (to any, with *nat*) from a port none bound.

    The destination is the first one's; the others count for their ports.
    """
    ports = {result.source.port for result in results if result.source is not None}
    return [
        packet
        for packet, shape in _syns(results[0], packets, nat=nat)
        if shape.source_port not in ports
    ]


def unlogged_connections(
    results: Sequence[StimulusResult], packets: Iterable[Any], *, nat: bool = False
) -> int:
    """How many connections the SYNs of *packets* open from the ports of *results*, beyond
    one for each result: a port may have been used again by an attempt nobody logged."""
    logged = Counter(result.source.port for result in results if result.source is not None)
    opened = {
        (shape.source_port, shape.tcp_seq) for _, shape in _syns(results[0], packets, nat=nat)
    }
    seen = Counter(port for port, _ in opened if port is not None and port in logged)
    return (seen - logged).total()


def _syns(
    result: StimulusResult, packets: Iterable[Any], *, nat: bool
) -> Iterator[tuple[Any, ip_format.PacketClass]]:
    for packet in packets:
        shape = _shape(packet)
        if shape is None or shape.kind != "tcp":
            continue
        flags = shape.tcp_flags or ""
        if "S" in flags and "A" not in flags and may_be_request(result, packet, nat=nat):
            yield packet, shape


def _toward_source(result: StimulusResult, packet: Any) -> bool:
    """*packet* travels back to *result*'s own address (an echo), as far as it can be read."""
    if result.source is None:
        return False
    return ip_format.classify(packet).destination == result.source.address


def _nat_request(result: StimulusResult, shape: ip_format.PacketClass) -> bool:
    """*shape* may be *result*'s request, its destination and source rewritten or not."""
    if not _carried_ids(shape):
        return result.source is None or _from_endpoint(
            shape.source, shape.source_port, result.source
        )
    target = Endpoint(address=unscoped(result.destination.address), port=result.destination.port)
    if _from_endpoint(shape.source, shape.source_port, target):
        return False  # the destination echoing the ID
    return result.source is None or not _from_endpoint(
        shape.destination, shape.destination_port, result.source
    )


def _from_endpoint(address: str | None, port: int | None, endpoint: Endpoint) -> bool:
    """*address*:*port* is *endpoint*, an unspecified address matching any of its family."""
    if port != endpoint.port or address is None:
        return False
    if endpoint.address in ("0.0.0.0", "::"):
        return (":" in address) == (":" in endpoint.address)
    return endpoint.address in ("", address)


class RequestIndex:
    """Captured packets toward one destination (any, with *nat*), indexed by probe ID and
    source port.

    Built in one pass, so matching many stimuli of the same kind and
    destination (a stream) does not rescan the capture for each one.
    :meth:`requests` gives exactly what :func:`request_packets` would.
    """

    def __init__(
        self, template: StimulusResult, packets: Iterable[Any], *, nat: bool = False
    ) -> None:
        self.nat = nat
        self.by_probe: dict[str, list[Any]] = {}
        self.by_port: dict[int, list[Any]] = {}
        for packet in packets:
            shape = _shape(packet)
            if shape is None:
                continue
            if not nat and shape.destination != unscoped(template.destination.address):
                continue
            if not _transport_matches(template, shape):
                continue
            for probe_id in _carried_ids(shape):
                self.by_probe.setdefault(probe_id, []).append(packet)
            if template.transport != "icmp" and shape.source_port is not None:
                self.by_port.setdefault(shape.source_port, []).append(packet)

    def probe_ids(self, prefix: str) -> list[str]:
        """The probe IDs starting with *prefix* (a stream's ID) that indexed packets carry."""
        return sorted(probe_id for probe_id in self.by_probe if probe_id.startswith(prefix))

    def requests(self, result: StimulusResult) -> list[Any]:
        candidates = list(self.by_probe.get(result.probe_id, ()))
        if result.source is not None:
            known = {id(packet) for packet in candidates}
            candidates += [
                packet
                for packet in self.by_port.get(result.source.port, ())
                if id(packet) not in known
            ]
        return request_packets(result, candidates, nat=self.nat)


def reply_packets(
    result: StimulusResult, packets: Iterable[Any], *, nat: bool = False
) -> list[Any]:
    """The captured packets that answer *result*'s stimulus, travelling back to it.

    With *nat*, the reply's source (the rewritten destination answering) is
    not compared. When the probe's own source is known, the reply must be
    addressed to it, or carry the probe ID and answer an earlier packet of the
    probe whose source a NAT rewrote.
    """
    if result.shape is not None:
        return _shape_directions(result, packets)[1]
    found = []
    flows: set[_Flow] = set()
    for packet in packets:
        shape = _shape(packet)
        if shape is None or not _transport_matches(result, shape):
            continue
        if not nat and shape.source != unscoped(result.destination.address):
            continue
        if result.transport == "icmp":
            if shape.icmp_type in (0, 129) and result.probe_id in _carried_ids(shape):
                found.append(packet)
            continue
        if nat:
            # Any source answered, so the reply must be addressed to the probe.
            answers = _flow(shape)[::-1] in flows
            if not answers and _is_probes(result, shape, None) and _nat_request(result, shape):
                flows.add(_flow(shape))
                continue
            if (
                not answers
                and result.source is not None
                and not _from_endpoint(shape.destination, shape.destination_port, result.source)
            ):
                continue
        elif shape.source_port != result.destination.port:
            continue
        if _is_probes(result, shape, shape.destination_port):
            found.append(packet)
    return found
