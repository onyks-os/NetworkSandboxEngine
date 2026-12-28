# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Reading a captured frame's IP shape from its bytes (see :mod:`nse.classifier`).

Standard library only, and no Scapy dissection: Scapy decodes a cut or
malformed header without saying so, and decodes a non-first fragment's data as
if it were a transport header.
"""

from __future__ import annotations

import ipaddress
import itertools
import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from nse.formats import beacon as _beacon

PacketKind = Literal[
    "tcp",
    "udp",
    "icmp",
    "icmpv6",
    "sctp",
    "gre",
    "ip_protocol",
    "arp",
    "beacon",
    "unparsed",
]
Fragment = Literal["first", "non_first"]

LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL = 1, 101, 113
LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_LINUX_SLL2 = 228, 229, 276
_ETHERTYPE_IPV4, _ETHERTYPE_IPV6, _ETHERTYPE_ARP = 0x0800, 0x86DD, 0x0806
_VLAN_TAGS = (0x8100, 0x88A8, 0x9100)
_MAX_VLAN_TAGS = 4

_NAMES: dict[int, PacketKind] = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    47: "gre",
    58: "icmpv6",
    132: "sctp",
}
_EXTENSIONS = {
    0: "hop_by_hop",
    43: "routing",
    44: "fragment",
    51: "authentication",
    60: "destination_options",
}
#: Bytes of each transport header a classification needs: ports, TCP flags, ICMP type.
_NEEDED = {6: 14, 17: 4, 132: 4, 1: 2, 58: 2, 47: 4}
FLAG_LETTERS = "FSRPAUEC"
_MAX_EXTENSIONS = 16


@dataclass(frozen=True, slots=True)
class PacketClass:
    """What one captured frame is. Fields the frame does not hold are ``None``."""

    kind: PacketKind
    reason: str | None = None
    family: int | None = None
    source: str | None = None
    destination: str | None = None
    #: The upper-layer protocol number, after any IPv6 extension headers.
    protocol: int | None = None
    extension_headers: tuple[str, ...] = ()
    fragment: Fragment | None = None
    fragment_id: int | None = None
    #: Where this fragment's data starts in the datagram, and how long it is (bytes).
    fragment_offset: int | None = None
    fragment_length: int | None = None
    more_fragments: bool | None = None
    source_port: int | None = None
    destination_port: int | None = None
    #: TCP flags as letters, in the order ``FSRPAUEC`` (``""`` for none set).
    tcp_flags: str | None = None
    #: The TCP sequence number: a retransmitted SYN repeats it, a new connection does not.
    tcp_seq: int | None = field(default=None, repr=False, compare=False)
    icmp_type: int | None = None
    #: The protocol a GRE header says it carries.
    gre_protocol: int | None = None
    vlan_ids: tuple[int, ...] = ()
    #: IPv4 option numbers in the header (3 for loose source routing), without padding.
    #: A last 0 says that the option bytes hold something else too, or are malformed.
    ip_options: tuple[int, ...] = ()
    #: TCP option numbers in the header, the same way.
    tcp_options: tuple[int, ...] = ()
    #: The capture holds fewer bytes than the datagram's own lengths say it has.
    cut: bool = False
    #: Bytes after the datagram in its frame, when any is not zero (zeros are padding),
    #: and bytes of the datagram past the length its UDP header gives, zero or not.
    trailing: int = 0
    #: What the transport carries: a TCP or UDP payload, or a whole ICMP message.
    #: ``None`` when there is none to read: a non-first fragment, a header length
    #: below the minimum, or another protocol.
    carried: bytes | None = field(default=None, repr=False, compare=False)

    @property
    def unparsed(self) -> bool:
        """True when this frame could not be read: treat it as inconclusive."""
        return self.kind == "unparsed"

    @property
    def is_ip(self) -> bool:
        return self.family is not None

    def describe(self) -> str:
        if self.unparsed:
            where = f" ({self.source} -> {self.destination})" if self.destination else ""
            return f"unparsed{where}: {self.reason}"
        if not self.is_ip:
            return self.kind
        parts = [f"IPv{self.family} {self.kind}"]
        if self.protocol is not None and self.kind == "ip_protocol":
            parts.append(f"protocol {self.protocol}")
        parts.append(f"{self.source} -> {self.destination}")
        if self.destination_port is not None:
            parts.append(f"port {self.source_port} -> {self.destination_port}")
        if self.extension_headers:
            parts.append("via " + ", ".join(self.extension_headers))
        if self.fragment is not None:
            parts.append(
                f"{self.fragment} fragment id {self.fragment_id} at {self.fragment_offset}"
                f" (+{self.fragment_length}{', more' if self.more_fragments else ''})"
            )
        if self.tcp_flags is not None:
            parts.append(f"flags {self.tcp_flags or '<none>'}")
        return " ".join(parts)


# ------------------------------------------------------------------ frames


class Frame(bytes):
    """One captured frame: its bytes, with when, where and how it was captured.

    A ``bytes`` object, so whatever reads bytes reads it. ``time`` and
    ``nse_index`` are what NSE's verdicts read from a captured Scapy packet, so
    a frame goes wherever one does, undissected; :func:`classify` reads its
    ``link_type`` (``None`` when the capture could not tell: then unparsed).
    """

    time: float
    nse_index: int
    link_type: int | None
    sniffed_on: str | None

    def __new__(
        cls,
        data: bytes,
        *,
        time: float,
        index: int,
        link_type: int | None,
        iface: str | None = None,
    ) -> Frame:
        frame = super().__new__(cls, data)
        frame.time = time
        frame.nse_index = index
        frame.link_type = link_type
        frame.sniffed_on = iface
        return frame

    def __reduce__(self) -> tuple[Any, ...]:
        return _frame, (bytes(self), self.time, self.nse_index, self.link_type, self.sniffed_on)


def _frame(data: bytes, time: float, index: int, link_type: int | None, iface: str | None) -> Frame:
    return Frame(data, time=time, index=index, link_type=link_type, iface=iface)


# ------------------------------------------------------------------ classify


def classify(packet: Any, *, link_type: int | None = None) -> PacketClass:
    """Classify one captured frame: a Scapy packet, or its bytes.

    *link_type* is the capture's (``CaptureReport.link_type``); by default it
    comes from a :class:`Frame`'s own, from a Scapy packet's first layer, and
    is Ethernet for other bytes. Ethernet
    (with 802.1Q/802.1ad tags), raw IP and Linux cooked captures are decoded;
    anything else is unparsed.
    """
    if isinstance(packet, (bytes, bytearray, memoryview)):
        if link_type is None:
            link_type = packet.link_type if isinstance(packet, Frame) else LINKTYPE_ETHERNET
            if link_type is None:
                return PacketClass("unparsed", "the capture could not tell its link type")
        return _classify_bytes(bytes(packet), link_type)
    if link_type is None:
        link_type = _link_type_of(packet)
        if link_type is None:
            return PacketClass(
                "unparsed",
                f"a {type(packet).__name__} packet: pass link_type= for its capture",
            )
    try:
        data = bytes(packet)
    except Exception as exc:
        return PacketClass("unparsed", f"its bytes could not be read ({exc!r})")
    return _classify_bytes(data, link_type)


def source_mac(packet: Any) -> str | None:
    """The Ethernet source address of *packet*, as ``aa:bb:...``; None when it has none to read."""
    link_type = getattr(packet, "link_type", None) or _link_type_of(packet)
    if isinstance(packet, (bytes, bytearray, memoryview)) and not isinstance(packet, Frame):
        link_type = LINKTYPE_ETHERNET
    if link_type != LINKTYPE_ETHERNET:
        return None
    try:
        data = bytes(packet)[:14]
    except Exception:
        return None
    return data[6:12].hex(":") if len(data) == 14 else None


def _link_type_of(packet: Any) -> int | None:
    return {
        "Ether": LINKTYPE_ETHERNET,
        "IP": LINKTYPE_RAW,
        "IPv6": LINKTYPE_RAW,
        "CookedLinux": LINKTYPE_LINUX_SLL,
        "CookedLinuxV2": LINKTYPE_LINUX_SLL2,
    }.get(type(packet).__name__)


def _classify_bytes(data: bytes, link_type: int) -> PacketClass:
    if link_type == LINKTYPE_ETHERNET:
        return _ethernet(data)
    if link_type in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
        if not data:
            return PacketClass("unparsed", "an empty raw IP frame")
        version = data[0] >> 4
        if version == 4:
            return _ipv4(data, ())
        if version == 6:
            return _ipv6(data, ())
        return PacketClass("unparsed", f"a raw IP frame of version {version}")
    if link_type == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return PacketClass(
                "unparsed", f"a {len(data)}-byte frame has no complete cooked header"
            )
        return _ethertype(struct.unpack("!H", data[14:16])[0], data[16:], ())
    if link_type == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return PacketClass(
                "unparsed", f"a {len(data)}-byte frame has no complete cooked header"
            )
        return _ethertype(struct.unpack("!H", data[0:2])[0], data[20:], ())
    return PacketClass("unparsed", f"link type {link_type} is not decoded")


def _ethernet(data: bytes) -> PacketClass:
    if len(data) < 14:
        return PacketClass("unparsed", f"a {len(data)}-byte frame has no complete Ethernet header")
    ethertype, offset = struct.unpack("!H", data[12:14])[0], 14
    vlans: list[int] = []
    while ethertype in _VLAN_TAGS:
        if len(vlans) == _MAX_VLAN_TAGS:
            return PacketClass("unparsed", f"more than {_MAX_VLAN_TAGS} VLAN tags")
        if len(data) < offset + 4:
            return PacketClass("unparsed", "a VLAN tag cut short", vlan_ids=tuple(vlans))
        tci, ethertype = struct.unpack("!HH", data[offset : offset + 4])
        vlans.append(tci & 0x0FFF)
        offset += 4
    return _ethertype(ethertype, data[offset:], tuple(vlans))


def _ethertype(ethertype: int, payload: bytes, vlans: tuple[int, ...]) -> PacketClass:
    if ethertype == _ETHERTYPE_IPV4:
        return _ipv4(payload, vlans)
    if ethertype == _ETHERTYPE_IPV6:
        return _ipv6(payload, vlans)
    if ethertype == _ETHERTYPE_ARP:
        return _arp(payload, vlans)
    if ethertype == _beacon.ETHERTYPE and payload.startswith(_beacon.MAGIC):
        return PacketClass("beacon", vlan_ids=vlans)
    return PacketClass(
        "unparsed",
        f"EtherType {ethertype:#06x} is not decoded, and could carry IP",
        vlan_ids=vlans,
    )


def _arp(arp: bytes, vlans: tuple[int, ...]) -> PacketClass:
    """ARP for IPv4 over Ethernet, and nothing after it but padding."""
    reason = None
    if len(arp) < 28:
        reason = f"an ARP packet cut short ({len(arp)} of 28 bytes)"
    elif arp[:6] != b"\x00\x01\x08\x00\x06\x04":
        reason = "an ARP packet not for IPv4 over Ethernet"
    elif arp[28:].strip(b"\x00"):
        reason = f"an ARP packet with {len(arp) - 28} bytes after it that are not padding"
    if reason is not None:
        return PacketClass("unparsed", reason, vlan_ids=vlans)
    return PacketClass("arp", vlan_ids=vlans)


#: The sizes a TCP option can have: MSS, window scale, SACK permitted, SACK, timestamps.
_TCP_SIZES = {2: (4,), 3: (3,), 4: (2,), 5: (10, 18, 26, 34), 8: (10,)}


def _options(raw: bytes, sizes: Mapping[int, tuple[int, ...]] | None = None) -> tuple[int, ...]:
    """The option numbers in an IPv4 or TCP header's option bytes, padding left out.

    A 0 at the end says that the bytes hold more than those options: data after
    the end of the list, or an option whose length is not one its number (in
    *sizes*) can have, that runs past the header, or that comes twice.
    """
    found: list[int] = []
    at, odd = 0, False
    while at < len(raw) and raw[at] != 0:  # 0 ends the list
        if raw[at] == 1:  # no-operation, one byte
            at += 1
            continue
        kind, length = raw[at], raw[at + 1] if at + 1 < len(raw) else 0
        if sizes is not None:
            odd = odd or kind in found or length not in sizes.get(kind, (length,))
        found.append(kind)
        if length < 2 or at + length > len(raw):  # what follows cannot be told apart
            return (*found, 0)
        at += length
    if odd or raw[at + 1 :].strip(b"\x00"):
        found.append(0)
    return tuple(found)


def _bounds(datagram: bytes, total: int) -> dict[str, Any]:
    """How the bytes captured compare with the length the datagram gives."""
    rest = datagram[total:]
    return {"cut": len(datagram) < total, "trailing": len(rest) if rest.strip(b"\x00") else 0}


def _ipv4(ip: bytes, vlans: tuple[int, ...]) -> PacketClass:
    if len(ip) < 20:
        return PacketClass(
            "unparsed",
            f"an IPv4 header cut short ({len(ip)} of 20 bytes)",
            family=4,
            vlan_ids=vlans,
        )
    version, ihl = ip[0] >> 4, (ip[0] & 0x0F) * 4
    source, destination = _address(ip[12:16]), _address(ip[16:20])
    base: dict[str, Any] = {
        "family": 4,
        "source": source,
        "destination": destination,
        "vlan_ids": vlans,
    }
    total = struct.unpack("!H", ip[2:4])[0]
    if version != 4 or ihl < 20 or total < ihl:
        return PacketClass(
            "unparsed",
            f"a malformed IPv4 header (version {version}, header {ihl} bytes, total {total})",
            **base,
        )
    if len(ip) < ihl:
        return PacketClass("unparsed", f"IPv4 options cut short ({len(ip)} of {ihl} bytes)", **base)
    base.update(_bounds(ip, total), ip_options=_options(ip[20:ihl]))
    protocol, flags = ip[9], struct.unpack("!H", ip[6:8])[0]
    offset, more = (flags & 0x1FFF) * 8, bool(flags & 0x2000)
    if offset or more:
        base.update(
            fragment="first" if offset == 0 else "non_first",
            fragment_id=struct.unpack("!H", ip[4:6])[0],
            fragment_offset=offset,
            fragment_length=total - ihl,
            more_fragments=more,
        )
    return _upper(protocol, ip[ihl:total], base)


def _ipv6(ip: bytes, vlans: tuple[int, ...]) -> PacketClass:
    if len(ip) < 40:
        return PacketClass(
            "unparsed",
            f"an IPv6 header cut short ({len(ip)} of 40 bytes)",
            family=6,
            vlan_ids=vlans,
        )
    base: dict[str, Any] = {
        "family": 6,
        "source": _address(ip[8:24]),
        "destination": _address(ip[24:40]),
        "vlan_ids": vlans,
    }
    if ip[0] >> 4 != 6:
        return PacketClass("unparsed", f"a malformed IPv6 header (version {ip[0] >> 4})", **base)
    end = 40 + struct.unpack("!H", ip[4:6])[0]
    base.update(_bounds(ip, end))
    protocol, offset = ip[6], 40
    chain: list[str] = []
    while protocol in _EXTENSIONS:
        if len(chain) == _MAX_EXTENSIONS:
            return PacketClass("unparsed", f"more than {_MAX_EXTENSIONS} extension headers", **base)
        chain.append(_EXTENSIONS[protocol])
        base["extension_headers"] = tuple(chain)
        if len(ip) < offset + 8:
            return PacketClass("unparsed", f"the {chain[-1]} header is cut short", **base)
        header = ip[offset : offset + 8]
        if protocol == 44:
            raw = struct.unpack("!H", header[2:4])[0]
            at = raw & 0xFFF8
            if "fragment" in chain[:-1]:
                return PacketClass("unparsed", "two fragment headers", **base)
            base.update(
                fragment="first" if at == 0 else "non_first",
                fragment_id=struct.unpack("!I", header[4:8])[0],
                fragment_offset=at,
                fragment_length=end - offset - 8,
                more_fragments=bool(raw & 1),
            )
            length = 8
        elif protocol == 51:
            length = (header[1] + 2) * 4
        else:
            length = (header[1] + 1) * 8
        protocol, offset = header[0], offset + length
        if base.get("fragment") == "non_first":
            break  # what follows is data, not headers
    if end < offset:
        return PacketClass("unparsed", "the payload length ends inside the headers", **base)
    return _upper(protocol, ip[offset:end], base)


def _upper(protocol: int, payload: bytes, base: dict[str, Any]) -> PacketClass:
    kind = _NAMES.get(protocol, "ip_protocol")
    base["protocol"] = protocol
    if base.get("fragment") == "non_first":
        return PacketClass(kind, **base)  # no transport header here, only data
    needed = _NEEDED.get(protocol, 0)
    if len(payload) < needed:
        what = "a first fragment too short" if base.get("fragment") else "cut short"
        return PacketClass(
            "unparsed",
            f"the {kind} header is {what} ({len(payload)} of the {needed} bytes needed)",
            **base,
        )
    if protocol in (6, 17, 132):
        base["source_port"], base["destination_port"] = struct.unpack("!HH", payload[:4])
    if protocol == 6:
        bits = payload[13]
        base["tcp_seq"] = int.from_bytes(payload[4:8], "big")
        base["tcp_flags"] = "".join(c for i, c in enumerate(FLAG_LETTERS) if bits & (1 << i))
        base["tcp_options"] = _options(payload[20 : (payload[12] >> 4) * 4], _TCP_SIZES)
    elif protocol in (1, 58):
        base["icmp_type"] = payload[0]
    elif protocol == 47:
        base["gre_protocol"] = struct.unpack("!H", payload[2:4])[0]
    elif protocol == 17 and len(payload) >= 8:
        base["trailing"] += max(0, len(payload) - struct.unpack("!H", payload[4:6])[0])
    return PacketClass(kind, carried=_carried(protocol, payload), **base)


def _carried(protocol: int, payload: bytes) -> bytes | None:
    """The bytes above the transport header, read from its own length fields."""
    if protocol in (1, 58):
        return payload
    if protocol == 6:
        start = (payload[12] >> 4) * 4
        return payload[start:] if start >= 20 else None
    if protocol == 17 and len(payload) >= 8:
        end = struct.unpack("!H", payload[4:6])[0]
        return payload[8:end] if end >= 8 else None  # a first fragment holds only a part
    return None


def _address(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def fragments_overlap(classes: Iterable[PacketClass]) -> bool:
    """True if two of these fragments of one datagram cover the same bytes."""
    groups: dict[tuple[Any, ...], list[tuple[int, int]]] = {}
    for shape in classes:
        if shape.fragment is None or shape.fragment_offset is None or shape.fragment_length is None:
            continue
        # IPv6 has no protocol in a datagram's identity (RFC 8200, 4.5): fragments
        # may give different ones, and still be reassembled together.
        protocol = shape.protocol if shape.family == 4 else None
        key = (shape.family, shape.source, shape.destination, protocol, shape.fragment_id)
        groups.setdefault(key, []).append(
            (shape.fragment_offset, shape.fragment_offset + shape.fragment_length)
        )
    for spans in groups.values():
        spans.sort()
        if any(start < previous_end for (_, previous_end), (start, _) in itertools.pairwise(spans)):
            return True
    return False
