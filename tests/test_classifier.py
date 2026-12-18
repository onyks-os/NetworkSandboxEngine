"""nse.classify: each shape read as itself, and anything unreadable as unparsed."""

from __future__ import annotations

import struct
from typing import Any

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, CookedLinux, Dot1Q, Ether
from scapy.packet import Raw

from nse import classify
from nse._agents import shape as builder
from nse.classifier import (
    LINKTYPE_IPV4,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_LINUX_SLL2,
    LINKTYPE_RAW,
    fragments_overlap,
)
from nse.core import probe_packets
from nse.formats import beacon

PROBE = "0123456789abcdef01234567"
MARKER = probe_packets.marker(PROBE)
V4 = ("10.0.1.2", "10.0.1.1")
V6 = ("fd00::2", "fd00::1")


def ether(ip: bytes, ethertype: int | None = None) -> bytes:
    if ethertype is None:
        ethertype = 0x0800 if ip[0] >> 4 == 4 else 0x86DD
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack("!H", ethertype) + ip


def plan(family: int, shape: dict[str, Any], *, port: int = 9999) -> dict[str, Any]:
    return {
        "family": family,
        "host": (V4 if family == 4 else V6)[1],
        "port": port,
        "payload": MARKER.hex(),
        "source_port": 40000 if port else 0,
        "shape": shape,
    }


def built(family: int, shape: dict[str, Any], **kwargs: Any) -> list[bytes]:
    source = (V4 if family == 4 else V6)[0]
    return [ether(p) for p in builder.build(plan(family, shape, **kwargs), source, ident=77)]


# ------------------------------------------------------------------ each shape


@pytest.mark.parametrize("family", [4, 6])
def test_fragments_are_a_first_and_a_non_first_with_ports_only_in_the_first(family: int) -> None:
    first, second = (classify(p) for p in built(family, {"name": "fragments"}))
    assert (first.kind, second.kind) == ("udp", "udp")
    assert (first.fragment, second.fragment) == ("first", "non_first")
    assert first.fragment_id == second.fragment_id == 77
    assert (first.fragment_offset, first.fragment_length, first.more_fragments) == (0, 48, True)
    assert (second.fragment_offset, second.fragment_length, second.more_fragments) == (
        48,
        48,
        False,
    )
    assert (first.source_port, first.destination_port) == (40000, 9999)
    assert (second.source_port, second.destination_port) == (None, None)
    assert first.extension_headers == (() if family == 4 else ("fragment",))
    assert not fragments_overlap([first, second])
    assert "first fragment id 77 at 0 (+48, more)" in first.describe()


@pytest.mark.parametrize("family", [4, 6])
def test_overlapping_fragments_overlap(family: int) -> None:
    packets = built(family, {"name": "fragments", "overlapping": True})
    classes = [classify(p) for p in packets]
    assert classes[1].fragment_offset == 32
    assert fragments_overlap(classes)
    assert all(MARKER in p for p in packets)


def test_overlap_is_per_datagram() -> None:
    first, second = (classify(p) for p in built(4, {"name": "fragments", "overlapping": True}))
    other = classify(built(4, {"name": "fragments", "only": "non_first"})[0])
    assert not fragments_overlap([first, other.__class__(**{**_fields(other), "fragment_id": 1})])
    assert fragments_overlap(
        [first, second, classify(built(4, {"name": "tcp_flags", "flags": "S"})[0])]
    )


def _fields(shape: Any) -> dict[str, Any]:
    return {name: getattr(shape, name) for name in shape.__slots__}


@pytest.mark.parametrize("header", ["hop_by_hop", "destination_options", "routing"])
def test_an_ipv6_extension_header_before_udp(header: str) -> None:
    (packet,) = built(6, {"name": "extension_header", "header": header})
    shape = classify(packet)
    assert shape.kind == "udp"
    assert shape.extension_headers == (header,)
    assert shape.destination_port == 9999
    assert f"via {header}" in shape.describe()


@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize(("flags", "read"), [("", ""), ("FPU", "FPU"), ("SF", "FS"), ("RA", "RA")])
def test_tcp_flags_are_read_exactly(family: int, flags: str, read: str) -> None:
    (packet,) = built(family, {"name": "tcp_flags", "flags": flags})
    shape = classify(packet)
    assert (shape.kind, shape.tcp_flags) == ("tcp", read)
    assert shape.fragment is None


@pytest.mark.parametrize("family", [4, 6])
def test_sctp_gre_and_an_arbitrary_protocol(family: int) -> None:
    (sctp,) = built(family, {"name": "ip_protocol", "ip_protocol": 132})
    (gre,) = built(family, {"name": "ip_protocol", "ip_protocol": 47}, port=0)
    (other,) = built(family, {"name": "ip_protocol", "ip_protocol": 253}, port=0)
    assert (classify(sctp).kind, classify(sctp).destination_port) == ("sctp", 9999)
    assert (classify(gre).kind, classify(gre).gre_protocol) == ("gre", builder.GRE_PROTOCOL)
    assert (classify(other).kind, classify(other).protocol) == ("ip_protocol", 253)
    assert "protocol 253" in classify(other).describe()


def test_ordinary_traffic() -> None:
    cases = {
        "tcp": Ether() / IP(src=V4[0], dst=V4[1]) / TCP(sport=1, dport=443, flags="S"),
        "udp": Ether() / IP(src=V4[0], dst=V4[1]) / UDP(sport=1, dport=53),
        "icmp": Ether() / IP(src=V4[0], dst=V4[1]) / ICMP(),
        "icmpv6": Ether() / IPv6(src=V6[0], dst=V6[1]) / ICMPv6EchoRequest(),
    }
    for kind, packet in cases.items():
        shape = classify(Ether(bytes(packet)))
        assert shape.kind == kind, shape
    assert classify(Ether(bytes(cases["tcp"]))).tcp_flags == "S"
    assert classify(Ether(bytes(cases["icmp"]))).icmp_type == 8
    assert classify(Ether(bytes(cases["icmpv6"]))).icmp_type == 128
    assert classify(Ether(bytes(cases["udp"]))).describe() == (
        "IPv4 udp 10.0.1.2 -> 10.0.1.1 port 1 -> 53"
    )


def test_a_non_first_tcp_fragment_has_no_ports_even_if_its_data_looks_like_a_header() -> None:
    data = bytes(TCP(sport=1234, dport=53, flags="S"))
    packet = IP(src=V4[0], dst=V4[1], proto=6, frag=10) / Raw(data)
    shape = classify(bytes(packet), link_type=LINKTYPE_RAW)
    assert (shape.kind, shape.fragment) == ("tcp", "non_first")
    assert (shape.source_port, shape.destination_port, shape.tcp_flags) == (None, None, None)


# ------------------------------------------------------------------ not IP


def test_arp_and_beacons_are_known_not_ip() -> None:
    arp = classify(Ether(bytes(Ether() / ARP())))
    frame = classify(beacon.frame("start", "ab" * 16))
    assert (arp.kind, arp.is_ip, arp.describe()) == ("arp", False, "arp")
    assert frame.kind == "beacon"


def test_an_unknown_ethertype_is_unparsed() -> None:
    shape = classify(ether(b"\x00" * 30, 0x88CC))
    assert shape.unparsed
    assert "EtherType 0x88cc" in (shape.reason or "")
    assert classify(ether(b"\x00" * 30, beacon.ETHERTYPE)).unparsed  # no magic: not ours


def test_vlan_tags_are_read_through() -> None:
    packet = Ether() / Dot1Q(vlan=7) / Dot1Q(vlan=9) / IP(src=V4[0], dst=V4[1]) / UDP(dport=53)
    shape = classify(bytes(packet))
    assert (shape.kind, shape.vlan_ids) == ("udp", (7, 9))
    deep = Ether() / Dot1Q() / Dot1Q() / Dot1Q() / Dot1Q() / Dot1Q() / IP()
    assert "more than 4 VLAN tags" in (classify(bytes(deep)).reason or "")
    assert "VLAN tag cut short" in (classify(bytes(Ether() / Dot1Q())[:16]).reason or "")


# ------------------------------------------------------------------ link types


def test_raw_ip_and_cooked_captures() -> None:
    ip = bytes(IP(src=V4[0], dst=V4[1]) / UDP(dport=53))
    assert classify(ip, link_type=LINKTYPE_RAW).kind == "udp"
    assert classify(ip, link_type=LINKTYPE_IPV4).kind == "udp"
    assert classify(IP(ip)).kind == "udp"  # a Scapy packet starting at IP
    six = bytes(IPv6(src=V6[0], dst=V6[1]) / UDP(dport=53))
    assert classify(six, link_type=LINKTYPE_RAW).family == 6
    cooked = bytes(CookedLinux(proto=0x0800) / IP(ip))
    assert classify(cooked, link_type=LINKTYPE_LINUX_SLL).kind == "udp"
    assert classify(CookedLinux(cooked)).kind == "udp"
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, b"") + ip
    assert classify(sll2, link_type=LINKTYPE_LINUX_SLL2).kind == "udp"


@pytest.mark.parametrize(
    ("data", "link_type", "reason"),
    [
        (b"", LINKTYPE_RAW, "an empty raw IP frame"),
        (b"\x50" + bytes(30), LINKTYPE_RAW, "raw IP frame of version 5"),
        (bytes(10), LINKTYPE_LINUX_SLL, "no complete cooked header"),
        (bytes(10), LINKTYPE_LINUX_SLL2, "no complete cooked header"),
        (bytes(40), 147, "link type 147 is not decoded"),
        (bytes(10), 1, "no complete Ethernet header"),
    ],
)
def test_frames_that_cannot_be_read(data: bytes, link_type: int, reason: str) -> None:
    shape = classify(data, link_type=link_type)
    assert shape.unparsed
    assert reason in (shape.reason or "")
    assert shape.describe().startswith("unparsed: ")


def test_a_scapy_packet_of_an_unknown_link_or_one_that_cannot_be_rebuilt() -> None:
    assert "pass link_type=" in (classify(Raw(b"x")).reason or "")

    class Broken:
        def __bytes__(self) -> bytes:
            raise RuntimeError("gone")

    assert "could not be read" in (classify(Broken(), link_type=1).reason or "")


# ------------------------------------------------------------------ broken headers


def _v4(**fields: Any) -> bytes:
    return bytes(IP(src=V4[0], dst=V4[1], **fields) / UDP(sport=1, dport=53) / Raw(MARKER))


@pytest.mark.parametrize(
    ("ip", "ethertype", "reason"),
    [
        (_v4()[:12], 0x0800, "IPv4 header cut short (12 of 20 bytes)"),
        (b"\x44" + _v4()[1:], 0x0800, "malformed IPv4 header (version 4, header 16 bytes"),
        (b"\x65" + _v4()[1:], 0x0800, "malformed IPv4 header (version 6, header 20 bytes"),
        (_v4(ihl=8)[:28], 0x0800, "IPv4 options cut short (28 of 32 bytes)"),
        (_v4()[:2] + b"\x00\x05" + _v4()[4:], 0x0800, "total 5"),
        (_v4()[:22], 0x0800, "the udp header is cut short (2 of the 4"),  # snap length
        (bytes(IPv6(src=V6[0], dst=V6[1]))[:30], 0x86DD, "IPv6 header cut short"),
        (_v4(), 0x86DD, "malformed IPv6 header (version 4)"),
    ],
)
def test_broken_ip_headers_are_unparsed(ip: bytes, ethertype: int, reason: str) -> None:
    shape = classify(ether(ip, ethertype))
    assert shape.unparsed, shape
    assert reason in (shape.reason or ""), shape.reason


def test_a_cut_transport_header_keeps_the_addresses() -> None:
    ip = bytes(IP(src=V4[0], dst=V4[1]) / TCP(sport=1, dport=443))[:30]
    shape = classify(ether(ip))
    assert shape.unparsed
    assert (shape.source, shape.destination, shape.protocol) == (*V4, 6)
    assert "the tcp header is cut short (10 of the 14 bytes needed)" in (shape.reason or "")
    assert shape.describe().startswith("unparsed (10.0.1.2 -> 10.0.1.1): ")


def test_a_tiny_first_fragment_is_unparsed() -> None:
    """A first fragment too short for the TCP flags: the classic filter evasion."""
    ip = bytes(IP(src=V4[0], dst=V4[1], proto=6, flags="MF") / Raw(b"\x04\xd2\x00\x35" + bytes(4)))
    shape = classify(ether(ip))
    assert shape.unparsed
    assert shape.fragment == "first"
    assert "a first fragment too short" in (shape.reason or "")


def _v6(next_header: int, extension: bytes, payload_length: int | None = None) -> bytes:
    body = extension
    length = len(body) if payload_length is None else payload_length
    return (
        struct.pack("!IHBB", 6 << 28, length, next_header, 64)
        + bytes(IPv6(src=V6[0], dst=V6[1]))[8:40]
        + body
    )


def test_broken_extension_chains_are_unparsed() -> None:
    cut = classify(ether(_v6(0, b"\x11\x00\x01")))
    assert cut.unparsed
    assert cut.extension_headers == ("hop_by_hop",)
    assert "the hop_by_hop header is cut short" in (cut.reason or "")
    fragment = struct.pack("!BBHI", 44, 0, 1, 5)
    twice = classify(ether(_v6(44, fragment + fragment)))
    assert "two fragment headers" in (twice.reason or "")
    inside = classify(ether(_v6(0, b"\x11\x00\x01\x04" + bytes(4), payload_length=4)))
    assert "the payload length ends inside the headers" in (inside.reason or "")
    looping = classify(
        ether(_v6(60, b"\x3c\x00\x01\x04" + bytes(4) * 1 + b"\x3c\x00\x01\x04" * 40))
    )
    assert looping.unparsed


def test_an_authentication_header_is_walked() -> None:
    ah = struct.pack("!BBH", 17, 1, 0) + bytes(8)  # 12 bytes: (1 + 2) * 4
    udp = bytes(UDP(sport=1, dport=53))
    shape = classify(ether(_v6(51, ah + udp)))
    assert (shape.kind, shape.extension_headers, shape.destination_port) == (
        "udp",
        ("authentication",),
        53,
    )


def test_a_frame_is_read_with_its_own_link_type() -> None:
    import pickle

    from nse.classifier import Frame

    ip = bytes(IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=53) / Raw(b"q"))
    frame = Frame(ip, time=1.5, index=7, link_type=LINKTYPE_RAW)
    assert classify(frame).kind == "udp"  # raw IP, not taken for Ethernet
    assert classify(frame).carried == b"q"
    unknown = Frame(ip, time=1.5, index=7, link_type=None)
    assert classify(unknown).unparsed  # a capture that could not tell is never guessed
    again = pickle.loads(pickle.dumps(frame))
    assert isinstance(again, Frame)
    assert (bytes(again), again.time, again.nse_index, again.link_type) == (ip, 1.5, 7, 101)
