"""The bytes of each stimulus, and finding a stimulus and its reply in a capture."""

from __future__ import annotations

import ipaddress
from typing import Any

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from nse.core import probe_packets
from nse.models.stimulus import Endpoint, StimulusResult

PROBE = "0123456789abcdef01234567"


def _result(**fields: Any) -> StimulusResult:
    base: dict[str, Any] = {
        "kind": "udp",
        "transport": "udp",
        "family": 4,
        "probe_id": PROBE,
        "destination": Endpoint(address="192.0.2.1", port=53),
        "source": Endpoint(address="10.0.1.2", port=40000),
        "payload": b"",
        "outcome": "sent",
    }
    base.update(fields)
    return StimulusResult(**base)


def test_the_probe_id_is_found_wherever_it_is_carried() -> None:
    assert probe_packets.extract_probe_id(b"xx" + probe_packets.marker(PROBE)) == PROBE
    assert probe_packets.extract_probe_id(probe_packets.stun_binding_request(PROBE)) == PROBE
    query = probe_packets.dns_query(PROBE, probe_packets.dns_qname(PROBE, "nse.test"), "A")
    assert probe_packets.extract_probe_id(query) == PROBE
    assert probe_packets.extract_probe_id(probe_packets.quic_initial(PROBE)) == PROBE
    assert probe_packets.extract_probe_id(probe_packets.icmp_echo(PROBE, 4)) == PROBE
    assert probe_packets.extract_probe_id(b"nse-probe:short") is None
    assert probe_packets.extract_probe_id(b"\x00" * 40) is None


@pytest.mark.parametrize("family", [4, 6])
def test_icmp_echo_is_a_valid_echo_request(family: int) -> None:
    raw = probe_packets.icmp_echo(PROBE, family)
    if family == 4:
        echo = ICMP(raw)
        assert echo.type == 8
        assert echo.id == int(PROBE[:4], 16)
        assert probe_packets.checksum(raw) == 0  # a correct checksum sums to zero
        assert bytes(echo.payload) == probe_packets.marker(PROBE)
    else:
        assert raw[0] == 128
        assert raw[2:4] == b"\x00\x00"
    assert raw[1] == 0  # code 0: an echo request has no other


def test_checksum_pads_only_an_odd_length() -> None:
    assert probe_packets.checksum(b"\x00\x00\x01") == 0xFEFF  # 0x0100, not 0x0001


def test_checksum_of_odd_length_data() -> None:
    assert probe_packets.checksum(b"\x01") == 0xFEFF
    assert probe_packets.checksum(b"\xff\xff\xff\xff") == 0


def test_dns_query_and_response_parsing() -> None:
    query = probe_packets.dns_query(PROBE, "nse-x.example", "AAAA")
    assert query[:2] == bytes.fromhex(PROBE[:4])
    assert query[2:4] == b"\x01\x00"
    parsed = probe_packets.parse_dns(query)
    assert parsed.qname == "nse-x.example"
    assert parsed.rcode_name == "NOERROR"
    # A response with a compressed answer of each family and an unknown rcode.
    answer = (
        query[:2]
        + b"\x81\x8b\x00\x01\x00\x06\x00\x00\x00\x00"
        + query[12:]
        + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01"
        + b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10"
        + bytes(15)
        + b"\x01"
        + b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x02hi"
        # Text as long as an address is not one, and a length takes both its bytes.
        + b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x04\x03abc"
        + b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x01\x04"
        + bytes(0x104)
        + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x02"
    )
    parsed = probe_packets.parse_dns(answer)
    assert parsed.addresses == ("192.0.2.1", "::1", "192.0.2.2")
    assert parsed.rcode == 11
    assert parsed.rcode_name == "RCODE11"


@pytest.mark.parametrize(
    "message",
    [
        b"\x00" * 5,
        b"\x00\x00\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc",  # name runs off the end
        b"\x00\x00\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c",  # pointer to itself
        b"\x00\x00\x80\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\x01",
    ],
)
def test_malformed_dns_is_a_value_error(message: bytes) -> None:
    with pytest.raises(ValueError):
        probe_packets.parse_dns(message)


def test_a_source_whose_address_is_not_known_matches_by_its_port() -> None:
    unknown = Endpoint(address="", port=41000)
    assert probe_packets._from_endpoint("192.0.2.7", 41000, unknown)
    assert not probe_packets._from_endpoint("192.0.2.7", 41001, unknown)


def test_a_header_alone_is_a_dns_message() -> None:
    parsed = probe_packets.parse_dns(bytes(12))
    assert (parsed.qname, parsed.addresses) == (None, ())


def test_a_dns_name_far_into_the_message_and_not_ascii() -> None:
    # The second question points at offset 256, past what one byte of a pointer holds.
    long_name = (b"\x3c" + b"a" * 60) * 4 + b"\x02n\xff\x00"
    message = b"\x00\x00\x81\x80\x00\x02" + bytes(6) + long_name + bytes(4) + b"\xc1\x00" + bytes(4)
    assert probe_packets.parse_dns(message).qname == "n\ufffd"


def test_invalid_dns_names_are_refused() -> None:
    for name in ("a..b", "x" * 64 + ".test"):
        with pytest.raises(ValueError):
            probe_packets.dns_query(PROBE, name, "A")


@pytest.mark.parametrize(("address", "port"), [("10.0.1.2", 40000), ("fd00:1::2", 3478)])
def test_stun_mapped_address_round_trip(address: str, port: int) -> None:
    from nse._agents.receiver import stun_response

    request = probe_packets.stun_binding_request(PROBE)
    assert len(request) == 20
    assert request[8:20] == bytes.fromhex(PROBE)
    response, label = stun_response(request, (address, port))
    assert label == "binding"
    assert response is not None
    assert probe_packets.parse_stun_mapped_address(response) == Endpoint(address=address, port=port)


def test_stun_parsing_ignores_what_is_not_a_success_response() -> None:
    assert probe_packets.parse_stun_mapped_address(b"\x00" * 10) is None
    request = probe_packets.stun_binding_request(PROBE)
    assert probe_packets.parse_stun_mapped_address(request) is None
    # A success response with only an unknown, padded attribute.
    other = b"\x01\x01\x00\x08" + request[4:20] + b"\x80\x22\x00\x03abc\x00"
    assert probe_packets.parse_stun_mapped_address(other) is None


def _xor_mapped(address: str, port: int) -> bytes:
    cookie = probe_packets.STUN_COOKIE.to_bytes(4, "big")
    raw = bytes(a ^ b for a, b in zip(ipaddress.ip_address(address).packed, cookie, strict=True))
    value = b"\x00\x01" + (port ^ (probe_packets.STUN_COOKIE >> 16)).to_bytes(2, "big") + raw
    return b"\x00\x20\x00\x08" + value


def _stun(kind: int, attributes: bytes, length: int | None = None) -> bytes:
    declared = len(attributes) if length is None else length
    return (
        kind.to_bytes(2, "big")
        + declared.to_bytes(2, "big")
        + probe_packets.STUN_COOKIE.to_bytes(4, "big")
        + bytes.fromhex(PROBE)
        + attributes
    )


def test_stun_attributes_are_walked_to_the_mapped_address() -> None:
    padded = b"\x80\x22\x01\x2d" + bytes(301) + bytes(3)  # 301 bytes, padded to 304
    cut_ipv6 = b"\x00\x20\x00\x08\x00\x02" + bytes(6)  # an IPv6 address in 4 bytes
    mapped = _xor_mapped("10.0.1.2", 40000)
    response = _stun(0x0101, padded + cut_ipv6 + mapped)
    assert probe_packets.parse_stun_mapped_address(response) == Endpoint(
        address="10.0.1.2", port=40000
    )
    assert probe_packets.extract_probe_id(response) == PROBE
    # Past the declared length, or in what is not a success response: not an answer.
    assert probe_packets.parse_stun_mapped_address(_stun(0x0101, mapped, length=0)) is None
    assert probe_packets.parse_stun_mapped_address(_stun(0x0001, mapped)) is None
    assert probe_packets.extract_probe_id(_stun(0x0201, b"")) is None


def test_probe_ids_are_found_past_a_packet_that_cannot_be_read() -> None:
    class Broken:
        def __bytes__(self) -> bytes:
            raise RuntimeError("gone")

    marked = b"xx" + probe_packets.marker(PROBE)
    query = probe_packets.dns_query(PROBE, probe_packets.dns_qname(PROBE, "nse.test"), "A")
    found = probe_packets.probe_ids_anywhere([Broken(), marked, query])
    assert list(found) == [PROBE]
    assert found[PROBE][0] is marked
    assert found[PROBE][1] is query


def test_quic_initial_shape() -> None:
    datagram = probe_packets.quic_initial(PROBE)
    assert len(datagram) == probe_packets.QUIC_INITIAL_SIZE
    assert datagram[0] == 0xC3
    assert datagram[1:5] == b"\x00\x00\x00\x01"
    assert datagram[5] == 8
    assert datagram[6:14] == bytes.fromhex(PROBE[:16])
    length = int.from_bytes(datagram[16:18], "big") & 0x3FFF
    assert 18 + length == len(datagram)  # the Length field covers the rest


def test_family_of_refuses_names() -> None:
    assert probe_packets.family_of("::1") == 6
    with pytest.raises(ValueError):
        probe_packets.family_of("localhost")


# --------------------------------------------------------------------------- captures


def _frame(packet: Any) -> Any:
    return Ether(bytes(Ether() / packet))


def test_udp_requests_and_replies_are_found_by_probe_or_port() -> None:
    result = _result()
    out = _frame(
        IP(src="10.0.1.2", dst="192.0.2.1")
        / UDP(sport=40000, dport=53)
        / Raw(probe_packets.marker(PROBE))
    )
    natted = _frame(  # source rewritten on the way: still the probe
        IP(src="10.9.9.9", dst="192.0.2.1")
        / UDP(sport=1, dport=53)
        / Raw(probe_packets.marker(PROBE))
    )
    other_probe = _frame(
        IP(src="10.0.1.2", dst="192.0.2.1")
        / UDP(sport=1, dport=53)
        / Raw(probe_packets.marker("f" * 24))
    )
    wrong_port = _frame(IP(dst="192.0.2.1") / UDP(sport=40000, dport=54))
    back = _frame(IP(src="192.0.2.1", dst="10.0.1.2") / UDP(sport=53, dport=40000) / Raw(b"x"))
    unrelated = _frame(IP(src="192.0.2.1", dst="10.0.1.2") / UDP(sport=53, dport=1))
    tcp = _frame(IP(dst="192.0.2.1") / TCP(sport=40000, dport=53))
    arp_like = Ether() / Raw(b"\x00" * 30)
    # From another host: a reply only under NAT, where any source may answer.
    stranger = _frame(IP(src="198.51.100.7", dst="10.0.1.2") / UDP(sport=53, dport=40000))
    other_service = _frame(IP(src="192.0.2.1", dst="10.0.1.2") / UDP(sport=123, dport=40000))
    # What is not the probe comes first: a skipped packet never ends the search.
    packets = [arp_like, tcp, other_service, back, stranger, unrelated, out, natted, other_probe]
    packets.append(wrong_port)
    assert probe_packets.request_packets(result, packets) == [out, natted]
    assert probe_packets.reply_packets(result, packets) == [back]
    assert probe_packets.RequestIndex(result, packets).requests(result) == [out, natted]


def test_a_bare_syn_is_found_by_its_source_port() -> None:
    result = _result(
        kind="tcp_connect", transport="tcp", destination=Endpoint(address="192.0.2.1", port=80)
    )
    syn = _frame(IP(src="10.0.1.2", dst="192.0.2.1") / TCP(sport=40000, dport=80, flags="S"))
    other = _frame(IP(src="10.0.1.2", dst="192.0.2.1") / TCP(sport=40001, dport=80, flags="S"))
    rst = _frame(IP(src="192.0.2.1", dst="10.0.1.2") / TCP(sport=80, dport=40000, flags="RA"))
    assert probe_packets.request_packets(result, [syn, other, rst]) == [syn]
    assert probe_packets.reply_packets(result, [syn, other, rst]) == [rst]


def test_a_result_without_source_is_matched_by_probe_only() -> None:
    result = _result(source=None)
    plain = _frame(IP(dst="192.0.2.1") / UDP(sport=40000, dport=53))
    assert probe_packets.request_packets(result, [plain]) == []


@pytest.mark.parametrize("family", [4, 6])
def test_icmp_echo_and_reply_are_found_by_probe(family: int) -> None:
    dst, src = ("192.0.2.1", "10.0.1.2") if family == 4 else ("2001:db8::1", "fd00:1::2")
    result = _result(
        kind="icmp_echo",
        transport="icmp",
        family=family,
        destination=Endpoint(address=dst, port=0),
        source=None,
    )
    data = probe_packets.marker(PROBE)
    if family == 4:
        request = _frame(IP(src=src, dst=dst) / ICMP(type=8) / Raw(data))
        reply = _frame(IP(src=dst, dst=src) / ICMP(type=0) / Raw(data))
        foreign = _frame(IP(src=src, dst=dst) / ICMP(type=8) / Raw(b"ping"))
        # An ICMP error quoting the request is not its reply.
        error = _frame(IP(src=dst, dst=src) / ICMP(type=3, code=3) / Raw(data))
    else:
        request = _frame(IPv6(src=src, dst=dst) / ICMPv6EchoRequest(data=data))
        reply = _frame(IPv6(src=dst, dst=src) / ICMPv6EchoReply(data=data))
        foreign = _frame(IPv6(src=src, dst=dst) / ICMPv6EchoRequest(data=b"ping"))
        error = _frame(IPv6(src=dst, dst=src) / UDP(sport=1, dport=2) / Raw(data))
    packets = [foreign, error, request, reply]  # what is not the probe comes first
    assert probe_packets.request_packets(result, packets) == [request]
    assert probe_packets.reply_packets(result, packets) == [reply]


# --------------------------------------------------------------------------- NAT


def _nat_result(transport: str, source: tuple[str, int] | None, **fields: Any) -> Any:
    from nse.models.stimulus import Endpoint, StimulusResult

    probe = "abcdefabcdefabcdefabcdef"
    base: dict[str, Any] = {
        "kind": {"udp": "udp", "tcp": "tcp_connect", "icmp": "icmp_echo"}[transport],
        "transport": transport,
        "family": 4,
        "probe_id": probe,
        "destination": Endpoint(address="10.0.1.1", port=0 if transport == "icmp" else 53),
        "source": None if source is None else Endpoint(address=source[0], port=source[1]),
        "payload": probe_packets.marker(probe),
        "outcome": "sent",
    }
    base.update(fields)
    return StimulusResult(**base)


def test_nat_matches_a_rewritten_bare_syn_by_its_bound_port() -> None:
    from scapy.layers.inet import IP, TCP

    result = _nat_result("tcp", ("10.0.1.2", 41000), payload=b"")
    syn = IP(src="10.0.1.2", dst="192.0.2.9") / TCP(sport=41000, dport=5353, flags="S")
    synack = IP(src="192.0.2.9", dst="10.0.1.2") / TCP(sport=5353, dport=41000, flags="SA")
    other = IP(src="10.0.1.2", dst="192.0.2.9") / TCP(sport=41001, dport=5353, flags="S")
    packets = [other, synack, syn]  # what is not the probe comes first
    assert probe_packets.request_packets(result, packets) == []
    assert probe_packets.request_packets(result, packets, nat=True) == [syn]
    assert probe_packets.reply_packets(result, packets, nat=True) == [synack]


def test_nat_with_an_unspecified_or_unknown_source() -> None:
    from scapy.layers.inet import IP, UDP
    from scapy.packet import Raw

    marker = probe_packets.marker("abcdefabcdefabcdefabcdef")
    out = IP(src="10.0.1.2", dst="192.0.2.9") / UDP(sport=40000, dport=5353) / Raw(marker)
    back = IP(src="192.0.2.9", dst="10.0.1.2") / UDP(sport=5353, dport=40000) / Raw(marker)
    wildcard = _nat_result("udp", ("0.0.0.0", 40000))
    assert probe_packets.request_packets(wildcard, [out, back], nat=True) == [out]
    assert probe_packets.reply_packets(wildcard, [out, back], nat=True) == [back]
    for anywhere in ("", "::"):
        assert probe_packets.request_packets(
            _nat_result("udp", (anywhere, 40000)), [out, back], nat=True
        ) == [out]
    unknown = _nat_result("udp", None)  # no source: only the probe ID identifies it
    assert probe_packets.request_packets(unknown, [out, back], nat=True) == [out]
    assert probe_packets.reply_packets(unknown, [out, back], nat=True) == [back]


def test_nat_icmp_still_tells_requests_from_replies_by_type() -> None:
    from scapy.layers.inet import ICMP, IP
    from scapy.packet import Raw

    probe = "abcdefabcdefabcdefabcdef"
    result = _nat_result("icmp", ("10.0.1.2", 0))
    request = IP(
        bytes(IP(src="10.0.1.2", dst="192.0.2.9", proto=1) / Raw(probe_packets.icmp_echo(probe, 4)))
    )
    reply = IP(src="192.0.2.9", dst="10.0.1.2") / ICMP(type=0) / Raw(probe_packets.marker(probe))
    assert probe_packets.request_packets(result, [request, reply], nat=True) == [request]
    assert probe_packets.reply_packets(result, [request, reply], nat=True) == [reply]


def _bare(packet: Any) -> Any:
    """A frame Scapy still dissects as *packet*, whatever its length fields say."""
    return Ether(bytes(Ether() / packet))


MARKED = Raw(probe_packets.marker(PROBE))


@pytest.mark.parametrize(
    ("kind", "frame"),
    [
        # The probe ID only whole past the datagram's own length (link padding).
        ("icmp", _bare(IP(src="10.0.1.2", dst="192.0.2.1", len=40) / ICMP() / MARKED)),
        # A TCP header shorter than its 20-byte minimum, from the bound port.
        ("tcp", _bare(IP(src="10.0.1.2", dst="192.0.2.1") / TCP(sport=40000, dport=53, dataofs=0))),
        # A UDP length shorter than its own header, from the bound port.
        ("udp", _bare(IP(src="10.0.1.2", dst="192.0.2.1") / UDP(sport=40000, dport=53, len=2))),
        # Not IPv6 at all: the version field says 7.
        (
            "udp6",
            _bare(
                IPv6(version=7, src="fd00::2", dst="2001:db8::1")
                / UDP(sport=40000, dport=53)
                / MARKED
            ),
        ),
    ],
)
def test_a_frame_the_network_would_not_carry_is_not_the_probe(kind: str, frame: Any) -> None:
    # Scapy reads each of these anyway; NSE reads them with its own parser and
    # matches none: the stimulus was not on the wire in a form anything would deliver.
    fields: dict[str, Any] = {}
    if kind == "icmp":
        fields = {"kind": "icmp_echo", "transport": "icmp", "source": None}
    elif kind == "tcp":
        fields = {"kind": "tcp_connect", "transport": "tcp"}
    elif kind == "udp6":
        fields = {
            "family": 6,
            "destination": Endpoint(address="2001:db8::1", port=53),
            "source": Endpoint(address="fd00::2", port=40000),
        }
    assert probe_packets.request_packets(_result(**fields), [frame]) == []


def test_a_frame_is_matched_as_its_packet() -> None:
    from nse import Frame

    result = _result()
    out = _frame(IP(src="10.0.1.2", dst="192.0.2.1") / UDP(sport=40000, dport=53) / MARKED)
    back = _frame(IP(src="192.0.2.1", dst="10.0.1.2") / UDP(sport=53, dport=40000) / Raw(b"x"))
    frames = [
        Frame(bytes(p), time=float(i), index=i, link_type=1) for i, p in enumerate([out, back])
    ]
    assert probe_packets.request_packets(result, frames) == [frames[0]]
    assert probe_packets.reply_packets(result, frames) == [frames[1]]
    index = probe_packets.RequestIndex(result, frames)
    assert index.requests(result) == [frames[0]]


def test_a_scoped_destination_matches_the_unscoped_header() -> None:
    """A stimulus to ``ff02::fb%eth0`` is found in a capture of ``ff02::fb`` (#133)."""
    result = _result(
        family=6,
        destination=Endpoint(address="ff02::fb%eth0", port=5353),
        source=Endpoint(address="fe80::2", port=40000),
    )
    out = _frame(
        IPv6(src="fe80::2", dst="ff02::fb")
        / UDP(sport=40000, dport=5353)
        / Raw(probe_packets.marker(PROBE))
    )
    back = _frame(IPv6(src="ff02::fb", dst="fe80::2") / UDP(sport=5353, dport=40000))
    assert probe_packets.request_packets(result, [out, back]) == [out]
    assert probe_packets.reply_packets(result, [out, back]) == [back]
    assert probe_packets.unscoped("fe80::1%eth0") == "fe80::1"
    assert probe_packets.unscoped("10.0.0.1") == "10.0.0.1"


def test_nat_finds_a_probe_whose_source_was_rewritten_by_its_id() -> None:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Raw

    marker = probe_packets.marker("abcdefabcdefabcdefabcdef")
    result = _nat_result("udp", ("10.0.1.2", 40000))
    masqueraded = IP(src="198.51.100.7", dst="10.0.1.1") / UDP(sport=61000, dport=53) / Raw(marker)
    echo = IP(src="10.0.1.1", dst="198.51.100.7") / UDP(sport=53, dport=61000) / Raw(marker)
    assert probe_packets.request_packets(result, [echo, masqueraded], nat=True) == [masqueraded]
    # Without an ID there is nothing but the source to go by.
    syn = IP(src="198.51.100.7", dst="10.0.1.1") / TCP(sport=61000, dport=53, flags="S")
    bare = _nat_result("tcp", ("10.0.1.2", 41000), payload=b"")
    assert probe_packets.request_packets(bare, [syn], nat=True) == []


def test_frames_that_cannot_be_read_are_counted() -> None:
    from scapy.layers.inet import IP, UDP

    fine = bytes(_frame(IP(dst="10.0.1.1") / UDP()))
    assert probe_packets.unreadable([fine]) == 0
    assert (
        probe_packets.unreadable([fine, fine[:20], b"\x00" * 12 + b"\x88\x64" + b"\x00" * 60]) == 2
    )


def test_a_query_in_mixed_case_is_still_the_probes() -> None:
    probe = "abcdefabcdefabcdefabcdef"
    query = probe_packets.dns_query(probe, probe_packets.dns_qname(probe, "nse.test"), "A")
    mixed = query.replace(probe.encode(), b"aBcDeF" * 4).replace(b"nse-", b"NsE-")
    assert mixed != query
    assert probe_packets.extract_probe_id(mixed) == probe
    assert list(probe_packets.probe_ids_anywhere([mixed])) == [probe]


def test_a_reply_to_the_address_of_a_source_nat_is_a_reply() -> None:
    from scapy.layers.inet import IP, UDP
    from scapy.packet import Raw

    def frame(source: tuple[str, int], to: tuple[str, int]) -> Any:
        marker = probe_packets.marker("abcdefabcdefabcdefabcdef")
        return IP(src=source[0], dst=to[0]) / UDP(sport=source[1], dport=to[1]) / Raw(marker)

    outside, server = ("203.0.113.5", 61000), ("198.51.100.7", 5353)
    sent, answered = frame(outside, server), frame(server, outside)
    result = _nat_result("udp", ("10.0.1.2", 40000))
    window = [sent, answered, sent]
    assert probe_packets.request_packets(result, window, nat=True) == [sent, sent]
    assert probe_packets.reply_packets(result, window, nat=True) == [answered]


def test_nat_a_foreign_packet_does_not_turn_the_probe_into_its_reply() -> None:
    """Only the probe's own packets say which way it went."""
    marker = probe_packets.marker("abcdefabcdefabcdefabcdef")
    foreign = probe_packets.marker("f" * 24)
    result = _nat_result("udp", ("10.0.1.2", 40000))
    leak = IP(src="198.51.100.7", dst="203.0.113.9") / UDP(sport=61000, dport=53) / Raw(marker)
    crafted = IP(src="203.0.113.9", dst="198.51.100.7") / UDP(sport=53, dport=61000) / Raw(foreign)
    assert probe_packets.request_packets(result, [leak], nat=True) == [leak]  # the control
    assert probe_packets.request_packets(result, [crafted, leak], nat=True) == [leak]


# --------------------------------------------------------------------------- what may hide a probe


def test_every_probe_id_of_a_packet_is_found() -> None:
    other = "f" * 24
    joined = probe_packets.marker(other) + probe_packets.marker(PROBE)  # as a relay may send
    assert probe_packets.probe_ids(joined) == (other, PROBE)
    packet = IP(src="10.0.1.2", dst="192.0.2.1") / UDP(sport=1, dport=53) / Raw(joined)
    assert probe_packets.request_packets(_result(), [packet]) == [packet]
    index = probe_packets.RequestIndex(_result(), [packet])
    assert index.requests(_result()) == [packet]


def test_a_later_fragment_or_a_cut_frame_may_hide_the_probe() -> None:
    result = _result(payload=probe_packets.marker(PROBE))
    base = IP(src="10.0.1.2", dst="192.0.2.1", id=7)
    later = IP(bytes(base.copy() / Raw(b"tail")))
    later.frag, later.proto, later.chksum = 2, 17, None
    datagram = bytes(base / UDP(sport=40000, dport=53) / Raw(probe_packets.marker(PROBE)))
    cut = IP(datagram[:40])
    other = bytes(base / UDP(sport=40000, dport=53) / Raw(probe_packets.marker("f" * 24)))
    whole = bytes(base / UDP(sport=40000, dport=53) / Raw(b"short"))
    assert probe_packets.may_hide(result, [IP(bytes(later))]) == 1
    assert probe_packets.may_hide(result, [cut]) == 1
    assert probe_packets.may_hide(result, [IP(other), IP(whole)]) == 0
    assert probe_packets.may_hide(_result(transport="tcp"), [cut]) == 0  # another protocol
    assert probe_packets.may_be_request(result, IP(bytes(later)))


def test_every_frame_that_may_hide_the_probe_is_counted() -> None:
    from nse import stimuli

    marker = probe_packets.marker(PROBE)
    result = _result(payload=marker)
    base = IP(src="10.0.1.2", dst="192.0.2.1", id=7)
    sibling = PROBE[:16] + "0000beef"

    def later(data: bytes) -> Any:
        header = IP(src="10.0.1.2", dst="192.0.2.1", id=7, frag=2, proto=17)
        return IP(bytes(header / Raw(data)))

    def cut(data: bytes, keep: int) -> Any:
        return IP(bytes(base / UDP(sport=40000, dport=53) / Raw(data))[: 28 + keep])

    packets = [
        b"\x00" * 9,
        IP(bytes(base / ICMP())),  # another transport does not end the count
        b"\x00" * 9,
        later(b"tail"),
        later(probe_packets.marker("f" * 24)),  # another's
        later(marker),
        cut(marker, len(marker) - 1),  # past a STUN ID's place, before the marker's end
        cut(marker, 3),
        later(b"more"),
    ]
    assert probe_packets.may_hide(result, packets) == 7
    streams = [later(probe_packets.marker(sibling))]
    assert probe_packets.may_hide(result, streams) == 0
    assert probe_packets.may_hide(result, streams, prefix=PROBE[:16]) == 1
    stun = bytes.fromhex(stimuli.stun_binding("192.0.2.1", 53).plan(PROBE)["payload"])
    assert probe_packets.may_hide(_result(payload=stun), [cut(stun, 19)]) == 1
    assert probe_packets.may_hide(_result(payload=b""), [cut(b"data", 2)]) == 0


def test_nat_only_the_probes_own_address_makes_a_bare_syn_its() -> None:
    result = _nat_result("tcp", ("10.0.1.2", 41000), payload=b"")

    def syn(source: str) -> Any:
        return IP(src=source, dst="192.0.2.9") / TCP(sport=41000, dport=5353, flags="S")

    mine, others = syn("10.0.1.2"), syn("10.0.1.77")
    assert probe_packets.request_packets(result, [others, mine], nat=True) == [mine]


def test_nat_what_comes_back_to_the_probe_is_no_request() -> None:
    """An echo from the rewritten destination, its request not captured."""
    marker = probe_packets.marker("abcdefabcdefabcdefabcdef")
    result = _nat_result("udp", ("10.0.1.2", 40000))
    echo = IP(src="192.0.2.9", dst="10.0.1.2") / UDP(sport=5353, dport=40000) / Raw(marker)
    assert probe_packets.request_packets(result, [echo], nat=True) == []
    assert probe_packets.reply_packets(result, [echo], nat=True) == [echo]
    elsewhere = IP(src="192.0.2.9", dst="10.0.1.77") / UDP(sport=5353, dport=40000) / Raw(b"x")
    assert probe_packets.reply_packets(result, [elsewhere], nat=True) == []


def test_a_shapes_echo_is_a_reply_wherever_a_nat_sent_it() -> None:
    from nse.models.stimulus import ShapeSpec

    result = _nat_result(
        "udp", ("10.0.1.2", 40000), shape=ShapeSpec(name="fragments", fragments=("first",))
    )
    marker = Raw(result.payload)

    def frame(source: str, to: str) -> Any:
        return IP(src=source, dst=to) / UDP(sport=1, dport=2) / marker

    straight = frame("192.0.2.9", "10.0.1.2")  # to the probe's own address
    sent, back = frame("203.0.113.5", "198.51.100.7"), frame("198.51.100.7", "203.0.113.5")
    assert probe_packets.request_packets(result, [straight]) == []
    assert probe_packets.request_packets(result, [sent, back]) == [sent]
    assert probe_packets.reply_packets(result, [straight, sent, back]) == [straight, back]


def test_unclaimed_syns_go_to_the_destination_or_with_nat_anywhere() -> None:
    result = _nat_result("tcp", ("10.0.1.2", 41000), payload=b"")

    def syn(to: str, port: int, flags: str = "S") -> Any:
        return IP(src="10.0.1.2", dst=to) / TCP(sport=port, dport=53, flags=flags)

    there, elsewhere = syn("10.0.1.1", 50000), syn("192.0.2.9", 50001)
    packets = [there, elsewhere, syn("10.0.1.1", 41000), syn("10.0.1.1", 50002, "SA")]
    assert probe_packets.unclaimed_syns([result], packets) == [there]
    assert probe_packets.unclaimed_syns([result], packets, nat=True) == [there, elsewhere]


def test_unlogged_connections_are_told_from_retransmissions_by_their_sequence_number() -> None:
    result = _nat_result("tcp", ("10.0.1.2", 41000), payload=b"")

    def syn(seq: int, to: str = "10.0.1.1", port: int = 41000) -> Any:
        return IP(src="10.0.1.2", dst=to) / TCP(sport=port, dport=53, flags="S", seq=seq)

    count = probe_packets.unlogged_connections
    other = IP(src="10.0.1.2", dst="10.0.1.1") / UDP(sport=41000, dport=53)
    assert count([result], [other, syn(1), syn(1), syn(9, port=50000)]) == 0
    for seq in (2, 0x01000001):  # apart in the last byte, or only in the first
        assert count([result], [other, syn(1), syn(seq)]) == 1
        assert count([result, result], [syn(1), syn(seq)]) == 0
    elsewhere = [syn(1), syn(2, to="192.0.2.9")]
    assert count([result], elsewhere) == 0
    assert count([result], elsewhere, nat=True) == 1


@pytest.mark.parametrize(
    ("wildcard", "packet", "same"),
    [
        ("0.0.0.0", IP(src="192.0.2.7", dst="198.51.100.9"), True),
        ("0.0.0.0", IPv6(src="2001:db8::7", dst="2001:db8::9"), False),
        ("::", IPv6(src="2001:db8::7", dst="2001:db8::9"), True),
        ("::", IP(src="192.0.2.7", dst="198.51.100.9"), False),
    ],
)
def test_a_wildcard_source_takes_only_packets_of_its_family(
    wildcard: str, packet: Any, same: bool
) -> None:
    result = _nat_result("tcp", (wildcard, 40000))
    syn = Ether() / packet / TCP(sport=40000, dport=443, flags="S")
    syn = Ether(bytes(syn))
    assert probe_packets.request_packets(result, [syn], nat=True) == ([syn] if same else [])
    assert probe_packets.RequestIndex(result, [syn], nat=True).requests(result) == (
        [syn] if same else []
    )
