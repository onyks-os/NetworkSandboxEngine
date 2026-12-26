"""exposure(): escaped, allowed and unused allowances, failing closed (#57).

No privileges. Each case writes a pcap file: an opening and a closing beacon
around the frames the case lets out, and more beacons where an allowance's
window needs them.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRROPT
from scapy.layers.inet import IP, TCP, UDP, IPOption, fragment
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, GRE, Ether
from scapy.packet import Packet, Raw

from nse import Allowance, Beacon, CaptureReport, Exposure, Frame, exposure
from nse.formats import beacon as beacon_format
from nse.formats import pcap

OPEN, CLOSE, ON, OFF = "a" * 32, "b" * 32, "c" * 32, "d" * 32
RESOLVER = Allowance("the resolver", destination="10.0.2.3", protocol="udp", port=53)


def _udp(dst: str = "10.0.2.3", dport: int = 53) -> Packet:
    return Ether() / IP(dst=dst) / UDP(sport=40000, dport=dport) / Raw(b"x")


def _capture(
    tmp_path: Path,
    frames: Iterable[tuple[float, Packet | bytes]],
    *,
    marks: Iterable[tuple[float, str]] = (),
    beacons: bool = True,
    cut: int = 0,
) -> tuple[CaptureReport, list[Any]]:
    """Frames at their times, between beacons OPEN (t=1) and CLOSE (t=100)."""
    tokens = [(1.0, OPEN), *marks, (100.0, CLOSE)] if beacons else []
    records = [(at, beacon_format.frame("edge", token)) for at, token in tokens]
    records += [(at, bytes(frame)) for at, frame in frames]
    path = tmp_path / "exposure.pcap"
    pcap.write(path, sorted(records, key=lambda r: r[0]))
    if cut:
        path.write_bytes(path.read_bytes()[:-cut])
    expected = [
        Beacon(label="edge", token=token, iface="eth0", netns=None, sent_at=0, sent_monotonic=0)
        for _, token in tokens
    ]
    return CaptureReport.from_pcap(path, expected_beacons=expected)


def _judge(
    tmp_path: Path,
    frames: Iterable[tuple[float, Packet | bytes]],
    allowances: list[Allowance],
    *,
    marks: Iterable[tuple[float, str]] = (),
    **kw: Any,
) -> Exposure:
    report, packets = _capture(tmp_path, frames, marks=marks)
    return exposure(report, packets, allowances, **kw)


# --------------------------------------------------------------------------- escaped and allowed


def test_allowed_frames_pass_and_name_their_allowance(tmp_path: Path) -> None:
    verdict = _judge(tmp_path, [(10, _udp()), (11, _udp())], [RESOLVER])
    assert verdict.status == "pass", verdict.describe()
    assert [a for _, a in verdict.allowed] == [RESOLVER, RESOLVER]
    assert verdict.escaped == ()
    assert verdict.unused == ()


def test_a_frame_no_allowance_matches_escaped(tmp_path: Path) -> None:
    verdict = _judge(tmp_path, [(10, _udp()), (11, _udp(dport=443))], [RESOLVER])
    assert verdict.status == "fail"
    assert len(verdict.escaped) == 1
    assert verdict.escaped[0][UDP].dport == 443
    assert verdict.reasons[0] == "1 frame(s) escaped: no allowance matches them"


def test_nothing_is_allowed_without_an_allowance(tmp_path: Path) -> None:
    verdict = _judge(tmp_path, [(10, _udp())], [])
    assert verdict.status == "fail"


def test_an_escape_fails_even_when_the_capture_cannot_vouch(tmp_path: Path) -> None:
    report, packets = _capture(tmp_path, [(10, _udp(dport=443))])
    blind = report.model_copy(update={"errors": ["the capture died"]})
    verdict = exposure(blind, packets, [RESOLVER])
    assert verdict.status == "fail"  # a frame that was seen was seen
    assert any("not healthy" in r for r in verdict.reasons)


def test_no_frame_and_a_sound_capture_pass(tmp_path: Path) -> None:
    verdict = _judge(tmp_path, [], [])
    assert verdict.status == "pass", verdict.describe()


@pytest.mark.parametrize(
    ("allowance", "frame", "allowed"),
    [
        (Allowance("net", destination="10.0.0.0/8"), _udp("10.9.9.9"), True),
        (Allowance("net", destination="10.0.0.0/8"), _udp("192.0.2.1"), False),
        (Allowance("v6 net", destination="2001:db8::/32"), _udp("10.0.2.3"), False),
        (Allowance("port", port=53), _udp(dport=53), True),
        (Allowance("port", port=53), _udp(dport=5353), False),
        (Allowance("tcp", protocol="tcp"), Ether() / IP(dst="10.0.2.3") / TCP(dport=53), True),
        (Allowance("tcp", protocol="tcp"), _udp(), False),
        (Allowance("arp", protocol="arp"), Ether() / ARP(pdst="10.0.2.3"), True),
        (Allowance("port", port=53), Ether() / ARP(pdst="10.0.2.3"), False),
        (Allowance("net", destination="10.0.0.0/8"), Ether() / ARP(pdst="10.0.2.3"), False),
    ],
)
def test_every_field_set_must_match(
    tmp_path: Path, allowance: Allowance, frame: Packet, allowed: bool
) -> None:
    verdict = _judge(tmp_path, [(10, frame)], [allowance])
    assert (verdict.status == "pass") is allowed, verdict.describe()


def _query(name: str) -> Packet:
    return Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / DNS(qd=DNSQR(qname=name))


@pytest.mark.parametrize(
    ("asked", "allowed"),
    [("example.org", True), ("Example.ORG.", True), ("leak.example", False)],
)
def test_a_dns_name_matches_the_question_ignoring_case_and_the_dot(
    tmp_path: Path, asked: str, allowed: bool
) -> None:
    allowance = Allowance("updates", dns_name="example.org.", port=53)
    verdict = _judge(tmp_path, [(10, _query(asked))], [allowance])
    assert (verdict.status == "pass") is allowed, verdict.describe()


@pytest.mark.parametrize(
    ("asked", "allowed"),
    [("example.org", True), ("leak.example", False)],
)
def test_a_dns_name_is_read_from_frames_given_as_bytes(
    tmp_path: Path, asked: str, allowed: bool
) -> None:
    report, packets = _capture(tmp_path, [(10, _query(asked))])
    frames = [bytes(packet) for packet in packets]
    verdict = exposure(report, frames, [Allowance("updates", dns_name="example.org", port=53)])
    assert (verdict.status == "pass") is allowed, verdict.describe()


def test_a_dns_name_never_matches_a_frame_that_is_not_dns(tmp_path: Path) -> None:
    verdict = _judge(tmp_path, [(10, _udp())], [Allowance("updates", dns_name="example.org")])
    assert verdict.status == "fail"


def _dns_over(transport: Packet, dns: Packet | bytes) -> Packet:
    return Ether() / IP(dst="10.0.2.3") / transport / dns


@pytest.mark.parametrize(
    ("frame", "allowed"),
    [
        (_dns_over(UDP(dport=53), DNS(qd=DNSQR(qname="example.org"), ar=DNSRROPT())), True),
        # Two questions (by hand: Scapy 2.5 writes only the first of a list).
        (
            _dns_over(
                UDP(dport=53),
                b"\x00\x01\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00"
                b"\x07example\x03org\x00\x00\x01\x00\x01"
                b"\x04leak\x01x\x00\x00\x01\x00\x01",
            ),
            False,
        ),
        (_dns_over(UDP(dport=53), DNS(qd=DNSQR(qname="example.org")) / Raw(b"data")), False),
        (_dns_over(UDP(dport=53), DNS(qr=1, qd=DNSQR(qname="example.org"))), False),
        # One label "example.org" on the wire, which Scapy renders as two.
        (
            _dns_over(
                UDP(dport=53),
                b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x0bexample.org\x00\x00\x01\x00\x01",
            ),
            False,
        ),
        # A tunnel carrying the query: the frame's own payload is not DNS.
        (
            Ether()
            / IP(dst="10.0.2.3", proto=4)
            / IP(dst="203.0.113.9")
            / UDP(dport=53)
            / DNS(qd=DNSQR(qname="example.org")),
            False,
        ),
        (
            Ether()
            / IP(dst="10.0.2.3")
            / GRE()
            / IP(dst="203.0.113.9")
            / UDP(dport=53)
            / DNS(qd=DNSQR(qname="example.org")),
            False,
        ),
    ],
)
def test_a_dns_name_matches_only_a_plain_query_for_that_name(
    tmp_path: Path, frame: Packet, allowed: bool
) -> None:
    verdict = _judge(tmp_path, [(10, frame)], [Allowance("updates", dns_name="example.org")])
    assert (verdict.status == "pass") is allowed, verdict.describe()


# --------------------------------------------------------------------------- unused allowances


RELAYS = [(f"10.{i // 250}.{i % 250}.1", 9001) for i in range(9000)] + [("2001:DB8::7", 443)]


def test_endpoints_judge_as_one_allowance_per_endpoint(tmp_path: Path) -> None:
    """Thousands of (address, port) pairs: one allowance, the same verdict as one each."""
    frames = [
        (10, Ether() / IP(dst="10.3.7.1") / TCP(dport=9001)),  # a relay
        (11, Ether() / IP(dst="10.3.7.1") / TCP(dport=9002)),  # a relay's address, another port
        (12, Ether() / IP(dst="10.200.0.1") / TCP(dport=9001)),  # not a relay
        (13, Ether() / IPv6(dst="2001:db8::7") / TCP(dport=443)),  # written another way
    ]
    report, packets = _capture(tmp_path, frames)
    tor = Allowance("the relays of the consensus", endpoints=RELAYS, protocol="tcp")
    one_each = [
        Allowance(f"relay {a}", destination=a, port=p, protocol="tcp") for a, p in RELAYS[::997]
    ]
    one_each += [Allowance("relay", destination="10.3.7.1", port=9001, protocol="tcp")]
    one_each += [Allowance("relay 6", destination="2001:db8::7", port=443, protocol="tcp")]
    together = exposure(report, packets, [tor], strict=True)
    apart = exposure(report, packets, one_each)
    assert together.status == "fail"
    assert together.escaped == apart.escaped
    assert len(together.escaped) == 2
    assert [frame for frame, _ in together.allowed] == [frame for frame, _ in apart.allowed]
    assert together.unused == ()  # used: one of its endpoints was
    assert "unused" not in together.describe()


@pytest.mark.parametrize(
    "endpoints",
    [[("10.0.0.1", 70000)], [("not-an-address", 1)], [], "10.0.0.1", [("10.0.0.1",)]],
)
def test_endpoints_are_checked_when_the_allowance_is_made(endpoints: Any) -> None:
    with pytest.raises(ValueError):
        Allowance("bad endpoints", endpoints=endpoints)


def test_endpoints_alone_are_a_scope() -> None:
    allowance = Allowance("one relay", endpoints=[("10.0.0.1", 9001)])
    assert allowance.endpoints == frozenset({("10.0.0.1", 9001)})
    assert allowance == Allowance("one relay", endpoints={("10.0.0.1", 9001)})


def test_an_unused_allowance_is_a_warning_and_strict_makes_it_a_failure(tmp_path: Path) -> None:
    spare = Allowance("an old mirror", destination="192.0.2.7")
    frames = [(10, _udp())]
    lenient = _judge(tmp_path, frames, [RESOLVER, spare])
    assert lenient.status == "pass"
    assert lenient.unused == (spare,)
    assert "unused allowance: an old mirror" in lenient.describe()
    strict = _judge(tmp_path, frames, [RESOLVER, spare], strict=True)
    assert strict.status == "fail"
    assert strict.unused == (spare,)


def test_the_first_allowance_takes_the_frame_so_a_shadowed_one_is_unused(tmp_path: Path) -> None:
    wide = Allowance("any DNS", port=53)
    verdict = _judge(tmp_path, [(10, _udp())], [wide, RESOLVER])
    assert [a for _, a in verdict.allowed] == [wide]
    assert verdict.unused == (RESOLVER,)


def test_strict_does_not_claim_unused_when_the_capture_cannot_vouch(tmp_path: Path) -> None:
    report, packets = _capture(tmp_path, [], cut=10)
    verdict = exposure(report, packets, [RESOLVER], strict=True)
    assert verdict.status == "inconclusive"


# --------------------------------------------------------------------------- windows


def test_a_window_in_capture_time_bounds_the_allowance(tmp_path: Path) -> None:
    during = Allowance("flush until the watchdog", window=(20.0, 30.0))
    verdict = _judge(tmp_path, [(25, _udp(dport=443)), (35, _udp(dport=443))], [during])
    assert verdict.status == "fail"
    assert [float(f.time) for f in verdict.escaped] == [35.0]
    assert [float(f.time) for f, _ in verdict.allowed] == [25.0]


def test_a_window_between_beacons_bounds_the_allowance(tmp_path: Path) -> None:
    during = Allowance("flush until the watchdog", window=(ON, OFF))
    marks = [(20.0, ON), (30.0, OFF)]
    inside = _judge(tmp_path, [(25, _udp(dport=443))], [during], marks=marks)
    assert inside.status == "pass", inside.describe()
    outside = _judge(tmp_path, [(35, _udp(dport=443))], [during], marks=marks)
    assert outside.status == "fail"


def test_an_unplaced_window_leaves_its_frames_uncertain(tmp_path: Path) -> None:
    during = Allowance("flush until the watchdog", window=(ON, OFF))  # OFF never seen
    verdict = _judge(tmp_path, [(25, _udp(dport=443))], [during], marks=[(20.0, ON)])
    assert verdict.status == "inconclusive"
    assert len(verdict.uncertain) == 1
    assert any("cannot be placed" in r for r in verdict.reasons)


def test_an_unplaced_window_does_not_hide_a_frame_it_could_not_cover(tmp_path: Path) -> None:
    during = Allowance("udp during the fault", protocol="udp", window=(ON, OFF))
    frames = [(25, Ether() / IP(dst="10.0.2.3") / TCP(dport=80))]
    verdict = _judge(tmp_path, frames, [during], marks=[(20.0, ON)])
    assert verdict.status == "fail"


def test_the_phase_window_selects_the_frames_judged(tmp_path: Path) -> None:
    frames = [(10, _udp(dport=443)), (25, _udp())]
    marks = [(20.0, ON), (30.0, OFF)]
    verdict = _judge(tmp_path, frames, [RESOLVER], marks=marks, window=(ON, OFF))
    assert verdict.status == "pass", verdict.describe()
    lost = _judge(tmp_path, frames, [RESOLVER], marks=[(20.0, ON)], window=(ON, OFF))
    assert lost.status == "fail"  # the window is lost: every frame is judged, and one escaped
    assert any("window's beacons" in r for r in lost.reasons)


# --------------------------------------------------------------------------- frames hard to read


def test_an_unreadable_frame_is_uncertain(tmp_path: Path) -> None:
    cut = Ether() / IP(dst="10.0.2.3", proto=6) / Raw(b"\x00\x01")
    verdict = _judge(tmp_path, [(10, cut)], [RESOLVER])
    assert verdict.status == "inconclusive"
    assert len(verdict.uncertain) == 1


def _fragments(dport: int) -> list[Packet]:
    datagram = IP(dst="10.0.2.3", id=7) / UDP(sport=40000, dport=dport) / Raw(b"y" * 120)
    return [Ether() / part for part in fragment(datagram, fragsize=48)]  # type: ignore[no-untyped-call]


@pytest.mark.parametrize("reverse", [False, True])
def test_later_fragments_follow_the_first(tmp_path: Path, reverse: bool) -> None:
    parts = _fragments(53)
    assert len(parts) >= 3
    ordered = parts[::-1] if reverse else parts
    frames = [(10 + i, part) for i, part in enumerate(ordered)]
    verdict = _judge(tmp_path, frames, [RESOLVER])
    assert verdict.status == "pass", verdict.describe()
    assert len(verdict.allowed) == len(parts)
    escaped = _judge(tmp_path, [(10 + i, p) for i, p in enumerate(_fragments(443))], [RESOLVER])
    assert len(escaped.escaped) == len(parts)


def test_a_later_fragment_without_its_first_escapes_a_port_allowance(tmp_path: Path) -> None:
    verdict = _judge(tmp_path, [(10, _fragments(53)[1])], [RESOLVER])
    assert verdict.status == "fail"


def test_a_later_fragment_outside_the_window_of_its_first_escapes(tmp_path: Path) -> None:
    timed = Allowance("udp for a while", protocol="udp", port=53, window=(5.0, 15.0))
    first, *rest = _fragments(53)
    verdict = _judge(tmp_path, [(10, first), *((50 + i, p) for i, p in enumerate(rest))], [timed])
    assert verdict.status == "fail", verdict.describe()
    assert len(verdict.escaped) == len(rest)


# --------------------------------------------------------------------------- blind instruments


@pytest.mark.parametrize("blindness", ["no beacons", "cut file", "unhealthy"])
def test_a_blind_capture_is_never_a_pass(tmp_path: Path, blindness: str) -> None:
    frames = [(10, _udp())]
    if blindness == "no beacons":
        report, packets = _capture(tmp_path, frames, beacons=False)
    elif blindness == "cut file":
        report, packets = _capture(tmp_path, frames, cut=10)
    else:
        report, packets = _capture(tmp_path, frames)
        report = report.model_copy(update={"errors": ["the capture died"]})
    verdict = exposure(report, packets, [RESOLVER])
    assert verdict.status == "inconclusive", verdict.describe()


# --------------------------------------------------------------------------- declaring


def test_an_allowance_must_have_a_reason_and_a_scope() -> None:
    with pytest.raises(ValueError, match="needs a reason"):
        Allowance("", port=53)
    with pytest.raises(ValueError, match="no scope"):
        Allowance("everything")
    with pytest.raises(ValueError, match="does not appear to be"):
        Allowance("typo", destination="10.0.2.300")


def test_a_window_mixes_neither_times_and_beacons(tmp_path: Path) -> None:
    mixed = Allowance("mixed", window=(20.0, OFF))  # type: ignore[arg-type]  # deliberately wrong
    with pytest.raises(ValueError, match="two times or two beacons"):
        _judge(tmp_path, [(25, _udp())], [mixed])


def test_a_beacon_frame_nse_did_not_send_is_not_judged_so_nothing_passes(tmp_path: Path) -> None:
    stranger = (50.0, beacon_format.frame("edge", "e" * 32))
    verdict = _judge(tmp_path, [stranger], [])
    assert verdict.status == "inconclusive", verdict.describe()
    assert any("no expected beacon has" in reason for reason in verdict.reasons)


def test_a_beacon_frame_with_data_after_its_label_is_traffic(tmp_path: Path) -> None:
    carrier = beacon_format.frame("edge", OPEN)[:-1] + b"x"  # last padding byte
    assert beacon_format.decode(carrier) is None
    verdict = _judge(tmp_path, [(50.0, carrier)], [])
    assert verdict.status == "fail", verdict.describe()


def test_beacon_sightings_are_bounded() -> None:
    from nse.models.capture_report import MAX_SIGHTINGS, record_sighting

    frame = beacon_format.decode(beacon_format.frame("x", OPEN))
    assert frame is not None
    sightings: list[Any] = []
    for index in range(MAX_SIGHTINGS):
        assert record_sighting(sightings, frame, 1.0, index) == "recorded"
    assert record_sighting(sightings, frame, 1.0, MAX_SIGHTINGS) == "over"
    assert len(sightings) == MAX_SIGHTINGS


def test_frames_never_dissected_are_judged_as_their_packets(tmp_path: Path) -> None:
    sent = [(10, _udp()), (11, _query("example.org")), (12, _udp(dport=443))]
    sent += [(13, f) for f in fragment(Ether() / IP(dst="10.0.2.3") / UDP() / Raw(b"x" * 64), 24)]
    allowances = [RESOLVER, Allowance("updates", dns_name="example.org", port=53)]
    report, packets = _capture(tmp_path, sent)
    path = report.artifacts[0]
    frames_report, frames = CaptureReport.from_pcap(
        path, expected_beacons=report.beacons_expected, dissect=False
    )
    assert all(isinstance(f, Frame) for f in frames)
    assert [bytes(f) for f in frames] == [bytes(p) for p in packets]
    assert frames_report == report
    by_packet = exposure(report, packets, allowances, window=(OPEN, CLOSE))
    by_frame = exposure(frames_report, frames, allowances, window=(OPEN, CLOSE))
    assert by_frame.status == by_packet.status
    assert by_frame.reasons == by_packet.reasons
    assert [bytes(f) for f in by_frame.escaped] == [bytes(p) for p in by_packet.escaped]
    assert [(bytes(f), a) for f, a in by_frame.allowed] == [
        (bytes(p), a) for p, a in by_packet.allowed
    ]


# --------------------------------------------------------------------------- what a frame may hide


def _ipv4_options(raw: bytes, payload: Packet) -> bytes:
    """*payload* (an IP packet) with *raw* as its IPv4 options."""
    data = bytes(payload)
    header = bytearray(data[:20])
    header[0] = 0x40 | (5 + len(raw) // 4)
    header[2:4] = (len(data) + len(raw)).to_bytes(2, "big")
    return bytes(Ether(type=0x0800)) + bytes(header) + raw + data[20:]


@pytest.mark.parametrize(
    ("options", "status"),
    [
        (b"\x83\x07\x04\xc0\x00\x02\x01\x00", "fail"),  # loose source route by 192.0.2.1
        (b"\x89\x07\x04\xc0\x00\x02\x01\x00", "fail"),  # strict
        (b"\x94\x04\x00\x00", "pass"),  # router alert
    ],
)
def test_no_allowance_takes_a_source_routed_frame(
    tmp_path: Path, options: bytes, status: str
) -> None:
    frame = _ipv4_options(options, IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / Raw(b"x"))
    assert _judge(tmp_path, [(10, frame)], [RESOLVER]).status == status


def test_no_allowance_takes_a_frame_with_a_routing_header(tmp_path: Path) -> None:
    from scapy.layers.inet6 import IPv6ExtHdrRouting

    allowance = Allowance("v6", destination="2001:db8::/32")
    plain = Ether() / IPv6(dst="2001:db8::1") / UDP(dport=53)
    routed = Ether() / IPv6(dst="2001:db8::1") / IPv6ExtHdrRouting() / UDP(dport=53)
    assert _judge(tmp_path, [(10, plain)], [allowance]).status == "pass"
    assert _judge(tmp_path, [(10, routed)], [allowance]).status == "fail"


def _dns(extra: Any = None, **ip: Any) -> Packet:
    return (
        Ether()
        / IP(dst="10.0.2.3", **ip)
        / UDP(sport=40000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.org"), ar=extra)
    )


@pytest.mark.parametrize(
    ("option", "status"),
    [
        (b"", "pass"),
        (b"\x00\x0a\x00\x08" + b"cookie!!", "pass"),
        (b"\x00\x0c\x00\x04" + bytes(4), "pass"),
        (b"\x00\x0c\x00\x04leak", "fail"),  # padding that is not zero
        (b"\x00\x0a\x00\x30" + b"x" * 48, "fail"),  # longer than any cookie
        (b"\xfd\xe9\x00\x04leak", "fail"),  # a private option
        (b"\x00\x0a\x00\x20short", "fail"),
    ],
)
def test_a_dns_name_refuses_edns_options_that_carry_data(
    tmp_path: Path, option: bytes, status: str
) -> None:
    query = bytes(IP(bytes(_dns()[IP]))[DNS])
    query = query[:10] + b"\x00\x01" + query[12:]
    query += b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00" + len(option).to_bytes(2, "big") + option
    frame = Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / Raw(query)
    allowance = Allowance("name", dns_name="example.org")
    assert _judge(tmp_path, [(10, frame)], [allowance]).status == status


def test_a_dns_name_refuses_data_around_the_query(tmp_path: Path) -> None:
    allowance = Allowance("name", dns_name="example.org")
    options = _ipv4_options(b"\x88\x04le", _dns()[IP])
    assert _judge(tmp_path, [(10, _dns())], [allowance]).status == "pass"
    assert _judge(tmp_path, [(10, bytes(_dns()) + bytes(6))], [allowance]).status == "pass"
    assert _judge(tmp_path, [(10, bytes(_dns()) + b"leak")], [allowance]).status == "fail"
    assert _judge(tmp_path, [(10, options)], [allowance]).status == "fail"


def test_a_query_cut_by_the_snap_length_is_uncertain(tmp_path: Path) -> None:
    allowance = Allowance("name", dns_name="example.org")
    verdict = _judge(tmp_path, [(10, bytes(_dns())[:-6])], [allowance])
    assert verdict.status == "inconclusive"
    assert len(verdict.uncertain) == 1
    other = Allowance("name", dns_name="example.org", destination="192.0.2.0/24")
    assert _judge(tmp_path, [(10, bytes(_dns())[:-6])], [other]).status == "fail"


@pytest.mark.parametrize(
    ("at", "status"),
    [(19.0, "fail"), (19.95, "inconclusive"), (20.05, "inconclusive"), (25.0, "pass"),
     (30.05, "inconclusive"), (31.0, "fail")],
)  # fmt: skip
def test_a_mapped_window_is_uncertain_near_its_bounds(
    tmp_path: Path, at: float, status: str
) -> None:
    from nse.models.clock import MappedTime

    window = (MappedTime(time=20, uncertainty=0.1), MappedTime(time=30, uncertainty=0.1))
    allowance = Allowance("the flush", destination="10.0.2.3", window=window)
    assert _judge(tmp_path, [(at, _udp())], [allowance]).status == status
    mixed = Allowance("mixed", destination="10.0.2.3", window=(window[0], 30.0))  # type: ignore[arg-type]
    if at == 25.0:
        with pytest.raises(ValueError, match="two times or two beacons"):
            _judge(tmp_path, [(at, _udp())], [mixed])


def test_arp_is_read_and_not_taken_on_its_type_alone(tmp_path: Path) -> None:
    allowance = Allowance("neighbours", protocol="arp")
    arp = bytes(Ether() / ARP(pdst="10.0.2.2"))
    assert _judge(tmp_path, [(10, arp + bytes(18))], [allowance]).status == "pass"
    for frame in (arp + b"leak", arp[:-4], arp[:14] + b"\x00\x07" + arp[16:]):
        verdict = _judge(tmp_path, [(10, frame)], [allowance])
        assert verdict.status == "inconclusive", frame


def test_a_beacon_with_a_label_nse_never_sends_is_traffic() -> None:
    longest = "x" * beacon_format.MAX_LABEL_BYTES
    frame = beacon_format.frame(longest, OPEN)
    assert beacon_format.decode(frame) is not None
    at = frame.index(longest.encode())
    size = bytes([len(longest) + 1])
    assert beacon_format.decode(frame[: at - 1] + size + b"x" + frame[at:]) is None
    boot = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b"
    follow = beacon_format.clocked_frame("", OPEN, boot, 1, 1, follow_up=True)
    assert beacon_format.decode(follow) is not None
    named = beacon_format.clocked_frame("leak", OPEN, boot, 1, 1)
    kind = next(
        i for i, (a, b) in enumerate(zip(follow, beacon_format.clocked_frame("", OPEN, boot, 1, 1), strict=True)) if a != b
    )  # fmt: skip
    assert beacon_format.decode(named) is not None
    assert beacon_format.decode(named[:kind] + follow[kind : kind + 1] + named[kind + 1 :]) is None


def test_ipv6_fragments_overlap_whatever_protocol_they_name() -> None:
    from scapy.layers.inet6 import IPv6ExtHdrFragment

    from nse.formats.ip import classify, fragments_overlap

    def piece(offset: int, protocol: int) -> Any:
        header = IPv6ExtHdrFragment(id=7, offset=offset, m=1 - bool(offset), nh=protocol)
        return classify(bytes(Ether() / IPv6(dst="2001:db8::1") / header / Raw(bytes(16))))

    assert fragments_overlap([piece(0, 17), piece(1, 6)])
    assert not fragments_overlap([piece(0, 17), piece(2, 6)])


def _raw_query(
    *,
    flags: bytes = b"\x01\x00",
    qtype: int = 1,
    qclass: int = 1,
    options: bytes | None = None,
    ttl: bytes = b"\x00" * 4,
) -> bytes:
    records = b"" if options is None else b"\x00\x00\x29\x04\xd0" + ttl
    if options is not None:
        records += len(options).to_bytes(2, "big") + options
    header = b"\x12\x34" + flags + b"\x00\x01" + b"\x00" * 5 + bytes([options is not None])
    question = b"\x07example\x03org\x00" + qtype.to_bytes(2, "big") + qclass.to_bytes(2, "big")
    return header + question + records


COOKIE = b"\x00\x0a\x00\x08" + b"cookie!!"
PADDING = b"\x00\x0c\x00\x04" + b"\x00" * 4


@pytest.mark.parametrize(
    ("query", "status"),
    [
        (_raw_query(), "pass"),
        (_raw_query(flags=b"\x01\x30"), "pass"),  # AD and CD, as resolvers set them
        (_raw_query(qtype=65), "pass"),  # HTTPS, as browsers ask
        (_raw_query(options=COOKIE + PADDING, ttl=b"\x00\x00\x80\x00"), "pass"),  # DO
        (_raw_query(options=COOKIE * 2), "fail"),
        (_raw_query(options=PADDING * 2), "fail"),
        (_raw_query(options=b"", ttl=b"data"), "fail"),
        (_raw_query(qclass=0x4142), "fail"),
        (_raw_query(qtype=0x4142), "fail"),
        (_raw_query(flags=b"\x79\x4f"), "fail"),  # an opcode, Z and an rcode
    ],
)
def test_a_dns_name_refuses_fields_no_plain_query_sets(
    tmp_path: Path, query: bytes, status: str
) -> None:
    frame = Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / Raw(query)
    verdict = _judge(tmp_path, [(10, frame)], [Allowance("name", dns_name="example.org")])
    assert verdict.status == status, verdict.describe()


@pytest.mark.parametrize("layer", [IP(dst="10.0.2.3"), IPv6(dst="fd00::53")])
@pytest.mark.parametrize("hidden", [b"secret" * 100, b"\x00" * 8])
def test_a_dns_name_refuses_data_past_the_udp_length(
    tmp_path: Path, layer: Packet, hidden: bytes
) -> None:
    query = _raw_query()
    udp = UDP(sport=40000, dport=53, len=8 + len(query)) / Raw(query + hidden)
    verdict = _judge(
        tmp_path, [(10, Ether() / layer / udp)], [Allowance("name", dns_name="example.org")]
    )
    assert verdict.status == "fail", verdict.describe()


def test_frames_a_file_keep_refused_unread_are_a_doubt(tmp_path: Path) -> None:
    """from_pcap(keep=) and the verdict's own keep= answer alike."""
    records = [
        (1.0, beacon_format.frame("edge", OPEN)),
        (10.0, bytes(_udp())),
        (11.0, bytes(_udp())[:20]),  # nobody can say what this one is
        (100.0, beacon_format.frame("edge", CLOSE)),
    ]
    path = tmp_path / "kept.pcap"
    pcap.write(path, records)
    expected = [
        Beacon(label="edge", token=token, iface="eth0", netns=None, sent_at=0, sent_monotonic=0)
        for token in (OPEN, CLOSE)
    ]
    for dissect in (True, False):
        report, packets = CaptureReport.from_pcap(
            path, expected_beacons=expected, keep=lambda p: len(bytes(p)) > 20, dissect=dissect
        )
        assert (len(packets), report.keep_refused_unread) == (1, 1)
        verdict = exposure(report, packets, [RESOLVER])
        assert verdict.status == "inconclusive", verdict.describe()
        assert "keep refused 1 frame(s) that could not be read" in verdict.describe()
    # A frame that can be read and is refused is the caller's choice.
    report, packets = CaptureReport.from_pcap(
        path, expected_beacons=expected, keep=lambda p: len(bytes(p)) <= 20
    )
    assert (len(packets), report.keep_refused_unread) == (1, 0)


# --------------------------------------------------------------------------- the edges of a match


def test_a_tagged_frame_needs_an_allowance_that_names_its_vlan(tmp_path: Path) -> None:
    from dataclasses import replace

    from scapy.layers.l2 import Dot1Q

    inner = IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / Raw(b"x")
    tagged = Ether() / Dot1Q(vlan=7) / inner
    priority = Ether() / Dot1Q(vlan=0, prio=5) / inner
    assert _judge(tmp_path, [(10, tagged)], [RESOLVER]).status == "fail"
    assert _judge(tmp_path, [(10, priority)], [RESOLVER]).status == "pass"
    named = replace(RESOLVER, vlan_ids=(7,))
    assert _judge(tmp_path, [(10, tagged)], [named]).status == "pass"
    assert _judge(tmp_path, [(10, _udp())], [named]).status == "fail"


def test_fragments_that_make_up_no_datagram_are_uncertain(tmp_path: Path) -> None:
    """A header alone names a datagram: anyone's later fragment can repeat it."""
    first, *rest = _fragments(53)
    missing = [(10.0, first), *((11.0 + i, p) for i, p in enumerate(rest[1:]))]
    doubled = [(10.0, first), *((11.0 + i, p) for i, p in enumerate([rest[0], *rest]))]
    late = [(10.0, first), *((80.0 + i, p) for i, p in enumerate(rest))]
    for frames in (missing, doubled):
        verdict = _judge(tmp_path, frames, [RESOLVER])
        assert verdict.status == "inconclusive", verdict.describe()
        assert len(verdict.uncertain) == len(frames) - 1
    assert _judge(tmp_path, late, [RESOLVER]).status == "fail"  # another datagram's, by then


def test_a_later_fragment_with_a_source_route_escapes(tmp_path: Path) -> None:
    first, *rest = _fragments(53)
    routed = rest[-1].copy()
    routed[IP].options = [IPOption(b"\x83\x07\x04\xc0\x00\x02\x01")]
    routed[IP].ihl = routed[IP].len = routed[IP].chksum = None
    frames = [first, *rest[:-1], Ether(bytes(routed))]
    verdict = _judge(tmp_path, [(10 + i, p) for i, p in enumerate(frames)], [RESOLVER])
    assert verdict.status == "fail"


@pytest.mark.parametrize(
    ("options", "read"),
    [
        (b"\x02\x04\x05\xb4", (2,)),
        (b"\x01\x01\x08\x0a" + b"\x00" * 8, (8,)),
        (b"\x02\x06abcd\x00\x00", (2, 0)),  # an MSS with data in it
        (b"\x03\x03\x07\x01\x03\x03\x41\x01", (3, 3, 0)),  # twice
        (b"\x08\x0a\x00\x00", (8, 0)),  # past the header
        (b"\x02\x01\x00\x00", (2, 0)),
    ],
)
def test_tcp_options_that_hold_something_else_are_marked(
    options: bytes, read: tuple[int, ...]
) -> None:
    from nse.formats.ip import classify

    header = struct.pack("!HHIIBBHHH", 1, 53, 0, 0, (5 + len(options) // 4) << 4, 2, 0, 0, 0)
    frame = bytes(Ether() / IP(dst="10.0.2.3", proto=6) / Raw(header + options))
    assert classify(frame).tcp_options == read


def test_a_query_with_selective_acknowledgements_is_not_a_plain_one(tmp_path: Path) -> None:
    """Their blocks are bytes the sender chooses."""
    query = DNS(rd=1, qd=DNSQR(qname="example.org"))
    allowance = Allowance("updates", dns_name="example.org", protocol="tcp", port=53)

    def frame(options: list[Any]) -> Packet:
        tcp = TCP(sport=40000, dport=53, flags="PA", options=options)
        return Ether() / IP(dst="10.0.2.3") / tcp / query

    plain = _judge(tmp_path, [(10, frame([("Timestamp", (1, 2))]))], [allowance])
    chosen = _judge(tmp_path, [(10, frame([("SAck", (1, 2))]))], [allowance])
    assert (plain.status, chosen.status) == ("pass", "fail")


# --------------------------------------------------------------------------- no way around a match


def test_an_unreadable_frame_does_not_end_the_search_for_an_escape(tmp_path: Path) -> None:
    frames = [(10, bytes(_udp())[:20]), (11, _udp(dport=443))]
    verdict = _judge(tmp_path, frames, [RESOLVER])
    assert verdict.status == "fail"
    assert len(verdict.escaped) == 1


def test_fragments_are_put_together_long_after_the_capture_began(tmp_path: Path) -> None:
    """Past the reassembly time, and with other frames and another datagram among them."""
    first, *rest = _fragments(53)
    others = [p.copy() for p in (first, *rest)]
    for piece in others:
        piece[IP].id = 4242
        del piece[IP].chksum
    mixed = [_udp(), *(p for pair in zip([first, *rest], others, strict=True) for p in pair)]
    frames = [(70.0 + i / 10, p) for i, p in enumerate(mixed)]
    assert _judge(tmp_path, frames, [RESOLVER]).status == "pass"
    anywhere = Allowance("that host", destination="10.0.2.3")
    doubled = [(70.0 + i / 10, p) for i, p in enumerate([_udp(), first, rest[0], *rest])]
    for allowance in (RESOLVER, anywhere):
        verdict = _judge(tmp_path, doubled, [allowance])
        assert (verdict.status, verdict.escaped) == ("pass" if allowance is anywhere else "inconclusive", ())  # fmt: skip


def test_a_tcp_query_must_be_as_long_as_it_says(tmp_path: Path) -> None:
    allowance = Allowance("name", dns_name="example.org")
    query = _raw_query()

    def status(size: int) -> str:
        tcp = TCP(sport=40000, dport=53, flags="PA") / Raw(size.to_bytes(2, "big") + query)
        return _judge(tmp_path, [(10, Ether() / IP(dst="10.0.2.3") / tcp)], [allowance]).status

    assert (status(len(query)), status(0x4142)) == ("pass", "fail")


def test_a_query_is_read_only_from_a_whole_udp_or_tcp_payload(tmp_path: Path) -> None:
    allowance = Allowance("name", dns_name="wwwexample.org")
    query = _raw_query().replace(b"\x07example", b"\x0awwwexample")
    ping = IP(dst="10.0.2.3", proto=1) / Raw(b"\x08" + query[1:])  # an echo request's bytes
    udp = bytes(UDP(sport=40000, dport=53, len=1008, chksum=0) / Raw(query))
    first = IP(dst="10.0.2.3", proto=17, flags="MF") / Raw(udp)
    for packet in (ping, first):
        verdict = _judge(tmp_path, [(10, Ether() / packet)], [allowance])
        assert verdict.status == "fail", verdict.describe()


@pytest.mark.parametrize("field", [4, 6, 8, 10])
@pytest.mark.parametrize("count", [b"\x00\x02", b"\x01\x00", b"\x01\x01"])
def test_a_query_with_other_counts_is_not_a_plain_one(
    tmp_path: Path, field: int, count: bytes
) -> None:
    query = _raw_query()
    query = query[:field] + count + query[field + 2 :]
    frame = Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / Raw(query)
    verdict = _judge(tmp_path, [(10, frame)], [Allowance("name", dns_name="example.org")])
    assert verdict.status == "fail", verdict.describe()


@pytest.mark.parametrize(
    ("record", "status"),
    [
        (b"\x00\x00\x29", "pass"),
        (b"\x41\x00\x29", "fail"),  # not owned by the root
        (b"\x00\x00\x01", "fail"),  # not an EDNS record
    ],
)
def test_the_only_record_of_a_query_is_the_roots_edns(
    tmp_path: Path, record: bytes, status: str
) -> None:
    query = _raw_query(options=b"").replace(b"\x00\x00\x29", record)
    frame = Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / Raw(query)
    verdict = _judge(tmp_path, [(10, frame)], [Allowance("name", dns_name="example.org")])
    assert verdict.status == status, verdict.describe()


@pytest.mark.parametrize(
    ("options", "status"),
    [
        (b"\x00\x0a\x00\x10" + b"c" * 16, "pass"),
        (b"\x00\x0a\x00\x28" + b"c" * 40, "pass"),
        (b"\x00\x0a\x00\x29" + b"c" * 41, "fail"),
        (b"\x00\x0a\x01\x08" + b"c" * 8, "fail"),  # says 264 bytes, holds 8
        (b"\x00\x0c\x00\x02XX", "fail"),
    ],
)
def test_edns_options_are_held_to_their_sizes(tmp_path: Path, options: bytes, status: str) -> None:
    frame = Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53)
    frame /= Raw(_raw_query(options=options))
    verdict = _judge(tmp_path, [(10, frame)], [Allowance("name", dns_name="example.org")])
    assert verdict.status == status, verdict.describe()


@pytest.mark.parametrize("question", [b"\x07example", b"\x03\xff\xfeA\x00\x00\x01\x00\x01"])
def test_a_query_that_ends_in_its_name_or_is_not_ascii_escapes(
    tmp_path: Path, question: bytes
) -> None:
    frame = Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53)
    frame /= Raw(_raw_query()[:12] + question)
    verdict = _judge(tmp_path, [(10, frame)], [Allowance("name", dns_name="example")])
    assert verdict.status == "fail"


def test_a_sampled_capture_is_not_a_pass(tmp_path: Path) -> None:
    report, packets = _capture(tmp_path, [(10, _udp())])
    assert exposure(report, packets, [RESOLVER]).status == "pass"
    sampled = report.model_copy(
        update={"output_mode": "file", "limits_reached": ["max_stored_packets"]}
    )
    verdict = exposure(sampled, packets, [RESOLVER])
    assert verdict.status == "inconclusive"
    assert "are a sample" in verdict.describe()


def test_bytes_that_are_no_padding_are_seen_whatever_they_are(tmp_path: Path) -> None:
    """In an ARP packet, after a datagram, after both of its lengths, in its options."""
    from nse.formats.ip import classify

    arp = bytes(Ether() / ARP(pdst="10.0.2.2"))
    for extra in (b"X" * 4, b"\x01"):
        assert classify(arp + extra).unparsed
    datagram = bytes(_udp())
    assert classify(datagram + b"XX").trailing == 2
    assert classify(bytes(Ether() / IP(dst="10.0.2.3") / UDP(len=4))).trailing == 4
    inside = bytes(Ether() / IP(dst="10.0.2.3") / UDP(len=8) / Raw(b"ab"))
    assert classify(inside + b"cd").trailing == 4


@pytest.mark.parametrize(
    ("options", "read"),
    [
        (b"\x01\xfd\x03x", (253,)),  # after a no-operation
        (b"\x00\x41\x00\x00", (0,)),  # right after the end of the list
        (b"\x00XX\x00", (0,)),
        (b"\x01\x01\x01\x02", (2, 0)),  # a kind with no room for its length
    ],
)
def test_tcp_options_are_read_to_the_last_byte(options: bytes, read: tuple[int, ...]) -> None:
    from nse.formats.ip import classify

    header = struct.pack("!HHIIBBHHH", 1, 53, 0, 0, 6 << 4, 2, 0, 0, 0)
    frame = bytes(Ether() / IP(dst="10.0.2.3", proto=6) / Raw(header + options))
    assert classify(frame).tcp_options == read


def test_ipv4_fragments_of_two_protocols_do_not_overlap() -> None:
    from nse.formats.ip import classify, fragments_overlap

    def piece(protocol: int, offset: int) -> Any:
        packet = IP(dst="10.0.2.3", id=7, frag=offset, flags="MF", proto=protocol)
        return classify(bytes(Ether() / packet / Raw(bytes(16))))

    assert fragments_overlap([piece(17, 4), piece(17, 5)])
    assert not fragments_overlap([piece(17, 4), piece(6, 5)])


def test_a_query_that_counts_more_records_than_it_holds_is_not_a_plain_one(tmp_path: Path) -> None:
    query = _raw_query(options=b"")
    query = query[:10] + b"\x00\x02" + query[12:]
    frame = Ether() / IP(dst="10.0.2.3") / UDP(sport=40000, dport=53) / Raw(query)
    verdict = _judge(tmp_path, [(10, frame)], [Allowance("name", dns_name="example.org")])
    assert verdict.status == "fail"


def test_a_follow_up_from_another_boot_is_stray() -> None:
    from nse.models.capture_report import record_sighting

    sightings: list[Any] = []
    first, other = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b", "7f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b"
    frames = [
        beacon_format.clocked_frame("edge", OPEN, first, 1, 1),
        beacon_format.clocked_frame("", OPEN, other, 2, 2, follow_up=True),
        beacon_format.clocked_frame("", OPEN, first, 2, 2, follow_up=True),
    ]
    outcomes = []
    for index, raw in enumerate(frames):
        frame = beacon_format.decode(raw)
        assert frame is not None
        outcomes.append(record_sighting(sightings, frame, 1.0, index))
    assert outcomes == ["recorded", "stray", "recorded"]
