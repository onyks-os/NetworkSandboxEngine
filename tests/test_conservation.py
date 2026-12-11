"""Conservation (#62): no captured packet vanishes from the verdict.

Every captured packet ends up classified, counted as not understood
(``unparsed``), or excluded by a filter the report declares. Packets are
generated with Scapy from drawn fields, so what each one is, is known without
asking the code under test.
"""

from __future__ import annotations

import asyncio
import typing
from types import SimpleNamespace
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.layers.inet import ICMP, IP, TCP, UDP, IPOption_Router_Alert, fragment
from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
)
from scapy.layers.l2 import Dot1Q, Ether
from scapy.layers.sctp import SCTP
from scapy.packet import Packet, Raw

from nse import classify, stimuli
from nse.core import probe_packets, sniffer
from nse.formats.ip import PacketKind
from nse.models.stimulus import Endpoint, StimulusResult

KINDS = set(typing.get_args(PacketKind))
FIELDS = (
    "family",
    "source",
    "destination",
    "protocol",
    "extension_headers",
    "fragment",
    "fragment_id",
    "fragment_offset",
    "more_fragments",
    "source_port",
    "destination_port",
    "tcp_flags",
    "icmp_type",
    "vlan_ids",
)
#: Bytes of each transport header a classification needs (ports, flags, ICMP type).
NEEDED = {"udp": 4, "tcp": 14, "sctp": 4, "icmp": 2, "icmpv6": 2}

ports = st.integers(1, 65535)
v4 = st.ip_addresses(v=4).map(str)
v6 = st.ip_addresses(v=6).map(str)
EXTENSIONS = {
    "hop_by_hop": IPv6ExtHdrHopByHop,
    "destination_options": IPv6ExtHdrDestOpt,
    "routing": IPv6ExtHdrRouting,
}
ND = [ICMPv6ND_RS, ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6EchoRequest]


@st.composite
def datagrams(draw: Any) -> tuple[Packet, dict[str, Any]]:
    """An IP datagram with Ethernet (and maybe VLAN tags) and what it is."""
    family = draw(st.sampled_from([4, 6]))
    source, destination = (draw(v4), draw(v4)) if family == 4 else (draw(v6), draw(v6))
    kind = draw(st.sampled_from(["udp", "tcp", "sctp", "icmp", "ip_protocol"]))
    vlans = draw(st.lists(st.integers(1, 4094), max_size=2))
    payload = Raw(draw(st.binary(max_size=48)))
    truth: dict[str, Any] = {
        "family": family,
        "source": source,
        "destination": destination,
        "vlan_ids": tuple(vlans),
    }
    if kind in ("udp", "tcp", "sctp"):
        sport, dport = draw(ports), draw(ports)
        truth.update(source_port=sport, destination_port=dport)
        if kind == "udp":
            upper: Packet = UDP(sport=sport, dport=dport)
        elif kind == "tcp":
            flags = draw(st.sampled_from(["S", "SA", "A", "FPU", "", "R", "F"]))
            upper = TCP(sport=sport, dport=dport, flags=flags)
            truth["tcp_flags"] = "".join(c for c in "FSRPAUEC" if c in flags)
        else:
            upper = SCTP(sport=sport, dport=dport)
        truth["protocol"] = {"udp": 17, "tcp": 6, "sctp": 132}[kind]
    elif kind == "icmp" and family == 4:
        icmp_type = draw(st.sampled_from([0, 3, 8, 11]))
        upper, truth["icmp_type"], truth["protocol"] = ICMP(type=icmp_type), icmp_type, 1
    elif kind == "icmp":
        upper = draw(st.sampled_from(ND))()
        kind, truth["icmp_type"], truth["protocol"] = "icmpv6", upper.type, 58
    else:
        number = draw(st.sampled_from([4, 41, 89, 103, 253, 254]))
        upper, truth["protocol"] = Raw(b""), number
    truth["kind"] = kind
    link: Packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    for tag in vlans:
        link = link / Dot1Q(vlan=tag)
    if family == 4:
        ip: Packet = IP(src=source, dst=destination)
        if kind == "ip_protocol":
            ip.proto = truth["protocol"]
        datagram = ip / upper / payload
    else:
        chain = draw(st.lists(st.sampled_from(list(EXTENSIONS)), max_size=3))
        truth["extension_headers"] = tuple(chain)
        ip = IPv6(src=source, dst=destination)
        for name in chain:
            ip = ip / EXTENSIONS[name]()
        if kind == "ip_protocol":
            last = ip.lastlayer()
            last.nh = truth["protocol"]
        datagram = ip / upper / payload
    return link / datagram, truth


def _read(frame: Packet) -> tuple[bytes, Packet]:
    data = bytes(frame)
    return data, Ether(data)


# --------------------------------------------------------------------------- classify


@given(st.binary(max_size=200), st.sampled_from([1, 101, 113, 228, 229, 276, 0, 105]))
def test_any_bytes_get_exactly_one_class(data: bytes, link_type: int) -> None:
    """Total: classify() never raises and always names one kind."""
    shape = classify(data, link_type=link_type)
    assert shape.kind in KINDS
    assert shape.unparsed == (shape.reason is not None)


@given(datagrams())
def test_a_well_formed_frame_is_read_as_built(drawn: tuple[Packet, dict[str, Any]]) -> None:
    frame, truth = drawn
    data, _ = _read(frame)
    shape = classify(data)
    assert not shape.unparsed, shape.describe()
    for name, value in truth.items():
        assert getattr(shape, name) == value, (name, shape.describe())


@given(datagrams(), st.data())
def test_a_cut_frame_says_so_or_tells_the_truth(
    drawn: tuple[Packet, dict[str, Any]], data: st.DataObject
) -> None:
    """A frame cut anywhere is unparsed, or what it says matches the whole frame."""
    frame, truth = drawn
    raw = bytes(frame)
    cut = data.draw(st.integers(0, len(raw) - 1))
    whole, part = classify(raw), classify(raw[:cut])
    if truth["kind"] in NEEDED:
        upper = frame.getlayer({4: IP, 6: IPv6}[truth["family"]]).lastlayer()
        while upper.underlayer is not None and not isinstance(upper, (UDP, TCP, SCTP, ICMP, *ND)):
            upper = upper.underlayer
        start = len(raw) - len(bytes(upper))
        if cut < start + NEEDED[truth["kind"]]:
            assert part.unparsed, (cut, part.describe())
    if not part.unparsed:
        assert part.kind == whole.kind
        for name in FIELDS:
            assert getattr(part, name) == getattr(whole, name), (name, cut)


@given(datagrams(), st.integers(8, 64))
def test_every_fragment_is_read(drawn: tuple[Packet, dict[str, Any]], size: int) -> None:
    """IPv4 and IPv6 fragments: each one is classified, the first with its ports."""
    frame, truth = drawn
    if truth["vlan_ids"] or truth["kind"] not in ("udp", "tcp"):
        return
    datagram = frame.getlayer({4: IP, 6: IPv6}[truth["family"]])
    if truth["family"] == 4:
        pieces = fragment(datagram, fragsize=size)
    else:
        if truth["extension_headers"]:
            return
        ip = IPv6(src=truth["source"], dst=truth["destination"])
        whole = bytes(ip / IPv6ExtHdrFragment(id=7) / datagram.payload)
        pieces = scapy_fragment6(IPv6(whole), size)
    for piece in pieces:
        shape = classify(bytes(Ether() / piece))
        assert not shape.unparsed or shape.fragment == "first", shape.describe()
        assert shape.fragment in ("first", "non_first", None)
        if shape.fragment == "non_first":
            assert shape.destination_port is None  # data, not a transport header


def scapy_fragment6(datagram: Packet, size: int) -> list[Packet]:
    from scapy.layers.inet6 import fragment6

    return list(fragment6(datagram, 40 + 8 + max(size, 8)))


# --------------------------------------------------------------------------- the verdict

PROBE = "abcdefabcdefabcdefabcdef"


HOSTS = {4: ("10.0.1.2", "10.0.1.1"), 6: ("fd00::2", "fd00::1")}
VARIANTS = ["plain", "fragmented", "options", "cut"]


def _udp_result(family: int) -> StimulusResult:
    source, destination = HOSTS[family]
    return StimulusResult(
        kind="udp",
        transport="udp",
        family=family,
        probe_id=PROBE,
        destination=Endpoint(address=destination, port=9999),
        source=Endpoint(address=source, port=40000),
        payload=probe_packets.marker(PROBE),
        outcome="sent",
    )


def _probe(family: int, variant: str, vlan: int, extension: str | None) -> list[Any]:
    """The probe's request as it may cross a link, as captured frames."""
    source, destination = HOSTS[family]
    udp = UDP(sport=40000, dport=9999) / Raw(probe_packets.marker(PROBE))
    ip: Packet = (
        IP(src=source, dst=destination) if family == 4 else IPv6(src=source, dst=destination)
    )
    if variant == "options":  # IPv4 options, or an IPv6 extension header
        if family == 4:
            ip = IP(src=source, dst=destination, options=[IPOption_Router_Alert()])
        else:
            ip = ip / EXTENSIONS[extension or "hop_by_hop"]()
    datagram = ip / udp
    link: Packet = Ether() / Dot1Q(vlan=vlan) if vlan else Ether()
    if variant == "fragmented":
        pieces = (
            fragment(datagram, fragsize=16)
            if family == 4
            else scapy_fragment6(IPv6(bytes(ip / IPv6ExtHdrFragment(id=7) / udp)), 16)
        )
        frames = [link / piece for piece in pieces]
    elif variant == "cut":  # the capture kept the headers and the start of the payload
        frames = [Ether(bytes(link / datagram)[:-8])]
    else:
        frames = [link / datagram]
    return [Ether(bytes(frame)) for frame in frames]


@given(
    st.sampled_from([4, 6]),
    st.sampled_from(VARIANTS),
    st.sampled_from([0, 7]),
    st.sampled_from(list(EXTENSIONS)),
)
def test_a_captured_probe_is_never_called_absent(
    family: int, variant: str, vlan: int, extension: str
) -> None:
    """observe(): a complete, healthy window that holds the probe never says it was not there."""
    packets = _probe(family, variant, vlan, extension)
    result = _udp_result(family)

    class Capture:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def start(self) -> None:
            pass

        async def stop_report(self) -> Any:
            return SimpleNamespace(
                instrument_healthy=True,
                window_complete=True,
                iface="vhr-x",
                packets_observed=len(packets),
            )

        def _stored(self) -> list[Any]:
            return packets

    class Stimulus:
        async def run(self, sandbox: Any, **options: Any) -> StimulusResult:
            return result

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sniffer, "PCAPAsserter", Capture)
        seen = asyncio.run(
            stimuli.observe(
                SimpleNamespace(ext_iface="vhr-x", ext_netns=None),
                Stimulus(),  # type: ignore[arg-type]
                settle=0,
            )
        )
    assert seen.on_wire is not False, (family, variant, extension, seen.describe())


@pytest.mark.parametrize("extension", [*list(EXTENSIONS), "fragment"])
def test_every_matcher_reads_past_ipv6_extension_headers(extension: str) -> None:
    """#91: the transport header after an extension header is the probe's."""
    header = IPv6ExtHdrFragment(id=7) if extension == "fragment" else EXTENSIONS[extension]()
    marker = Raw(probe_packets.marker(PROBE))
    request = Ether(
        bytes(
            Ether()
            / IPv6(src="fd00::2", dst="fd00::1")
            / header
            / UDP(sport=40000, dport=9999)
            / marker
        )
    )
    reply = Ether(
        bytes(
            Ether()
            / IPv6(src="fd00::1", dst="fd00::2")
            / header
            / UDP(sport=9999, dport=40000)
            / marker
        )
    )
    result = _udp_result(6)
    answered = result.model_copy(
        update={
            "kind": "udp_round_trip",
            "outcome": "answered",
            "reply": probe_packets.marker(PROBE),
            "reply_source": Endpoint(address="fd00::1", port=9999),
        }
    )
    assert stimuli.requests_in(result, [request]) == [request]
    assert probe_packets.RequestIndex(result, [request]).requests(result) == [request]
    assert stimuli.replies_in(answered, [reply]) == [reply]
