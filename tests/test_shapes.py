"""Shape stimuli, their agent, and the positive-control and absence checks."""

from __future__ import annotations

import errno
import json
import os
import re
import socket
import struct
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.sctp import SCTP
from scapy.packet import Raw

from nse import ShapeSpec, StimulusStream, check_shape, shape_absent, stimuli
from nse._agents import shape as agent
from nse.core import probe_packets
from nse.models.stimulus import Endpoint, StimulusResult
from tests.conftest import LocalSandbox

PROBE = "0123456789abcdef01234567"
MARKER = probe_packets.marker(PROBE)
SOURCE = {4: "10.0.1.2", 6: "fd00::2"}
HOST = {4: "10.0.1.1", 6: "fd00::1"}


def _ether(ip: bytes) -> bytes:
    return b"\x02" * 6 + b"\x04" * 6 + (b"\x08\x00" if ip[0] >> 4 == 4 else b"\x86\xdd") + ip


def _sent(stimulus: stimuli.Stimulus, **fields: Any) -> StimulusResult:
    base = stimulus._base(PROBE)
    base.update(
        outcome="sent",
        source=Endpoint(address=SOURCE[stimulus.family], port=40000 if stimulus.port else 0),
        packets_sent=2,
    )
    base.update(fields)
    return StimulusResult(**base)


def _wire(stimulus: stimuli.Stimulus, **plan: Any) -> list[bytes]:
    """The frames the agent builds for *stimulus*, as a capture on Ethernet would hold them."""
    full = stimulus.plan(PROBE) | {"source_port": 40000 if stimulus.port else 0} | plan
    return [_ether(p) for p in agent.build(full, SOURCE[stimulus.family], ident=99, seq=1)]


CAPTURE_OK = SimpleNamespace(
    instrument_healthy=True,
    window_complete=True,
    errors=[],
    output_mode="memory",
    packets_truncated=0,
    snaplen_sufficient=True,
    keep_filter=None,
)

SHAPES: list[tuple[str, stimuli.Stimulus]] = [
    ("fragments-4", stimuli.fragments(HOST[4], 9999)),
    ("fragments-6", stimuli.fragments(HOST[6], 9999)),
    ("overlapping-4", stimuli.fragments(HOST[4], 9999, overlapping=True)),
    ("overlapping-6", stimuli.fragments(HOST[6], 9999, overlapping=True)),
    ("first-only", stimuli.fragments(HOST[4], 9999, only="first")),
    ("non-first-only", stimuli.fragments(HOST[6], 9999, only="non_first")),
    ("hop-by-hop", stimuli.ipv6_extension_header(HOST[6], 9999, "hop_by_hop")),
    ("routing", stimuli.ipv6_extension_header(HOST[6], 9999, "routing")),
    ("dest-opts", stimuli.ipv6_extension_header(HOST[6], 9999, "destination_options")),
    ("xmas", stimuli.tcp_flags(HOST[4], 80, "FPU")),
    ("null", stimuli.tcp_flags(HOST[6], 80, "")),
    ("syn-fin", stimuli.tcp_flags(HOST[4], 80, "SF")),
    ("sctp", stimuli.sctp(HOST[4], 9899)),
    ("gre", stimuli.gre(HOST[6])),
    ("proto-253", stimuli.ip_protocol(HOST[4], 253)),
]


# ------------------------------------------------------------------ constructors


def test_constructors_describe_their_shape() -> None:
    assert stimuli.fragments(HOST[4], 1).shape == ShapeSpec(name="fragments")
    assert stimuli.sctp(HOST[4], 5).transport == "ip"
    assert stimuli.sctp(HOST[4], 5).shape.protocol == 132  # type: ignore[union-attr]
    assert stimuli.tcp_flags(HOST[4], 80, "S").shape.protocol == 6  # type: ignore[union-attr]
    assert stimuli.fragments(HOST[4], 1).shape.protocol == 17  # type: ignore[union-attr]
    descriptions = [s.shape.describe() for _, s in SHAPES if s.shape]
    assert "overlapping fragments" in descriptions
    assert "fragments (non_first only)" in descriptions
    assert "routing extension header" in descriptions
    assert "TCP flags <none>" in descriptions
    assert "IP protocol 253" in descriptions


@pytest.mark.parametrize(
    ("make", "message"),
    [
        (lambda: stimuli.ip_protocol(HOST[4], 6), "TCP (use tcp_flags"),
        (lambda: stimuli.ip_protocol(HOST[6], 44), "a fragment header"),
        (lambda: stimuli.ip_protocol(HOST[4], 256), "0-255"),
        (lambda: stimuli.ip_protocol(HOST[4], 132), "needs a destination port"),
        (lambda: stimuli.ip_protocol(HOST[4], 47, port=5), "has no ports"),
        (lambda: stimuli.tcp_flags(HOST[4], 80, "SX"), "unknown TCP flag 'X'"),
        (lambda: stimuli.tcp_flags(HOST[4], 80, "SS"), "flag letters repeat"),
        (
            lambda: stimuli.ipv6_extension_header(HOST[4], 1, "routing"),
            "extension headers are IPv6",
        ),
        (lambda: stimuli.Stimulus("shape", HOST[4], 1, "udp"), "needs a shape"),
        (
            lambda: stimuli.Stimulus("udp", HOST[4], 1, "udp", shape=ShapeSpec(name="fragments")),
            "only it has one",
        ),
        (lambda: StimulusStream(stimuli.fragments(HOST[4], 1), period=1), "not streamed"),
    ],
)
def test_impossible_shapes_are_refused(make: Any, message: str) -> None:
    with pytest.raises(ValueError, match=re.escape(message)):
        make()


def test_the_plan_names_the_shape_and_a_source_port() -> None:
    plan = stimuli.fragments(HOST[4], 9999, overlapping=True).plan(PROBE)
    assert plan["shape"]["name"] == "fragments"
    assert plan["shape"]["overlapping"] is True
    assert bytes.fromhex(plan["payload"]) == MARKER
    assert 1024 <= plan["source_port"] <= 65535
    assert stimuli.gre(HOST[4]).plan(PROBE)["source_port"] == 0


# ------------------------------------------------------------------ what the agent builds


def test_tcp_and_sctp_checksums_match_scapy() -> None:
    for family, ip_class in ((4, IP), (6, IPv6)):
        (raw,) = agent.build(stimuli.tcp_flags(HOST[family], 80, "SA").plan(PROBE), SOURCE[family])
        packet = ip_class(raw)
        expected = packet[TCP].chksum
        del packet[TCP].chksum
        if family == 4:
            del packet[IP].chksum
        assert ip_class(bytes(packet))[TCP].chksum == expected
    (raw,) = agent.build(stimuli.sctp(HOST[4], 9).plan(PROBE), SOURCE[4])
    sctp = IP(raw)[SCTP]
    expected = sctp.chksum
    del sctp.chksum
    assert SCTP(bytes(sctp)).chksum == expected


def test_udp_checksums_match_scapy() -> None:
    for family, ip_class in ((4, IP), (6, IPv6)):
        frames = agent.build(stimuli.fragments(HOST[family], 9).plan(PROBE), SOURCE[family])
        if family == 4:
            first, second = (IP(f) for f in frames)
            datagram = bytes(first.payload) + bytes(second.payload)
            rebuilt = IP(src=SOURCE[4], dst=HOST[4]) / UDP(datagram)
        else:
            datagram = frames[0][48:] + frames[1][48:]
            rebuilt = IPv6(src=SOURCE[6], dst=HOST[6]) / UDP(datagram)
        expected = rebuilt[UDP].chksum
        del rebuilt[UDP].chksum
        assert ip_class(bytes(rebuilt))[UDP].chksum == expected


def test_every_packet_of_every_shape_carries_the_probe() -> None:
    for _, stimulus in SHAPES:
        frames = _wire(stimulus)
        assert frames
        assert all(MARKER in f for f in frames), stimulus.shape


def test_unknown_shapes_are_a_bug() -> None:
    plan = stimuli.fragments(HOST[4], 9).plan(PROBE)
    with pytest.raises(ValueError, match="unknown shape"):
        agent.build({**plan, "shape": {"name": "teapot"}}, SOURCE[4])
    with pytest.raises(ValueError, match="extension headers are IPv6"):
        agent.build({**plan, "shape": {"name": "extension_header", "header": "routing"}}, SOURCE[4])
    with pytest.raises(ValueError, match="unknown TCP flag"):
        agent.tcp_flags("Z")


# ------------------------------------------------------------------ the agent sending


class _Raw:
    sent: ClassVar[list[bytes]] = []
    addresses: ClassVar[list[Any]] = []
    fail_create: ClassVar[int | None] = None
    fail_send_after: ClassVar[int | None] = None

    def __init__(self, family: int, kind: int, proto: int = 0) -> None:
        self.kind, self.family = kind, family
        if kind == socket.SOCK_RAW and _Raw.fail_create is not None:
            raise OSError(_Raw.fail_create, os.strerror(_Raw.fail_create))

    def __enter__(self) -> _Raw:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def bind(self, address: Any) -> None:
        pass

    def connect(self, address: Any) -> None:
        _Raw.addresses.append(address)
        if address[0] == "10.9.9.9":
            raise OSError(errno.ENETUNREACH, "Network is unreachable")

    def getsockname(self) -> tuple[Any, ...]:
        return ("fe80::2", 5555, 0, 0) if self.family == socket.AF_INET6 else ("10.0.1.2", 5555)

    def sendto(self, data: bytes, address: Any) -> int:
        if _Raw.fail_send_after is not None and len(_Raw.sent) >= _Raw.fail_send_after:
            raise OSError(errno.EPERM, "Operation not permitted")
        _Raw.sent.append(data)
        _Raw.addresses.append(address)
        return len(data)


@pytest.fixture
def raw(monkeypatch: pytest.MonkeyPatch) -> type[_Raw]:
    _Raw.sent, _Raw.fail_create, _Raw.fail_send_after = [], None, None
    _Raw.addresses = []
    monkeypatch.setattr(agent.socket, "socket", _Raw)
    return _Raw


def test_the_agent_sends_every_packet(raw: type[_Raw]) -> None:
    report = agent.run(stimuli.fragments(HOST[4], 9).plan(PROBE))
    assert report["outcome"] == "sent"
    assert report["packets"] == 2
    assert report["source"][0] == "10.0.1.2"
    assert len(raw.sent) == 2
    assert all(IP(p).src == "10.0.1.2" for p in raw.sent)


def test_a_scope_that_is_no_interface_is_no_refusal(raw: type[_Raw]) -> None:
    plan = stimuli.ip_protocol("fe80::1%no-such-if", 253).plan(PROBE)
    report = agent.run(plan)
    assert (report["outcome"], report["stage"]) == ("could_not_run", "connect")


def test_without_a_raw_socket_nothing_was_produced(raw: type[_Raw]) -> None:
    raw.fail_create = errno.EPERM
    report = agent.run(stimuli.gre(HOST[4]).plan(PROBE))
    assert (report["outcome"], report["stage"], report["errno"]) == ("could_not_run", "socket", 1)
    assert raw.sent == []


def test_a_send_refused_midway_counts_what_left(raw: type[_Raw]) -> None:
    raw.fail_send_after = 1
    report = agent.run(stimuli.fragments(HOST[4], 9).plan(PROBE))
    assert (report["outcome"], report["stage"], report["packets"]) == ("refused", "send", 1)


def test_no_route_is_refused_at_connect(raw: type[_Raw]) -> None:
    report = agent.run(stimuli.gre("10.9.9.9").plan(PROBE))
    assert (report["outcome"], report["stage"]) == ("refused", "connect")


def test_a_scoped_destination_keeps_its_scope_and_leaves_it_out_of_the_header(
    raw: type[_Raw],
) -> None:
    """``ff02::fb%lo``: the kernel needs the interface index, the IPv6 header has no scope."""
    index = socket.if_nametoindex("lo")
    report = agent.run(stimuli.fragments("ff02::fb%lo", 5353).plan(PROBE))
    assert report["outcome"] == "sent", report
    assert raw.addresses == [("ff02::fb", 5353, 0, index)] + [("ff02::fb", 0, 0, index)] * 2
    assert all(IPv6(p).dst == "ff02::fb" for p in raw.sent)


def test_main_reports_a_bad_plan(capsys: pytest.CaptureFixture[str]) -> None:
    assert agent.main(["x", "{nope"]) == 1
    assert json.loads(capsys.readouterr().out)["event"] == "error"


def test_main_prints_the_report(raw: type[_Raw], capsys: pytest.CaptureFixture[str]) -> None:
    assert agent.main(["x", json.dumps(stimuli.gre(HOST[4]).plan(PROBE))]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "sent"


@pytest.mark.asyncio
async def test_unprivileged_a_shape_could_not_run(local_sandbox: LocalSandbox) -> None:
    """The broken instrument: no CAP_NET_RAW. Never "sent", never "refused"."""
    if os.geteuid() == 0:
        pytest.skip("root has CAP_NET_RAW")
    result = await stimuli.tcp_flags("127.0.0.1", 9, "S").run(local_sandbox)
    assert result.outcome == "could_not_run", result.describe()
    assert result.stage == "socket"
    assert result.shape == ShapeSpec(name="tcp_flags", flags="S")
    assert result.packets_sent == 0


# ------------------------------------------------------------------ the positive control


@pytest.mark.parametrize(("label", "stimulus"), SHAPES, ids=[s[0] for s in SHAPES])
def test_each_shape_on_the_wire_is_classified_as_itself(label: str, stimulus: Any) -> None:
    result = _sent(stimulus)
    check = check_shape(result, _wire(stimulus))
    assert check.classified, check.describe()
    assert check.require() is check
    assert "classified" in check.describe()
    verdict = shape_absent(result, [], control=check, capture=CAPTURE_OK)  # type: ignore[arg-type]
    assert verdict.absent is True, verdict.describe()
    assert verdict.describe() == "absent, and the capture vouches for it"
    present = shape_absent(result, _wire(stimulus), control=check, capture=CAPTURE_OK)  # type: ignore[arg-type]
    assert present.absent is False
    assert "PRESENT" in present.describe()


def test_scapy_packets_work_as_well_as_bytes() -> None:
    stimulus = stimuli.fragments(HOST[4], 9999)
    check = check_shape(_sent(stimulus), [Ether(f) for f in _wire(stimulus)])
    assert check.classified, check.describe()


def _not_classified(
    stimulus: stimuli.Stimulus, packets: list[Any], problem: str, **fields: Any
) -> None:
    check = check_shape(_sent(stimulus, **fields), packets)
    assert not check.classified
    assert any(problem in p for p in check.problems), check.problems
    with pytest.raises(AssertionError, match="NOT classified"):
        check.require()
    verdict = shape_absent(check.result, [], control=check, capture=CAPTURE_OK)  # type: ignore[arg-type]
    assert verdict.absent is None, verdict.describe()
    assert verdict.describe().startswith("INCONCLUSIVE: the positive control was not classified")


def test_a_control_not_in_the_capture_vouches_for_nothing() -> None:
    _not_classified(stimuli.fragments(HOST[4], 9999), [], "none of its packets is in the capture")


def test_a_control_that_could_not_run_vouches_for_nothing() -> None:
    stimulus = stimuli.gre(HOST[4])
    _not_classified(
        stimulus, _wire(stimulus), "was not sent", outcome="could_not_run", stage="socket"
    )


def test_a_reassembled_control_is_not_a_fragment() -> None:
    stimulus = stimuli.fragments(HOST[4], 9999)
    whole = bytes(
        Ether() / IP(src=SOURCE[4], dst=HOST[4]) / UDP(sport=40000, dport=9999) / Raw(MARKER)
    )
    _not_classified(stimulus, [whole], "fragments seen: ['None'], expected ['first', 'non_first']")


def test_a_control_whose_fragments_no_longer_overlap() -> None:
    stimulus = stimuli.fragments(HOST[4], 9999, overlapping=True)
    _not_classified(stimulus, _wire(stimulus, shape={"name": "fragments"}), "do not overlap")
    plain = stimuli.fragments(HOST[4], 9999)
    _not_classified(
        plain, _wire(plain, shape={"name": "fragments", "overlapping": True}), "overlap on the wire"
    )


def test_a_control_fragmented_on_the_way_or_rewritten() -> None:
    flags = stimuli.tcp_flags(HOST[4], 80, "FPU")
    _not_classified(
        flags, _wire(flags, shape={"name": "tcp_flags", "flags": "S"}), "TCP flags ['S']"
    )
    split = [
        _ether(p)
        for p in agent.build(
            stimuli.fragments(HOST[4], 80).plan(PROBE) | {"source_port": 40000}, SOURCE[4], ident=3
        )
    ]
    _not_classified(flags, split, "protocol [17], expected 6")
    hbh = stimuli.ipv6_extension_header(HOST[6], 9999, "hop_by_hop")
    _not_classified(
        hbh,
        _wire(hbh, shape={"name": "extension_header", "header": "routing"}),
        "extension headers",
    )
    frag = stimuli.fragments(HOST[6], 9999)
    _not_classified(hbh, _wire(frag), "it was fragmented on the way")
    elsewhere = stimuli.fragments(HOST[4], 9999)
    _not_classified(elsewhere, _wire(elsewhere, port=1234), "destination port [1234]")
    # #61: the port check covers TCP and SCTP too, not only UDP.
    _not_classified(flags, _wire(flags, port=1234), "destination port [1234]")
    sctp = stimuli.sctp(HOST[4], 9899)
    _not_classified(sctp, _wire(sctp, port=1234), "destination port [1234]")
    two_ids = [
        *_wire(elsewhere)[:1],
        _ether(agent.build(elsewhere.plan(PROBE) | {"source_port": 40000}, SOURCE[4], ident=5)[1]),
    ]
    _not_classified(elsewhere, two_ids, "do not share one fragment ID")
    v6 = stimuli.ip_protocol(HOST[6], 253)
    v4_wire = _wire(stimuli.ip_protocol(HOST[4], 253))
    _not_classified(v6, v4_wire, "seen as IPv[4], sent as IPv6")


def test_an_unparsed_control_packet_vouches_for_nothing() -> None:
    stimulus = stimuli.tcp_flags(HOST[4], 80, "S")
    (frame,) = _wire(stimulus)
    ip = frame[14:]
    # The IP total length ends 10 bytes into the TCP header; the marker trails it.
    cut = frame[:14] + ip[:2] + struct.pack("!H", 30) + ip[4:30] + MARKER
    _not_classified(stimulus, [cut], "a packet is unparsed")


def test_check_shape_needs_a_shape() -> None:
    with pytest.raises(ValueError, match="not a shape stimulus"):
        check_shape(_sent(stimuli.udp(HOST[4], 9), kind="udp", shape=None), [])


# ------------------------------------------------------------------ absence


def _control(stimulus: stimuli.Stimulus) -> Any:
    return check_shape(_sent(stimulus), _wire(stimulus)).require()


def test_absence_needs_a_complete_healthy_capture() -> None:
    stimulus = stimuli.fragments(HOST[4], 9999)
    control, result = _control(stimulus), _sent(stimulus, outcome="refused", stage="send")
    blind = SimpleNamespace(
        **vars(CAPTURE_OK)
        | {"instrument_healthy": False, "window_complete": None, "errors": ["sniffer died"]}
    )
    verdict = shape_absent(result, [], control=control, capture=blind)  # type: ignore[arg-type]
    assert verdict.absent is None
    assert "the capture is not healthy: sniffer died" in verdict.problems
    assert "the capture's window is not known to be complete (None)" in verdict.problems
    dropped = SimpleNamespace(**vars(CAPTURE_OK) | {"window_complete": False})
    assert shape_absent(result, [], control=control, capture=dropped).absent is None  # type: ignore[arg-type]
    unhealthy = SimpleNamespace(**vars(CAPTURE_OK) | {"instrument_healthy": False})
    assert (
        "see its report" in shape_absent(result, [], control=control, capture=unhealthy).problems[0]
    )  # type: ignore[arg-type]


def test_an_unparsed_packet_anywhere_makes_absence_inconclusive() -> None:
    stimulus = stimuli.fragments(HOST[4], 9999)
    noise = b"\x02" * 12 + b"\x88\xcc" + bytes(40)  # an EtherType nobody decodes
    verdict = shape_absent(_sent(stimulus), [noise], control=_control(stimulus), capture=CAPTURE_OK)  # type: ignore[arg-type]
    assert verdict.absent is None
    assert (
        "1 captured packet(s) could not be classified, first: EtherType 0x88cc"
        in verdict.problems[0]
    )


def test_a_stimulus_that_did_not_run_proves_no_absence() -> None:
    stimulus = stimuli.gre(HOST[4])
    result = _sent(stimulus, outcome="could_not_run", stage="socket")
    verdict = shape_absent(result, [], control=_control(stimulus), capture=CAPTURE_OK)  # type: ignore[arg-type]
    assert verdict.absent is None
    assert "the stimulus did not run" in verdict.problems[0]


def test_the_control_must_be_the_same_shape() -> None:
    with pytest.raises(ValueError, match="another shape or family"):
        shape_absent(
            _sent(stimuli.fragments(HOST[6], 9999)),
            [],
            control=_control(stimuli.fragments(HOST[4], 9999)),
            capture=CAPTURE_OK,  # type: ignore[arg-type]
        )


# ------------------------------------------------------------------ matching


def test_an_echo_of_the_probe_is_a_reply_not_a_request() -> None:
    stimulus = stimuli.ipv6_extension_header(HOST[6], 9999, "routing")
    result = _sent(stimulus)
    (request,) = _wire(stimulus)
    echo = bytes(
        Ether() / IPv6(src=HOST[6], dst=SOURCE[6]) / UDP(sport=9999, dport=40000) / Raw(MARKER)
    )
    assert stimuli.requests_in(result, [request, echo]) == [request]
    assert stimuli.replies_in(result, [request, echo]) == [echo]
    unknown_source = result.model_copy(update={"source": None})
    assert stimuli.requests_in(unknown_source, [request, echo]) == [request]


def test_trace_matching_for_shapes() -> None:
    def event(protocol: str | None, port: int | None, dst: str = HOST[4]) -> Any:
        return SimpleNamespace(packet_dst_ip=dst, packet_protocol=protocol, packet_dst_port=port)

    fragments = stimuli.trace_matches(stimuli.fragments(HOST[4], 9999))
    assert fragments(event("udp", None))  # a non-first fragment has no port
    assert not fragments(event("tcp", None))
    gre = stimuli.trace_matches(stimuli.gre(HOST[4]))
    assert gre(event(None, None))
    assert not gre(event(None, None, dst="10.9.9.9"))
    flags = stimuli.trace_matches(stimuli.tcp_flags(HOST[4], 80, "S"))
    assert flags(event("tcp", 80))
    assert not flags(event("tcp", 81))
    scoped = stimuli.trace_matches(stimuli.fragments("ff02::fb%eth0", 5353))
    assert scoped(event("udp", 5353, dst="ff02::fb"))  # the trace prints no scope


def test_an_odd_length_checksum_is_padded() -> None:
    assert agent.checksum(b"\x01") == agent.checksum(b"\x01\x00") == 0xFEFF


def test_a_packet_that_cannot_be_rebuilt_is_not_the_probe() -> None:
    class Broken:
        def __bytes__(self) -> bytes:
            raise RuntimeError("gone")

    stimulus = stimuli.gre(HOST[4])
    assert stimuli.requests_in(_sent(stimulus), [Broken(), *_wire(stimulus)]) == _wire(stimulus)


@pytest.mark.parametrize("fails_at", ["socket", "bind"])
def test_a_source_lookup_the_host_cannot_serve_did_not_run(
    monkeypatch: pytest.MonkeyPatch, fails_at: str
) -> None:
    """Out of descriptors or ports: nothing was tried on the path, so nothing refused it."""

    class Helper(socket.socket):
        def __init__(self, family: int, kind: int, *rest: Any) -> None:
            if fails_at == "socket" and kind == socket.SOCK_DGRAM:
                raise OSError(errno.EMFILE, "Too many open files")
            super().__init__(family, socket.SOCK_DGRAM)

        def bind(self, address: Any) -> None:
            raise OSError(errno.EAGAIN, "Resource temporarily unavailable")

    monkeypatch.setattr(agent.socket, "socket", Helper)
    report = agent.run(stimuli.gre("127.0.0.1").plan(PROBE))
    assert (report["outcome"], report["stage"]) == ("could_not_run", "socket")


def test_a_sampled_capture_shows_no_absence() -> None:
    stimulus = stimuli.gre(HOST[4])
    result, wire = _sent(stimulus), _wire(stimulus)
    check = check_shape(result, wire)
    sample = SimpleNamespace(
        **vars(CAPTURE_OK)
        | {
            "output_mode": "file",
            "limits_reached": ["max_stored_packets"],
            "packets_stored": 0,
            "packets_observed": 1,
        }
    )
    verdict = shape_absent(result, [], control=check, capture=sample)  # type: ignore[arg-type]
    assert verdict.absent is None
    assert "are a sample (0 of 1 frames" in " ".join(verdict.problems)


def test_frames_cut_before_the_marker_show_no_absence() -> None:
    stimulus = stimuli.gre(HOST[4])
    result, wire = _sent(stimulus), _wire(stimulus)
    check = check_shape(result, wire)
    ok = shape_absent(result, [], control=check, capture=CAPTURE_OK)  # type: ignore[arg-type]
    assert ok.absent is True
    cut = SimpleNamespace(**vars(CAPTURE_OK) | {"packets_truncated": 2, "snaplen_sufficient": None})
    verdict = shape_absent(result, [], control=check, capture=cut)  # type: ignore[arg-type]
    assert verdict.absent is None
    assert "2 frame(s) were cut" in " ".join(verdict.problems)


def test_a_keep_that_refused_frames_shows_no_shape_absent() -> None:
    stimulus = stimuli.fragments(HOST[4], 9999)
    control, result = _control(stimulus), _sent(stimulus)
    for name in ("caller", "nse: udp to anywhere"):
        kept = SimpleNamespace(**vars(CAPTURE_OK) | {"keep_filter": name})
        verdict = shape_absent(result, [], control=control, capture=kept)  # type: ignore[arg-type]
        assert verdict.absent is None
        assert "refused frames" in verdict.describe()


def test_a_shape_known_only_as_a_reply_is_not_absent() -> None:
    """A NAT that gives the shape the destination's address makes it look like an answer."""
    stimulus = stimuli.fragments(HOST[4], 9999)
    control, result = _control(stimulus), _sent(stimulus)
    turned = bytes(
        Ether() / IP(src=HOST[4], dst=SOURCE[4]) / UDP(sport=9999, dport=40000) / Raw(MARKER)
    )
    verdict = shape_absent(result, [turned], control=control, capture=CAPTURE_OK)  # type: ignore[arg-type]
    assert verdict.absent is None
    assert "behind a NAT" in verdict.describe()


def test_a_shape_a_cut_frame_may_hide_is_not_absent() -> None:
    stimulus = stimuli.tcp_flags(HOST[4], 80, "FPU")
    result, check = _sent(stimulus), check_shape(_sent(stimulus), _wire(stimulus))
    for truncated, sufficient, absent in ((0, None, True), (1, True, True), (1, False, None), (1, None, None)):  # fmt: skip
        fields = {**vars(CAPTURE_OK), "packets_truncated": truncated}
        capture = SimpleNamespace(**{**fields, "snaplen_sufficient": sufficient})
        verdict = shape_absent(result, [], control=check, capture=capture)  # type: ignore[arg-type]
        assert verdict.absent is absent, (truncated, sufficient)
