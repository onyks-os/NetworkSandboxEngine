"""Fuzz the parsers of untrusted bytes (#63): a result or a declared error, never a crash.

Targets: the pcap reader (``nse.formats.pcap``, and ``CaptureReport.from_pcap``
on top of it), the ``nft monitor trace`` line parser, ``formats.ip.classify``,
the beacon decoder, and the readers of what the agents in a sandbox print: a
receiver's log, a probe's report and a stream's log. Each gets random input and valid input damaged at
random: a flipped byte, a cut, a splice.

In the unit suite these run on the fixed ``nse`` profile. ``fuzz.yml`` reruns
this file with random seeds and many more examples (``NSE_HYPOTHESIS_PROFILE``).
A hang is caught by the job's timeout; a slow case by the deadline below.
"""

from __future__ import annotations

import json
import struct
import typing
from datetime import timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6ND_NS, IPv6, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.layers.sctp import SCTP
from scapy.packet import Raw

from nse import StimulusStream, classify, stimuli
from nse.core.trace_harvester import _parse_line
from nse.formats import beacon, pcap
from nse.formats.ip import PacketKind
from nse.models.capture_report import CaptureReport
from nse.models.process import EffectiveIdentity, ProcessResult
from nse.models.stimulus import StimulusResult
from nse.models.stream import StreamLog
from nse.models.trace_event import TraceEvent
from nse.receivers import ReceiptLog
from nse.receivers import _parse as parse_receipts

#: Far above any honest parse of these inputs; catches a super-linear slowdown.
fuzz = settings(deadline=timedelta(seconds=2))

KINDS = set(typing.get_args(PacketKind))
TOKEN = "0123456789abcdef0123456789abcdef"
FRAMES = [
    bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=2) / Raw(b"x" * 8)),
    bytes(Ether() / Dot1Q(vlan=5) / IP() / TCP(flags="S")),
    bytes(Ether() / IP(flags="MF", frag=0) / ICMP()),
    bytes(Ether() / IPv6() / IPv6ExtHdrHopByHop() / IPv6ExtHdrFragment(m=1) / UDP()),
    bytes(Ether() / IPv6() / ICMPv6ND_NS(tgt="fe80::1")),
    bytes(Ether() / IPv6() / SCTP()),
    bytes(Ether() / ARP()),
    beacon.frame("window-open", TOKEN),
    beacon.clocked_frame("end", TOKEN, "12345678-1234-5678-1234-567812345678", 5, 7),
    beacon.clocked_frame("", TOKEN, "12345678-1234-5678-1234-567812345678", 5, 7, follow_up=True),
]


@st.composite
def damaged(draw: st.DrawFn, valid: bytes) -> bytes:
    """*valid* with a few random edits: flip, cut, insert, overwrite."""
    data = bytearray(valid)
    for _ in range(draw(st.integers(1, 4))):
        edit = draw(st.sampled_from(["flip", "cut", "insert", "overwrite"]))
        at = draw(st.integers(0, len(data)))
        if edit == "flip" and at < len(data):
            data[at] ^= 1 << draw(st.integers(0, 7))
        elif edit == "cut":
            del data[at:]
        elif edit == "insert":
            data[at:at] = draw(st.binary(min_size=1, max_size=8))
        elif edit == "overwrite":
            chunk = draw(st.binary(min_size=1, max_size=4))
            data[at : at + len(chunk)] = chunk
    return bytes(data)


frames = st.sampled_from(FRAMES).flatmap(lambda f: st.one_of(st.just(f), damaged(f)))
any_frame = st.one_of(st.binary(max_size=256), frames)


# --------------------------------------------------------------------------- pcap


@st.composite
def pcap_files(draw: st.DrawFn) -> bytes:
    """A pcap file: random bytes, or a valid one (either byte order, µs or ns) damaged."""
    if draw(st.booleans()):
        return draw(st.binary(max_size=400))
    magic = draw(st.sampled_from([0xA1B2C3D4, 0xA1B23C4D]))
    order = draw(st.sampled_from(["<", ">"]))
    snaplen = draw(st.sampled_from([0, 64, 262144]))
    out = [struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, snaplen, 1)]
    for frame in draw(st.lists(st.sampled_from(FRAMES), max_size=4)):
        kept = frame[:snaplen] if snaplen else frame
        out.append(struct.pack(order + "IIII", 1, 2, len(kept), len(frame)) + kept)
    valid = b"".join(out)
    return draw(st.one_of(st.just(valid), damaged(valid)))


@pytest.fixture(scope="module")
def scratch(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("fuzz") / "capture.pcap"


@fuzz
@given(pcap_files())
def test_the_pcap_reader_accounts_for_every_byte(scratch: Path, data: bytes) -> None:
    scratch.write_bytes(data)
    contents = pcap.read(scratch)
    assert contents.error is None or isinstance(contents.error, str)
    for record in contents.records:
        assert len(record.data) <= record.original_length
        assert not contents.snaplen or len(record.data) <= contents.snaplen
    if contents.error is None:  # read to the end: every byte is in a header or a record
        size = pcap.FILE_HEADER + sum(pcap.RECORD_HEADER + len(r.data) for r in contents.records)
        assert size == len(data)
    with pcap.PcapScan(scratch) as scan:
        assert list(scan) == contents.records
    assert scan.contents.error == contents.error


@fuzz
@given(pcap_files())
def test_a_damaged_pcap_makes_an_incomplete_report(scratch: Path, data: bytes) -> None:
    scratch.write_bytes(data)
    report, packets = CaptureReport.from_pcap(scratch)
    assert len(packets) <= report.packets_observed
    if pcap.read(scratch).error is not None:
        assert report.errors
        assert not report.window_complete


# --------------------------------------------------------------------------- trace lines

PREFIX = "trace id 1a2b3c4d ip filter output "
VALID_LINES = [
    PREFIX + 'packet: oif "eth0" ip saddr 10.0.0.1 daddr 10.0.0.2 udp sport 40000 dport 53',
    PREFIX + "packet: iif lo ip6 saddr ::1 daddr ::1 tcp sport 1 dport 2 tcp flags == syn",
    PREFIX + "packet: icmp type echo-request",
    PREFIX + "rule meta l4proto udp counter accept (verdict accept)",
    PREFIX + "rule handle 7 ip daddr 1.1.1.1 drop (verdict drop)",
    PREFIX + "verdict continue",
    'trace id 0 inet "my table" "my chain" policy drop',
]
fields = st.tuples(
    st.sampled_from(["ip", "ip6", "tcp", "udp", "icmp", "icmpv6", "meta", "handle"]),
    st.sampled_from(["saddr", "daddr", "sport", "dport", "type", "iif"]),
    st.one_of(st.integers(-5, 10**6).map(str), st.text(min_size=1, max_size=8)),
).map(" ".join)


@st.composite
def trace_lines(draw: st.DrawFn) -> str:
    how = draw(st.sampled_from(["random", "damaged", "fields"]))
    if how == "random":
        return draw(st.text(max_size=200))
    if how == "damaged":
        line = draw(st.sampled_from(VALID_LINES)).encode()
        return draw(damaged(line)).decode(errors="replace")
    head = draw(st.sampled_from(["packet:", "rule", "verdict", "policy"]))
    return PREFIX + head + " " + " ".join(draw(st.lists(fields, max_size=6)))


@fuzz
@given(trace_lines())
def test_a_trace_line_is_an_event_or_not_understood(line: str) -> None:
    """None is "not understood", which the harvester counts as a health error."""
    event = _parse_line(line)
    assert event is None or isinstance(event, TraceEvent)


def test_a_port_the_parser_cannot_read_is_not_understood() -> None:
    """#93: this line used to raise ValueError and end the whole harvest."""
    line = PREFIX + "packet: ip saddr 1.2.3.4 daddr 5.6.7.8 udp sport 0x50 dport 53"
    assert _parse_line(line) is None
    assert _parse_line(line.replace("0x50", "80")) is not None


# --------------------------------------------------------------------------- frames


@fuzz
@given(any_frame, st.sampled_from([1, 101, 113, 228, 229, 276, 0, 105, 0xFFFF]))
def test_classify_gives_a_damaged_frame_one_kind(data: bytes, link_type: int) -> None:
    shape = classify(data, link_type=link_type)
    assert shape.kind in KINDS
    assert shape.unparsed == (shape.reason is not None)
    assert isinstance(shape.describe(), str)
    if shape.carried is not None:  # what probes and DNS are read from: bytes of this frame
        assert shape.carried in data


@fuzz
@given(any_frame)
def test_a_damaged_beacon_decodes_or_is_not_a_beacon(data: bytes) -> None:
    decoded = beacon.decode(data)
    if decoded is None:
        return
    assert len(decoded.token) == 2 * beacon.TOKEN_BYTES
    assert len(decoded.label.encode(errors="replace")) <= 3 * 255
    if beacon.parse(data) is not None:
        assert not decoded.follow_up


@given(st.text(max_size=20).filter(lambda s: len(s.encode()) <= beacon.MAX_LABEL_BYTES))
def test_a_beacon_round_trips(label: str) -> None:
    assert beacon.parse(beacon.frame(label, TOKEN)) == (TOKEN, label)


# --------------------------------------------------------------------------- agent output


def _lines(*events: dict[str, object]) -> bytes:
    return b"".join(json.dumps(e).encode() + b"\n" for e in events)


RECEIPT = {
    "event": "receipt",
    "seq": 1,
    "transport": "udp",
    "kind": "datagram",
    "family": 4,
    "source": ["10.0.1.2", 40000],
    "destination": ["10.0.1.1", 9999],
    "monotonic": 1.0,
    "wall": 2.0,
    "size": 3,
    "data": "616263",
    "response": "echo",
    "dropped": 0,
}
RECEIVER_LOGS = [
    _lines({"event": "ready", "bound": []}, RECEIPT, {**RECEIPT, "seq": 2}),
    _lines(RECEIPT, {"event": "drops", "dropped": 3}),
]
STREAM_ID = "0123456789abcdef"
BOOT_ID = "12345678-1234-5678-1234-567812345678"
STREAM_LOGS = [
    _lines(
        {"event": "started", "monotonic": 100.0, "boottime": 150.0, "boot_id": BOOT_ID},
        *(
            {
                "event": "attempt",
                "seq": seq,
                "probe_id": f"{STREAM_ID}{seq:08x}",
                "started_monotonic": 100.0 + seq,
                "started_boottime": 150.0 + seq,
                "outcome": "sent",
                "stage": None,
            }
            for seq in (1, 2)
        ),
        {"event": "end", "attempts": 2, "reason": "stopped"},
    )
]
PROBE_REPORTS = [
    _lines({"outcome": "sent", "stage": None, "source": ["10.0.0.2", 40000], "sent_at": 1.0}),
    _lines({"outcome": "refused", "stage": "connect", "errno": 111}),
]
STATUS = "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t0\nCapAmb:\t0\n"
PROBE = stimuli.udp("10.0.0.1", 9999)
STREAM = StimulusStream(PROBE, period=0.1)


def _output(valid: list[bytes]) -> st.SearchStrategy[bytes]:
    seeds = st.sampled_from(valid).flatmap(lambda v: st.one_of(st.just(v), damaged(v)))
    return st.one_of(st.binary(max_size=512), seeds)


@fuzz
@given(_output(RECEIVER_LOGS), st.booleans())
def test_a_receiver_log_is_read_or_flagged_never_a_crash(data: bytes, final: bool) -> None:
    log = parse_receipts(data, [], final=final)
    assert isinstance(log, ReceiptLog)
    assert not (log.complete and log.problems)


@fuzz
@given(_output(STREAM_LOGS), st.booleans())
def test_a_stream_log_is_read_or_flagged_never_a_crash(data: bytes, final: bool) -> None:
    log = StreamLog.parse(data, STREAM_ID, final=final, stream=STREAM)
    assert isinstance(log, StreamLog)
    assert not (log.complete and log.problems)


@fuzz
@given(_output(PROBE_REPORTS), st.booleans())
def test_a_probe_report_is_a_result_never_a_crash(data: bytes, complete: bool) -> None:
    process = ProcessResult(
        argv=["python"],
        command=["python"],
        pid=1000,
        identity=EffectiveIdentity.from_status(STATUS),
        termination="exited",
        returncode=0,
        stdout=data,
        stderr=b"",
        started_at=0,
        ended_at=1,
        output_complete=complete,
    )
    result = PROBE._result("p" * 24, process)
    assert isinstance(result, StimulusResult)
    if not complete:
        assert result.outcome == "could_not_run"


@pytest.mark.parametrize(
    "line",
    [
        {"event": "end", "attempts": 2, "reason": "       "},
        {"event": "started", "monotonic": 1.0, "boot_id": 7},
    ],
)
def test_a_stream_line_with_a_bad_field_makes_the_log_incomplete(line: dict[str, object]) -> None:
    """Found by fuzzing: these raised a validation error out of the parser."""
    log = StreamLog.parse(STREAM_LOGS[0] + _lines(line), STREAM_ID, final=True, stream=STREAM)
    assert not log.complete
    assert any("unreadable line" in p for p in log.problems)


# Found by ClusterFuzzLite, with its siblings: an infinite number raised
# OverflowError out of the parsers, a source without a port IndexError, and JSON
# nested too deep RecursionError.
DEEP = b"[" * 100_000 + b"\n"


@pytest.mark.parametrize(
    "line",
    [
        _lines({"event": "attempt"}).replace(b"}", b', "seq": 1e999}'),
        _lines({"event": "started"}).replace(b"}", b', "monotonic": 1' + b"0" * 400 + b"}"),
        _lines({"event": "end", "reason": "stopped"}).replace(b"}", b', "attempts": 1e999}'),
        _lines(
            {
                "event": "attempt",
                "seq": 3,
                "probe_id": f"{STREAM_ID}{3:08x}",
                "started_monotonic": 103.0,
                "outcome": "sent",
                "stage": None,
                "source": ["10.0.0.2"],
            }
        ),
        DEEP,
    ],
    ids=["infinite-seq", "huge-clock", "infinite-attempts", "source-without-port", "deep"],
)
def test_a_stream_line_out_of_range_makes_the_log_incomplete(line: bytes) -> None:
    log = StreamLog.parse(STREAM_LOGS[0] + line, STREAM_ID, final=True, stream=STREAM)
    assert not log.complete
    assert any(p.startswith(("unreadable line", "the end:")) for p in log.problems)


@pytest.mark.parametrize(
    "line",
    [
        _lines({"event": "drops"}).replace(b"}", b', "dropped": 1e999}'),
        _lines(RECEIPT).replace(b"40000", b"1e999"),
        DEEP,
    ],
    ids=["infinite-drops", "infinite-port", "deep"],
)
def test_a_receiver_line_out_of_range_makes_the_log_incomplete(line: bytes) -> None:
    log = parse_receipts(line, [], final=True)
    assert not log.complete
    assert log.problems


@pytest.mark.parametrize(
    "report",
    [PROBE_REPORTS[0].replace(b"40000", b"1e999"), DEEP],
    ids=["infinite-port", "deep"],
)
def test_a_probe_report_out_of_range_could_not_run(report: bytes) -> None:
    process = ProcessResult(
        argv=["python"],
        command=["python"],
        pid=1000,
        identity=EffectiveIdentity.from_status(STATUS),
        termination="exited",
        returncode=0,
        stdout=report,
        stderr=b"",
        started_at=0,
        ended_at=1,
        output_complete=True,
    )
    result = PROBE._result("p" * 24, process)
    assert result.outcome == "could_not_run"
    assert "unreadable" in (result.reason or "")
