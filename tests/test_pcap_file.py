"""Reading pcap files NSE did not capture: every damage refused, never a clean window.

Files are built byte by byte, so each refusal of ``nse.formats.pcap.read`` and
each completeness rule of ``CaptureReport.from_pcap`` is reached on purpose.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from nse import UNKNOWN, Beacon, CaptureReport, StimulusStream, correlate, stimuli
from nse.core import probe_packets
from nse.formats import beacon as beacon_format
from nse.formats import pcap

BOOT = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b"
START, END = "a" * 32, "b" * 32


def _udp(payload: bytes = b"x", dst: str = "10.0.1.1") -> bytes:
    return bytes(Ether() / IP(dst=dst) / UDP(sport=40000, dport=9999) / Raw(payload))


def _beacon(label: str, token: str, boottime: float) -> list[bytes]:
    before = beacon_format.clocked_frame(label, token, BOOT, int(5e9), int(boottime * 1e9))
    after = beacon_format.clocked_frame(
        label, token, BOOT, int(5e9) + 1000, int(boottime * 1e9) + 1000, follow_up=True
    )
    return [before, after]


def _expected(label: str, token: str) -> Beacon:
    return Beacon(label=label, token=token, iface="eth0", netns=None, sent_at=0, sent_monotonic=0)


def _write(path: Path, frames: list[bytes], **kw: Any) -> Path:
    pcap.write(path, [(1000.0 + i * 0.01, frame) for i, frame in enumerate(frames)], **kw)
    return path


# --------------------------------------------------------------------------- the reader


def _header(
    magic: int = 0xA1B2C3D4, version: tuple[int, int] = (2, 4), snaplen: int = 128
) -> bytes:
    return struct.pack("<IHHiIII", magic, *version, 0, 0, snaplen, 1)


def _record(incl: int, orig: int, data: bytes | None = None, frac: int = 0) -> bytes:
    body = b"\x00" * incl if data is None else data
    return struct.pack("<IIII", 1000, frac, incl, orig) + body


@pytest.mark.parametrize(
    ("raw", "error"),
    [
        (b"", "empty file header (0 of 24 bytes)"),
        (_header()[:10], "truncated file header (10 of 24 bytes)"),
        (struct.pack("<I", 0x0A0D0D0A) + b"\x00" * 20, "a pcapng file"),
        (struct.pack("<I", 0xDEADBEEF) + b"\x00" * 20, "not a pcap file (magic 0xdeadbeef)"),
        (_header(version=(2, 3)), "unsupported pcap version 2.3"),
        (_header() + _record(60, 60)[:10], "record 1 header cut short (10 of 16 bytes)"),
        (_header() + _record(60, 60, b"\x00" * 20), "record 1 frame cut short (20 of 60 bytes)"),
        (_header() + _record(60, 50), "record 1 claims 60 bytes of 50"),
        (_header(snaplen=40) + _record(60, 60), "record 1 claims 60 bytes of 60 (snap length 40)"),
        (_header() + _record(10, 10, frac=1_000_000), "invalid timestamp fraction"),
        (
            _header(snaplen=0) + _record(pcap.MAX_SNAPLEN + 1, pcap.MAX_SNAPLEN + 1, b""),
            f"record 1 claims {pcap.MAX_SNAPLEN + 1} bytes",
        ),
    ],
)
def test_every_structural_damage_is_refused(tmp_path: Path, raw: bytes, error: str) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes(raw)
    contents = pcap.read(path)
    assert contents.error is not None
    assert error in contents.error


def test_records_before_the_damage_are_kept(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes(_header() + _record(10, 10) + _record(10, 30) + _record(60, 60)[:20])
    contents = pcap.read(path)
    assert [r.index for r in contents.records] == [1, 2]
    assert contents.records[1].truncated
    assert "record 3" in (contents.error or "")


def test_every_byte_order_and_resolution_is_read(tmp_path: Path) -> None:
    for magic, order, units in (
        (0xA1B2C3D4, "<", 1e6),
        (0xA1B2C3D4, ">", 1e6),
        (0xA1B23C4D, "<", 1e9),
        (0xA1B23C4D, ">", 1e9),
    ):
        path = tmp_path / "x.pcap"
        header = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, 0x10000001)
        record = struct.pack(order + "IIII", 7, int(units // 2), 3, 3) + b"abc"
        path.write_bytes(header + record)
        contents = pcap.read(path)
        assert contents.error is None
        assert contents.link_type == 1  # FCS flag bits removed
        assert contents.nanosecond is (units == 1e9)
        assert contents.records[0].timestamp == pytest.approx(7.5)
        assert contents.records[0].data == b"abc"


def test_an_unreadable_file_is_reported_not_raised(tmp_path: Path) -> None:
    contents = pcap.read(tmp_path / "missing.pcap")
    assert "cannot be read" in (contents.error or "")


def test_written_records_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    pcap.write(path, [(1.9999999, b"a" * 10), (2.5, b"b" * 300)], snaplen=128)
    contents = pcap.read(path)
    assert contents.error is None
    assert [r.timestamp for r in contents.records] == [2.0, 2.5]
    assert len(contents.records[1].data) == 128
    assert contents.records[1].original_length == 300


# --------------------------------------------------------------------------- from_pcap


def test_an_intact_file_with_every_beacon_is_complete(tmp_path: Path) -> None:
    frames = [*_beacon("start", START, 10.0), _udp(), _udp(), *_beacon("end", END, 11.0)]
    path = _write(tmp_path / "x.pcap", frames, snaplen=128)
    report, packets = CaptureReport.from_pcap(
        path, required_bytes=96, expected_beacons=[_expected("start", START), _expected("end", END)]
    )
    assert report.source == "pcap_file"
    assert report.window_complete is True, report
    assert report.kernel_drops is None
    assert report.link_type == 1
    assert report.snaplen == 128
    assert report.snaplen_sufficient is True
    assert report.packets_observed == 6
    assert report.packets_stored == 2
    assert [bytes(p) for p in packets] == [_udp(), _udp()]  # beacons never in the packets
    assert packets[0].time == pytest.approx(1000.02)
    start = report.beacons_seen[0]
    assert (start.label, start.token, start.index) == ("start", START, 0)
    assert start.clock is not None
    assert start.clock.bracketed
    assert start.clock.boot_id == BOOT
    assert start.clock.boottime_before == pytest.approx(10.0)
    assert start.clock.boottime_after == pytest.approx(10.000001)


def test_a_missing_closing_beacon_makes_the_window_incomplete(tmp_path: Path) -> None:
    path = _write(tmp_path / "x.pcap", [*_beacon("start", START, 10.0), _udp()])
    report, _ = CaptureReport.from_pcap(
        path, expected_beacons=[_expected("start", START), _expected("end", END)]
    )
    assert report.beacons_missing == ["end"]
    assert report.window_complete is False


def test_without_expected_beacons_nothing_shows_the_window_is_covered(tmp_path: Path) -> None:
    report, _ = CaptureReport.from_pcap(_write(tmp_path / "x.pcap", [_udp()]))
    assert report.instrument_healthy
    assert report.window_complete is None


def test_a_truncated_file_is_never_complete(tmp_path: Path) -> None:
    path = _write(tmp_path / "x.pcap", [*_beacon("start", START, 10.0), _udp(), _udp()])
    path.write_bytes(path.read_bytes()[:-7])  # the machine stopped mid-record
    report, packets = CaptureReport.from_pcap(path, expected_beacons=[_expected("start", START)])
    assert report.artifact_complete is False
    assert not report.instrument_healthy
    assert report.window_complete is False
    assert "frame cut short" in report.errors[0]
    assert len(packets) == 1  # what was read before the damage still counts


def test_a_snap_length_below_the_required_bytes_is_incomplete(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "x.pcap", [*_beacon("start", START, 10.0), _udp(b"y" * 200)], snaplen=128
    )
    report, _ = CaptureReport.from_pcap(
        path, required_bytes=256, expected_beacons=[_expected("start", START)]
    )
    assert report.packets_truncated == 1
    assert report.snaplen_sufficient is False
    assert report.window_complete is False


def test_a_link_type_scapy_cannot_decode_is_an_error(tmp_path: Path) -> None:
    path = _write(tmp_path / "x.pcap", [b"abc"], link_type=147)  # LINKTYPE_USER0
    report, packets = CaptureReport.from_pcap(path)
    assert packets == []
    assert "link type 147 cannot be decoded" in report.errors[0]
    assert report.window_complete is False


def test_a_raw_ip_file_is_decoded_without_beacons(tmp_path: Path) -> None:
    raw = bytes(IP(dst="10.0.1.1") / UDP(dport=9999))
    report, packets = CaptureReport.from_pcap(_write(tmp_path / "x.pcap", [raw], link_type=101))
    assert report.link_type == 101
    assert packets[0][UDP].dport == 9999


def test_a_record_scapy_fails_on_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nse.models import _pcap_report

    def broken(link_type: int | None) -> Any:
        def decode(data: bytes) -> Any:
            raise ValueError("bad")

        return decode

    monkeypatch.setattr(_pcap_report, "_decoder", broken)
    report, packets = CaptureReport.from_pcap(_write(tmp_path / "x.pcap", [_udp()]))
    assert packets == []
    assert "record 1 cannot be decoded" in report.errors[0]


def test_follow_ups_complete_only_their_own_beacon(tmp_path: Path) -> None:
    before = beacon_format.clocked_frame("s", START, BOOT, 1, 2)
    stray = beacon_format.clocked_frame("", END, BOOT, 3, 4, follow_up=True)  # no such beacon
    other_boot = beacon_format.clocked_frame(
        "", START, "00000000-0000-4000-8000-000000000000", 3, 4, follow_up=True
    )
    v1 = beacon_format.frame("old", "c" * 32)
    path = _write(tmp_path / "x.pcap", [before, stray, other_boot, v1])
    report, packets = CaptureReport.from_pcap(path)
    assert packets == []
    first, old = report.beacons_seen
    assert first.clock is not None
    assert not first.clock.bracketed
    assert old.clock is None


def test_an_empty_intact_file_takes_its_time_from_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path / "x.pcap", [])
    report, _ = CaptureReport.from_pcap(path, expected_beacons=[_expected("start", START)])
    assert report.started_at == pytest.approx(path.stat().st_mtime)
    assert report.window_complete is False
    missing, _ = CaptureReport.from_pcap(tmp_path / "none.pcap")
    assert missing.started_at is None
    assert missing.start_requested_at == 0.0


def test_correlate_accepts_an_absence_only_from_a_complete_file(tmp_path: Path) -> None:
    from nse.models.stream import StreamAttempt, StreamLog

    stream = StimulusStream(stimuli.udp("10.0.1.1", 9999), period=0.1)
    stimulus = stream.stimulus
    prefix = "0123456789abcdef"

    def attempt(seq: int) -> StreamAttempt:
        probe = f"{prefix}{seq:08x}"
        return StreamAttempt(
            seq=seq,
            started_monotonic=0.1 * seq,
            result=stimulus._from_report(probe, {"outcome": "sent", "stage": None}, None),
        )

    log = StreamLog(
        stream_id=prefix,
        period=0.1,
        attempts=(attempt(1), attempt(2)),
        ended="stopped",
        complete=True,
    )
    seen = _udp(probe_packets.marker(f"{prefix}{1:08x}"))
    expected = [_expected("start", START), _expected("end", END)]
    frames = [*_beacon("start", START, 10.0), seen, *_beacon("end", END, 11.0)]
    report, packets = CaptureReport.from_pcap(
        _write(tmp_path / "a.pcap", frames), expected_beacons=expected
    )
    joined = correlate(log, packets, capture=report)
    assert joined.conclusive, joined.describe()
    assert [f.status for f in joined.fates] == ["on_wire", "sent_not_seen"]

    cut, cut_packets = CaptureReport.from_pcap(
        _write(tmp_path / "b.pcap", frames[:-2]), expected_beacons=expected
    )
    blind = correlate(log, cut_packets, capture=cut)
    assert not blind.conclusive
    assert blind.fates[1].on_wire is UNKNOWN  # never "not sent"


# --------------------------------------------------------------------------- bounded memory


def test_keep_holds_only_what_it_accepts_and_the_report_counts_every_record(
    tmp_path: Path,
) -> None:
    frames = [
        *_beacon("start", START, 1.0),
        _udp(b"drop"),
        _udp(b"keep-1"),
        _udp(b"drop"),
        _udp(b"keep-2"),
        *_beacon("end", END, 2.0),
    ]
    path = _write(tmp_path / "x.pcap", frames)
    expected = [_expected("start", START), _expected("end", END)]
    everything, all_packets = CaptureReport.from_pcap(path, expected_beacons=expected)
    report, packets = CaptureReport.from_pcap(
        path, expected_beacons=expected, keep=lambda p: b"keep" in bytes(p[Raw])
    )
    assert [bytes(p[Raw]) for p in packets] == [b"keep-1", b"keep-2"]
    assert [p.time for p in packets] == pytest.approx([1000.03, 1000.05])
    assert len(all_packets) == 4
    assert (everything.keep_filter, report.keep_filter) == (None, "caller")
    assert report.packets_stored == 2
    assert report.bytes_stored == len(frames[3]) + len(frames[5])
    same = {
        "packets_observed",
        "bytes_observed",
        "packets_written",
        "bytes_written",
        "started_at",
        "stopped_at",
        "beacons_seen",
        "errors",
        "window_complete",
    }
    assert {k: getattr(report, k) for k in same} == {k: getattr(everything, k) for k in same}
    assert report.window_complete is True


def test_keep_hides_no_damage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A record that cannot be decoded, or a cut file, is an error even if nothing is kept."""
    path = tmp_path / "x.pcap"
    _write(path, [_udp(b"a"), _udp(b"bad")])
    path.write_bytes(path.read_bytes() + _record(60, 60)[:20])
    report, packets = CaptureReport.from_pcap(path, keep=lambda p: False)
    assert packets == []
    assert report.packets_observed == 2
    assert "record 3 frame cut short" in report.errors[0]
    assert report.window_complete is False

    from nse.models import _pcap_report

    real = _pcap_report._decoder

    def picky(link_type: int | None) -> Any:
        decode = real(link_type)

        def checked(data: bytes) -> Any:
            if b"bad" in data:
                raise ValueError("bad")
            return decode(data)

        return checked

    monkeypatch.setattr(_pcap_report, "_decoder", picky)
    report, packets = CaptureReport.from_pcap(path, keep=lambda p: False)
    assert any("record 2 cannot be decoded" in e for e in report.errors)


def test_the_scan_reads_one_record_at_a_time(tmp_path: Path) -> None:
    path = _write(tmp_path / "x.pcap", [_udp(b"1"), _udp(b"2")])
    with pcap.PcapScan(path) as scan:
        assert scan.contents.link_type == 1
        records = iter(scan)
        assert next(records).index == 1
        assert scan.contents.records == []  # nothing is held
        assert next(records).index == 2
        assert list(records) == []
    assert scan.contents.error is None
    missing = pcap.PcapScan(tmp_path / "none.pcap")
    assert list(missing) == []
    assert "cannot be read" in (missing.contents.error or "")
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(_header(version=(2, 3)))
    assert list(pcap.PcapScan(bad)) == []


def _peak(path: Path, keep: Any) -> int:
    import tracemalloc

    tracemalloc.start()
    try:
        CaptureReport.from_pcap(path, keep=keep)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_reading_a_large_file_with_keep_takes_little_memory(tmp_path: Path) -> None:
    """The peak grows with the packets kept, not with the file.

    A fixed cost (interpreter caches, Scapy's first decodes) varies between
    Python versions, so what is measured is how the peak grows from a small
    file to one ten times larger.
    """
    frame = _udp(b"x" * 1400)
    small, large = tmp_path / "small.pcap", tmp_path / "large.pcap"
    pcap.write(small, [(1000.0 + i * 1e-4, frame) for i in range(300)])
    pcap.write(large, [(1000.0 + i * 1e-4, frame) for i in range(3000)])
    growth = large.stat().st_size - small.stat().st_size
    assert growth > 3_500_000
    CaptureReport.from_pcap(small, keep=lambda p: False)  # warm up
    dropped = _peak(large, lambda p: False) - _peak(small, lambda p: False)
    assert dropped < growth / 10, f"the peak grew {dropped} bytes for {growth} more bytes of file"
    # The control: keeping every packet does grow with the file.
    kept = _peak(large, None) - _peak(small, None)
    assert kept > growth
    report, packets = CaptureReport.from_pcap(large, keep=lambda p: False)
    assert packets == []
    assert report.packets_observed == 3000
    assert report.bytes_observed == 3000 * len(frame)


# --------------------------------------------------------------------------- between


def _between(tmp_path: Path, records: list[tuple[float, bytes]]) -> tuple[CaptureReport, list[Any]]:
    path = tmp_path / "x.pcap"
    pcap.write(path, records)
    return CaptureReport.from_pcap(path)


def _at(time: float, frames: list[bytes]) -> list[tuple[float, bytes]]:
    return [(time, frame) for frame in frames]


def test_between_holds_the_packets_read_between_two_beacons(tmp_path: Path) -> None:
    p1, p2 = _udp(b"p1"), _udp(b"p2")
    report, packets = _between(
        tmp_path,
        [
            *_at(1.0, _beacon("a", START, 1.0)),
            (2.0, p1),
            *_at(3.0, _beacon("b", END, 3.0)),
            (4.0, p2),
        ],
    )
    assert [packet.nse_index for packet in packets] == [2, 5]
    inside = report.between(packets, START, report.beacons_seen[1].token)
    assert inside is not None
    assert [bytes(packet) for packet in inside] == [p1]
    assert report.between(packets, _expected("a", START), _expected("b", END)) == inside


def test_between_is_none_without_both_beacons_in_order(tmp_path: Path) -> None:
    report, packets = _between(tmp_path, [*_at(1.0, _beacon("a", START, 1.0)), (2.0, _udp())])
    assert report.between(packets, START, END) is None  # END never seen: not []
    report, packets = _between(
        tmp_path,
        [*_at(1.0, _beacon("a", START, 1.0)), (2.0, _udp()), *_at(3.0, _beacon("b", END, 3.0))],
    )
    assert report.between(packets, END, START) is None
    assert report.between(packets, START, START) is None


def test_between_is_none_for_a_beacon_seen_twice(tmp_path: Path) -> None:
    report, packets = _between(
        tmp_path,
        [
            *_at(1.0, _beacon("a", START, 1.0)),
            (2.0, _udp()),
            *_at(3.0, _beacon("b", END, 3.0)),
            *_at(4.0, _beacon("a", START, 4.0)),
        ],
    )
    assert report.between(packets, START, END) is None


def test_between_orders_by_frame_not_by_timestamp(tmp_path: Path) -> None:
    before, after = _udp(b"before"), _udp(b"after")
    report, packets = _between(
        tmp_path,
        [
            (1.0, before),
            *_at(1.0, _beacon("a", START, 1.0)),
            (1.0, after),
            *_at(1.0, _beacon("b", END, 1.0)),
        ],
    )
    inside = report.between(packets, START, END)
    assert inside is not None
    assert [bytes(packet) for packet in inside] == [after]


def test_between_refuses_a_packet_it_cannot_place(tmp_path: Path) -> None:
    report, _ = _between(
        tmp_path, [*_at(1.0, _beacon("a", START, 1.0)), *_at(3.0, _beacon("b", END, 3.0))]
    )
    with pytest.raises(ValueError, match="nse_index"):
        report.between([Ether()], START, END)


def test_a_sighting_carries_the_source_mac_of_its_frame(tmp_path: Path) -> None:
    mac = bytes.fromhex("525400123456")
    frame = beacon_format.clocked_frame("a", START, BOOT, 1, 2, source_mac=mac)
    report, _ = _between(tmp_path, [(1.0, frame)])
    assert report.beacons_seen[0].mac == "52:54:00:12:34:56"


def test_a_record_claiming_gigabytes_is_an_error_not_an_allocation(tmp_path: Path) -> None:
    from nse.formats import pcap

    path = tmp_path / "huge.pcap"
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 0, 1)  # snap length 0
    path.write_bytes(header + struct.pack("<IIII", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF))
    scan = pcap.PcapScan(path)
    assert list(scan) == []
    assert "claims 4294967295 bytes" in str(scan.contents.error)


def _expect(*tokens: str) -> list[Beacon]:
    return [
        Beacon(label="w", token=t, iface="e", netns=None, sent_at=0, sent_monotonic=0)
        for t in tokens
    ]


def test_cut_frames_need_the_bytes_the_caller_requires(tmp_path: Path) -> None:
    path = tmp_path / "cut.pcap"
    marks = [(1.0, beacon_format.frame("w", "a" * 32)), (3.0, beacon_format.frame("w", "b" * 32))]
    pcap.write(path, [marks[0], (2.0, bytes(300)), marks[1]])
    data = bytearray(path.read_bytes())
    data[16:20] = (128).to_bytes(4, "little")  # the snap length
    start = 24 + 16 + len(marks[0][1])
    data[start + 8 : start + 12] = (128).to_bytes(4, "little")
    del data[start + 16 + 128 : start + 16 + 300]
    path.write_bytes(data)
    beacons = _expect("a" * 32, "b" * 32)
    unsaid, _ = CaptureReport.from_pcap(path, expected_beacons=beacons)
    assert unsaid.packets_truncated == 1
    assert unsaid.window_complete is None
    said, _ = CaptureReport.from_pcap(path, expected_beacons=beacons, required_bytes=64)
    assert said.window_complete is True


def test_repeated_mislabelled_and_stray_beacon_frames_are_unexpected(tmp_path: Path) -> None:
    boot = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b"
    good = beacon_format.frame("w", "a" * 32)
    stray = beacon_format.clocked_frame("", "c" * 32, boot, 1, 1, follow_up=True)
    path = tmp_path / "b.pcap"
    for extra, unexpected in ((None, 0), (good, 1), (stray, 1)):
        path.unlink(missing_ok=True)
        pcap.write(path, [(1.0, good), *([] if extra is None else [(2.0, extra)])])
        report, _ = CaptureReport.from_pcap(path, expected_beacons=_expect("a" * 32))
        assert report.beacons_unexpected == unexpected
    path.unlink()
    pcap.write(path, [(1.0, beacon_format.frame("x", "a" * 32))])
    report, _ = CaptureReport.from_pcap(path, expected_beacons=_expect("a" * 32))
    assert report.beacons_unexpected == 1


def test_undecodable_records_are_counted_not_listed_one_by_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nse.models import _pcap_report

    def refuse(data: bytes) -> Any:
        raise ValueError("no")

    path = tmp_path / "many.pcap"
    pcap.write(path, [(float(n), bytes(60)) for n in range(1, 41)])
    monkeypatch.setattr(_pcap_report, "_decoder", lambda link_type: refuse)
    report, _ = CaptureReport.from_pcap(path)
    assert len(report.errors) == 11
    assert "30 more record(s)" in report.errors[-1]


def test_between_is_none_when_the_list_is_only_a_sample(tmp_path: Path) -> None:
    path = tmp_path / "s.pcap"
    frames = [(1.0, beacon_format.frame("w", "a" * 32)), (2.0, bytes(60))]
    pcap.write(path, [*frames, (3.0, beacon_format.frame("w", "b" * 32))])
    report, packets = CaptureReport.from_pcap(path, expected_beacons=_expect("a" * 32, "b" * 32))
    assert report.between(packets, "a" * 32, "b" * 32) == packets
    sample = report.model_copy(
        update={"output_mode": "file", "limits_reached": ["max_stored_packets"]}
    )
    assert sample.between([], "a" * 32, "b" * 32) is None


def test_a_frame_cut_below_what_the_header_promises_is_not_enough(tmp_path: Path) -> None:
    """The file says it keeps 128 bytes of a frame, and holds 40 of one that had more."""
    path = _write(
        tmp_path / "x.pcap", [*_beacon("start", START, 10.0), _udp(b"y" * 50)], snaplen=128
    )
    data = path.read_bytes()
    at = data.rindex(_udp(b"y" * 50))
    stored = struct.pack("<I", 40)
    path.write_bytes(data[: at - 8] + stored + data[at - 4 : at + 40])
    report, _ = CaptureReport.from_pcap(
        path, required_bytes=64, expected_beacons=[_expected("start", START)]
    )
    assert (report.packets_truncated, report.packets_short) == (1, 1)
    assert report.snaplen_sufficient is False
    assert report.window_complete is False


def test_a_keep_of_nses_own_spares_the_dissection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What it refuses never becomes a Scapy packet, which is slow and takes memory."""
    from nse.models import _pcap_report

    decoded = []
    decoder = _pcap_report._decoder

    def counting(link_type: int | None) -> Any:
        decode = decoder(link_type)
        assert decode is not None
        return lambda data: decoded.append(data) or decode(data)

    monkeypatch.setattr(_pcap_report, "_decoder", counting)
    path = tmp_path / "x.pcap"
    mine = bytes(Ether() / IP(dst="10.9.9.9") / UDP(dport=9))
    pcap.write(path, [(1.0, _udp(b"x")), (2.0, mine), (3.0, _udp(b"y"))])
    keep = StimulusStream(stimuli.udp("10.9.9.9", 9), period=1).keep_filter()
    report, packets = CaptureReport.from_pcap(path, keep=keep)
    assert decoded == [mine]
    assert [(bytes(p), float(p.time), p.nse_index) for p in packets] == [(mine, 2.0, 1)]
    assert report.packets_observed == 3
