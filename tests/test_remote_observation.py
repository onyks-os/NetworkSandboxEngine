"""Observing outside the sandbox: portable streams and beacons, and the clock map.

No privileges: the stream agent runs as a plain subprocess, the beacon agent
sends through a fake socket, and logs and sightings are built by hand so that
every broken instrument (a reboot, a suspend, a single beacon, an attempt
across a phase edge) is reached on purpose and comes out inconclusive.
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any, ClassVar

import pytest
from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

from nse import (
    BeaconSighting,
    ClockMap,
    Fate,
    SenderClock,
    StimulusStream,
    StreamLog,
    _agents,
    correlate,
    stimuli,
)
from nse._agents import beacon as agent
from nse._agents import stimulus as stream_agent
from nse.agents import write_agents
from nse.core import beacons, probe_packets
from nse.formats import beacon as beacon_format

BOOT = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b"
OTHER_BOOT = "00000000-0000-4000-8000-000000000000"
TOKEN = "ab" * 16
DEST, PORT = "10.0.1.1", 9999
STREAM = StimulusStream(stimuli.udp(DEST, PORT), period=0.1)
PREFIX = "0123456789abcdef"


# --------------------------------------------------------------------------- beacon frames


def test_a_clocked_beacon_and_its_follow_up_round_trip() -> None:
    raw = beacon_format.clocked_frame("phase", TOKEN, BOOT, 1_500_000_000, 2_500_000_000)
    decoded = beacon_format.decode(raw)
    assert decoded == beacon_format.BeaconFrame(
        token=TOKEN,
        label="phase",
        follow_up=False,
        boot_id=BOOT,
        monotonic=1.5,
        boottime=2.5,
        mac="00:00:00:00:00:00",
    )
    assert beacon_format.parse(raw) == (TOKEN, "phase")
    follow = beacon_format.clocked_frame("ignored", TOKEN, BOOT, 3, 4, follow_up=True)
    assert beacon_format.decode(follow) is not None
    assert beacon_format.decode(follow).follow_up  # type: ignore[union-attr]
    assert beacon_format.decode(follow).label == ""  # type: ignore[union-attr]
    assert beacon_format.parse(follow) is None  # a follow-up is not a beacon of its own


def _corrupt(raw: bytes, at: int, value: int) -> bytes:
    data = bytearray(raw)
    data[at] = value
    return bytes(data)


def test_frames_that_are_not_beacons_are_not_decoded() -> None:
    clocked = beacon_format.clocked_frame("p", TOKEN, BOOT, 1, 2)
    version_at = beacon_format.HEADER + len(beacon_format.MAGIC)
    v1 = beacon_format.frame("label", TOKEN)
    assert beacon_format.decode(_corrupt(clocked, 12, 0x08)) is None  # EtherType
    assert beacon_format.decode(clocked[: beacon_format.HEADER + 10]) is None  # magic only
    assert beacon_format.decode(_corrupt(clocked, version_at, 9)) is None  # unknown version
    assert beacon_format.decode(_corrupt(clocked, version_at + 1, 7)) is None  # unknown kind
    assert beacon_format.decode(clocked[: version_at + 20]) is None  # cut fixed part
    assert beacon_format.decode(_corrupt(clocked, version_at + 2, 60)) is None  # cut label
    assert beacon_format.decode(v1[: version_at + 5]) is None  # cut version 1
    assert beacon_format.decode(_corrupt(v1, version_at + 1, 60)) is None


def test_the_core_module_still_offers_the_frame_format() -> None:
    assert beacons.frame is beacon_format.frame
    assert beacons.parse is beacon_format.parse
    assert beacons.ETHERTYPE == 0x88B5


# --------------------------------------------------------------------------- the beacon agent


def test_the_agent_builds_exactly_the_frames_nse_decodes() -> None:
    mac = bytes.fromhex("020000000001")
    for follow_up in (False, True):
        mine = agent.clocked_frame("lbl", TOKEN, BOOT, 11, 22, follow_up, mac)
        assert mine == beacon_format.clocked_frame(
            "lbl", TOKEN, BOOT, 11, 22, follow_up=follow_up, source_mac=mac
        )
    with pytest.raises(ValueError, match="64 bytes"):
        agent.clocked_frame("x" * 65, TOKEN, BOOT, 1, 2, False, mac)
    with pytest.raises(ValueError, match="32 hex"):
        agent.clocked_frame("x", "ab", BOOT, 1, 2, False, mac)


class _FakeSocket:
    sent: ClassVar[list[bytes]] = []

    def __init__(self, *args: Any) -> None:
        type(self).sent = []

    def __enter__(self) -> _FakeSocket:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def bind(self, address: Any) -> None:
        self.address = address

    def getsockname(self) -> tuple[Any, ...]:
        return ("eth0", 0, 0, 1, bytes.fromhex("020000000002"))

    def send(self, data: bytes) -> int:
        type(self).sent.append(data)
        return len(data)


def test_the_agent_sends_a_beacon_then_its_follow_up(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(agent.socket, "socket", _FakeSocket)
    monkeypatch.setattr(agent, "boot_id", lambda: BOOT)
    code = agent.main(["x", json.dumps({"iface": "eth0", "label": "go", "token": TOKEN})])
    assert code == 0
    first, second = (beacon_format.decode(frame) for frame in _FakeSocket.sent)
    assert first is not None
    assert second is not None
    assert (first.label, first.follow_up, second.follow_up) == ("go", False, True)
    assert first.boot_id == second.boot_id == BOOT
    assert first.boottime is not None
    assert second.boottime is not None
    assert first.boottime <= second.boottime
    beacon = beacons.agent_report(capsys.readouterr().out)
    assert beacon.token == TOKEN
    assert beacon.iface == "eth0"
    assert beacon.mac == first.mac == "02:00:00:00:00:02"
    assert beacon.clock is not None
    assert beacon.clock.bracketed
    assert beacon.clock.boottime_before == pytest.approx(first.boottime, abs=1e-6)


def test_a_plan_without_a_token_gets_one_from_the_agent(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(agent.socket, "socket", _FakeSocket)
    monkeypatch.setattr(agent, "boot_id", lambda: BOOT)
    assert agent.main(["x", json.dumps({"iface": "eth0", "label": "go"})]) == 0
    beacon = beacons.agent_report(capsys.readouterr().out)
    assert re.fullmatch("[0-9a-f]{32}", beacon.token)
    assert beacon_format.parse(_FakeSocket.sent[0]) == (beacon.token, "go")


@pytest.mark.parametrize(
    "plan",
    [
        "{not json",
        json.dumps({"iface": "eth0"}),
        json.dumps({"iface": "eth0", "label": "go", "colour": "red"}),
        json.dumps(["eth0", "go"]),
    ],
)
def test_an_agent_that_cannot_send_says_so(capsys: pytest.CaptureFixture[str], plan: str) -> None:
    assert agent.main(["x", plan]) == 1
    assert json.loads(capsys.readouterr().out)["event"] == "error"
    assert agent.main(["x", plan]) == 1
    with pytest.raises(ValueError, match="could not send"):
        beacons.agent_report(capsys.readouterr().out.encode())


def test_a_report_from_an_agent_older_than_the_mac_still_reads() -> None:
    report = {
        "event": "beacon",
        "iface": "eth0",
        "label": "go",
        "token": TOKEN,
        "boot_id": BOOT,
        "sent_at": 1.0,
        "monotonic_before": 2.0,
        "boottime_before": 3.0,
        "monotonic_after": 2.1,
        "boottime_after": 3.1,
    }
    assert beacons.agent_report(json.dumps(report)).mac is None


def test_the_agent_reads_this_machines_boot_id() -> None:
    assert agent.boot_id() == Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def test_the_stream_agent_reports_no_clock_it_cannot_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert stream_agent._boot_id() == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    monkeypatch.delattr(stream_agent.time, "CLOCK_BOOTTIME")
    assert stream_agent._boottime() is None

    def unreadable(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("no /proc")

    monkeypatch.setattr("builtins.open", unreadable)
    assert stream_agent._boot_id() is None


def test_agent_command_and_report() -> None:
    argv, token = beacons.agent_command("eth0", "phase", python="/usr/bin/python3")
    assert argv[:4] == ["/usr/bin/python3", "-I", "-S", "-c"]
    assert json.loads(argv[-1]) == {"iface": "eth0", "label": "phase", "token": token}
    assert len(token) == 32
    with pytest.raises(ValueError, match="64 bytes"):
        beacons.agent_command("eth0", "x" * 65)
    plan, other = beacons.agent_plan("eth0", "phase")
    assert json.loads(plan) == {"iface": "eth0", "label": "phase", "token": other}
    assert other != token
    for output, message in (
        ("", "printed nothing"),
        ('{"event": "attempt"}\n', "not a beacon agent report"),
        ('{"event": "beacon"}\n', "unreadable"),
        ("garbage\n", "unreadable"),
    ):
        with pytest.raises(ValueError, match=message):
            beacons.agent_report(output)


# --------------------------------------------------------------------------- the clock map


def _sighting(
    seen_at: float,
    boottime: float,
    *,
    fork: float = 0.001,
    boot: str = BOOT,
    label: str = "b",
    bracketed: bool = True,
) -> BeaconSighting:
    return BeaconSighting(
        label=label,
        token=secrets.token_hex(16),  # every beacon draws its own
        seen_at=seen_at,
        index=0,
        clock=SenderClock(
            boot_id=boot,
            monotonic_before=boottime,
            boottime_before=boottime,
            monotonic_after=boottime + fork if bracketed else None,
            boottime_after=boottime + fork if bracketed else None,
        ),
    )


def test_two_beacons_map_their_boot_with_an_honest_uncertainty() -> None:
    # Offsets 1000.0 and 1000.002: the spread and the widest fork both count.
    clock = ClockMap.from_beacons(
        [_sighting(1010.0005, 10.0), _sighting(1020.0025, 20.0, fork=0.001)]
    )
    assert clock.problems == ()
    (boot,) = clock.boots
    assert boot.beacons == 2
    assert boot.offset == pytest.approx(1000.001)
    assert boot.uncertainty == pytest.approx(0.003)
    mapped = clock.to_capture(BOOT, 15.0)
    assert mapped is not None
    assert mapped.time == pytest.approx(1015.001)
    assert mapped.uncertainty == pytest.approx(0.003)
    assert clock.to_capture(BOOT, 9.0) is None  # before the first beacon: never extrapolated
    assert clock.to_capture(BOOT, 21.0) is None
    assert clock.to_capture(OTHER_BOOT, 15.0) is None
    assert clock.to_capture(BOOT, None) is None


def test_a_single_beacon_maps_only_its_own_instant() -> None:
    clock = ClockMap.from_beacons([_sighting(1010.0, 10.0)])
    assert "a single beacon" in clock.problems[0]
    assert clock.to_capture(BOOT, 10.0005) is not None
    assert clock.to_capture(BOOT, 10.5) is None


def test_beacons_of_another_boot_never_map_this_one() -> None:
    clock = ClockMap.from_beacons(
        [_sighting(1010.0, 10.0), _sighting(1020.0, 20.0), _sighting(2000.0, 1.0, boot=OTHER_BOOT)]
    )
    assert {b.boot_id: b.beacons for b in clock.boots} == {BOOT: 2, OTHER_BOOT: 1}
    assert clock.to_capture(OTHER_BOOT, 15.0) is None


def test_a_beacon_sent_again_maps_nothing() -> None:
    """A copy with other clocks would move the map; which one is real cannot be told."""
    first, last = _sighting(1010.0, 10.0), _sighting(1020.0, 20.0)
    copy = last.model_copy(update={"seen_at": 1500.0})
    assert ClockMap.from_beacons([first, last]).to_capture(BOOT, 15.0) is not None
    for replayed in ([first, last, copy], [first, copy, last]):
        clock = ClockMap.from_beacons(replayed)
        assert f"{last.token[:8]} was seen 2 times" in clock.problems[0]
        assert clock.boots[0].beacons == 1
        assert clock.to_capture(BOOT, 15.0) is None


def test_a_report_of_a_beacon_that_was_not_asked_for_is_refused() -> None:
    report = {"event": "beacon", "iface": "eth0", "label": "go", "token": TOKEN, "boot_id": BOOT}
    report |= {"sent_at": 1.0}
    report |= dict.fromkeys(("monotonic_before", "monotonic_after"), 2.0)
    report |= dict.fromkeys(("boottime_before", "boottime_after"), 3.0)
    output = json.dumps(report)
    assert beacons.agent_report(output, token=TOKEN).token == TOKEN
    with pytest.raises(ValueError, match="not asked for"):
        beacons.agent_report(output, token="f" * 32)


def test_beacons_that_cannot_be_used_are_listed() -> None:
    plain = BeaconSighting(label="v1", token=TOKEN, seen_at=1.0, index=0)
    backwards = _sighting(1.0, 10.0, fork=-1.0, label="back")
    clock = ClockMap.from_beacons(
        [plain, _sighting(1.0, 10.0, bracketed=False, label="half"), backwards]
    )
    assert clock.boots == ()
    text = " | ".join(clock.problems)
    assert "'v1' carries no clock" in text
    assert "'half': its follow-up was not seen" in text
    assert "'back': its clock ran backwards" in text


# --------------------------------------------------------------------------- stream logs


def _line(**event: Any) -> bytes:
    return (json.dumps(event) + "\n").encode()


def _attempt_line(seq: int, mono: float, boot: float | None) -> bytes:
    return _line(
        event="attempt",
        seq=seq,
        probe_id=f"{PREFIX}{seq:08x}",
        started_monotonic=mono,
        started_boottime=boot,
        outcome="sent",
        stage=None,
    )


def _run(boot_id: str = BOOT, attempts: int = 3, end: bool = True, base: float = 100.0) -> bytes:
    out = _line(event="started", monotonic=base, boottime=base + 50, boot_id=boot_id)
    for seq in range(1, attempts + 1):
        out += _attempt_line(seq, base + 0.1 * seq, base + 50 + 0.1 * seq)
    if end:
        out += _line(event="end", attempts=attempts, reason="stopped")
    return out


def _parse(output: bytes, final: bool = True) -> StreamLog:
    return StreamLog.parse(output, PREFIX, final=final, stream=STREAM)


def test_a_stream_run_elsewhere_is_parsed_with_its_clocks() -> None:
    log = _parse(_run())
    assert log.complete, log.problems
    assert log.boot_id == BOOT
    assert log.started_boottime == 150.0
    assert [a.started_boottime for a in log.attempts] == pytest.approx([150.1, 150.2, 150.3])
    assert log.period == STREAM.period


def test_a_reboot_in_the_middle_of_the_stream_is_never_complete() -> None:
    log = _parse(_run(BOOT, end=False) + _run(OTHER_BOOT))
    assert not log.complete
    text = " | ".join(log.problems)
    assert "spans 2 boots" in text
    assert "rebooted" in text
    assert "appear more than once" in text


def test_two_runs_on_one_boot_are_not_one_stream() -> None:
    log = _parse(_run() + _run())
    assert not log.complete
    assert any("2 runs of the stream" in p for p in log.problems)


def test_a_log_cut_because_the_machine_stopped_is_incomplete() -> None:
    output = _run(end=False) + b'{"event": "attempt", "se'
    assert _parse(output, final=False).problems == ()
    log = _parse(output)
    assert not log.complete
    assert "the stream's last line was cut off" in log.problems
    assert any("shut down or rebooted" in p for p in log.problems)


def test_command_runs_the_agent_anywhere_and_parse_reads_it() -> None:
    stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.01, count=3)
    argv, stream_id = stream.command(python=sys.executable)
    assert argv[0] == sys.executable
    assert len(stream_id) == 16
    output = subprocess.run(argv, capture_output=True, check=True, timeout=30).stdout
    log = StreamLog.parse(output, stream_id, final=True, stream=stream)
    assert log.complete, log.problems
    assert log.ended == "count"
    assert log.boot_id == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert all(a.started_boottime is not None for a in log.attempts)
    assert [a.result.probe_id[:16] for a in log.attempts] == [stream_id] * 3


def test_agent_plan_is_the_plan_command_passes() -> None:
    stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.01, count=3)
    plan, stream_id = stream.agent_plan()
    argv, other_id = stream.command()
    assert stream_id != other_id
    mine, theirs = json.loads(plan), json.loads(argv[5])
    assert mine.keys() == theirs.keys()
    assert mine["stream"]["prefix"] == stream_id
    for ids in ("prefix", "template_id"):
        del mine["stream"][ids], theirs["stream"][ids]
    assert mine["stream"] == theirs["stream"]


def test_the_agents_run_from_the_files_write_agents_writes(tmp_path: Path) -> None:
    paths = write_agents(tmp_path)
    assert paths == {
        "stimulus": tmp_path / "stimulus-agent.py",
        "shape": tmp_path / "shape-agent.py",
        "beacon": tmp_path / "beacon-agent.py",
    }
    for name, path in paths.items():
        assert path.read_bytes() == _agents.source(name).encode()
    stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.01, count=2)
    plan, stream_id = stream.agent_plan()
    argv = [sys.executable, "-I", "-S", str(paths["stimulus"]), plan]
    output = subprocess.run(argv, capture_output=True, check=True, timeout=30).stdout
    log = StreamLog.parse(output, stream_id, final=True, stream=stream)
    assert log.complete, log.problems
    assert len(log.attempts) == 2


# --------------------------------------------------------------------------- suspend


def _log(times: list[tuple[float, float | None]], boot_id: str | None = BOOT) -> StreamLog:
    output = _line(event="started", monotonic=99.0, boottime=149.0, boot_id=boot_id)
    for seq, (mono, boot) in enumerate(times, 1):
        output += _attempt_line(seq, mono, boot)
    output += _line(event="end", attempts=len(times), reason="stopped")
    log = _parse(output)
    assert log.complete, log.problems
    return log


def test_a_suspend_is_a_gap_although_the_monotonic_clock_shows_none() -> None:
    # MONOTONIC advances 0.1s between seq 2 and 3, BOOTTIME 30.1s: 30s suspended.
    log = _log([(100.1, 150.1), (100.2, 150.2), (100.3, 180.3), (100.4, 180.4)])
    joined = correlate(log, None)
    (gap,) = joined.gaps
    assert (gap.after_seq, gap.before_seq) == (2, 3)
    assert gap.suspended == pytest.approx(30.0)
    assert gap.seconds == pytest.approx(30.1)
    assert not joined.conclusive
    assert "30.000s suspended" in joined.describe()
    during = joined.between(100.0, 100.5)
    assert during.gaps
    assert not during.conclusive


def test_clock_noise_is_not_a_suspend() -> None:
    log = _log([(100.1, 150.1), (100.2, 150.2000004), (100.3, None)])
    assert correlate(log, None).gaps == ()


# --------------------------------------------------------------------------- capture clock


def _two_beacon_map(boot: str = BOOT) -> ClockMap:
    # Both beacons give offset 1000 (no spread) with a 1 ms fork: uncertainty 0.001.
    return ClockMap.from_beacons(
        [_sighting(1150.0005, 150.0, boot=boot), _sighting(1151.0005, 151.0, boot=boot)]
    )


def _packet(seq: int) -> Any:
    marker = probe_packets.marker(f"{PREFIX}{seq:08x}")
    return IP(dst=DEST) / UDP(sport=40000, dport=PORT) / Raw(marker)


def _stream_log() -> StreamLog:
    return _log([(100.0 + 0.1 * s, 150.0 + 0.1 * s) for s in range(1, 10)])


def test_attempts_are_placed_on_the_capture_clock() -> None:
    joined = correlate(_stream_log(), [_packet(s) for s in range(1, 10)], clock=_two_beacon_map())
    assert joined.clock == "capture"
    assert [f.capture_time for f in joined.fates] == pytest.approx(
        [1150.0 + 0.1 * s for s in range(1, 10)]
    )
    assert joined.fates[0].capture_uncertainty == pytest.approx(0.001)
    assert joined.window_start == pytest.approx(1150.1)
    assert joined.window_end == pytest.approx(1150.9)
    assert not joined.problems[1:]  # only the missing capture report
    phase = joined.between(1150.25, 1150.75)
    assert [f.seq for f in phase.fates] == [3, 4, 5, 6, 7]
    assert phase.gaps == ()


def test_an_attempt_across_the_phase_edge_is_inconclusive() -> None:
    joined = correlate(_stream_log(), None, clock=_two_beacon_map())
    phase = joined.between(1150.3005, 1150.65)  # seq 3 at 1150.3 +- 0.001 crosses the start
    assert 3 not in [f.seq for f in phase.fates]
    assert any("seq 3" in p and "across the edge 1150.300500" in p for p in phase.problems)
    assert not phase.conclusive
    late = joined.between(1150.25, 1150.6995)  # seq 7 at 1150.7 crosses the end
    assert any("seq 7" in p and "across the edge 1150.699500" in p for p in late.problems)


def test_a_phase_the_stream_did_not_cover_on_the_capture_clock_has_gaps() -> None:
    joined = correlate(_stream_log(), None, clock=_two_beacon_map())
    assert joined.between(1140.0, 1141.0).gaps[0].after_seq is None  # nothing in it
    edges = joined.between(1149.0, 1152.0)
    assert [(g.after_seq, g.before_seq) for g in edges.gaps] == [(None, 1), (9, None)]
    sparse = _log([(100.1, 150.1), (100.9, 150.9)])
    inner = correlate(sparse, None, clock=_two_beacon_map()).between(1150.05, 1150.95)
    assert [(g.after_seq, g.before_seq) for g in inner.gaps] == [(1, 2)]


def test_a_map_from_a_single_beacon_leaves_the_window_inconclusive() -> None:
    single = ClockMap.from_beacons([_sighting(1150.0005, 150.0)])
    joined = correlate(_stream_log(), [_packet(s) for s in range(1, 10)], clock=single)
    assert all(f.capture_time is None for f in joined.fates)
    assert any("9 attempt(s) cannot be placed" in p for p in joined.problems)
    assert not joined.conclusive
    assert joined.window_start is None
    assert joined.between(1150.0, 1151.0).gaps  # nothing placed in it


def test_a_stream_from_a_boot_the_map_does_not_know_is_inconclusive() -> None:
    joined = correlate(_stream_log(), None, clock=_two_beacon_map(OTHER_BOOT))
    assert any("no mapping for the stream's boot 6f1c2b3a" in p for p in joined.problems)
    weak = ClockMap.from_beacons([_sighting(1.0, 1.0, boot=OTHER_BOOT, bracketed=False)])
    joined = correlate(_stream_log(), None, clock=weak)
    assert any("follow-up was not seen" in p for p in joined.problems)


def test_a_log_without_a_boot_id_cannot_be_placed() -> None:
    joined = correlate(_log([(100.1, 150.1)], boot_id=None), None, clock=_two_beacon_map())
    assert any("has no boot_id" in p for p in joined.problems)


def test_a_missing_attempt_stays_unplaced_on_the_capture_clock() -> None:
    log = _stream_log()
    holed = log.model_copy(update={"attempts": log.attempts[:2] + log.attempts[3:]})
    joined = correlate(holed, None, clock=_two_beacon_map())
    missing: Fate = joined.fates[2]
    assert missing.attempt is None
    assert missing.capture_time is None
    assert [f.seq for f in joined.fates] == list(range(1, 10))  # #61: none dropped after it
    assert joined.fates[-1].capture_time is not None


def test_a_packet_stamped_with_the_beacon_before_its_attempt_is_still_its() -> None:
    """#61: the floor is inclusive."""
    clock = _two_beacon_map()
    log = _stream_log()
    floor = clock.not_before(log.boot_id, log.attempts[0].started_boottime)
    assert floor is not None
    packet = _packet(1)
    packet.time = floor
    assert correlate(log, [packet], clock=clock).fates[0].on_wire is True


def test_on_the_capture_clock_the_gaps_are_in_capture_time() -> None:
    log = _log([(100.1, 150.1), (100.2, 150.2), (100.3, 150.8), (100.4, 150.9)])  # 0.5s suspended
    joined = correlate(log, None, clock=_two_beacon_map())
    (gap,) = joined.gaps
    assert (gap.after_seq, gap.before_seq) == (2, 3)
    assert gap.start == pytest.approx(1150.2 - 0.001)
    assert gap.end == pytest.approx(1150.8 + 0.001)
    assert gap.suspended == 0.0  # the capture clock ran through the suspend


# --------------------------------------------------------------------------- a stream its machine ended


def _cut(output: bytes, **machine: Any) -> StreamLog:
    return StreamLog.parse(output, PREFIX, final=True, stream=STREAM, **machine)


def _attempts_at(times: dict[int, float], boot_id: str | None = BOOT) -> bytes:
    output = _line(event="started", monotonic=99.0, boottime=149.0, boot_id=boot_id)
    for seq, mono in times.items():
        output += _attempt_line(seq, mono, mono + 50)
    return output


def test_a_reboot_cuts_the_log_and_it_is_judged_up_to_its_last_attempt() -> None:
    log = _cut(_run(end=False), boot_id_after=OTHER_BOOT)
    assert log.complete, log.problems
    assert log.problems == ()
    assert log.cut == (
        "the stream's machine rebooted (boot 6f1c2b3a to 00000000): "
        "the log is judged up to seq 3, its last logged attempt"
    )
    assert log.ended is None


def test_a_machine_that_is_gone_cuts_the_log() -> None:
    log = _cut(_run(end=False), machine_gone=True)
    assert log.complete, log.problems
    assert log.cut is not None
    assert log.cut.startswith("the stream's machine is gone: the log is judged up to seq 3")


@pytest.mark.parametrize(
    ("output", "problem"),
    [
        (_run(end=False), "still on boot 6f1c2b3a: it did not end the stream"),
        (_run(boot_id=None, end=False), "the log has no boot_id"),  # type: ignore[arg-type]
    ],
)
def test_a_boot_that_did_not_change_is_no_cut(output: bytes, problem: str) -> None:
    """The broken claim: the machine did not reboot, so the stream was killed."""
    log = _cut(output, boot_id_after=BOOT)
    assert not log.complete
    assert log.cut is None
    assert any(problem in p for p in log.problems), log.problems
    assert any("before the stream reported its end" in p for p in log.problems)


def test_a_stream_that_reported_its_end_was_not_cut() -> None:
    log = _cut(_run(), machine_gone=True)
    assert log.complete
    assert log.cut is None


def test_a_log_that_never_started_is_not_judged() -> None:
    log = _cut(b"", machine_gone=True)
    assert not log.complete
    assert log.cut is None
    assert any("before the stream reported its end" in p for p in log.problems)


def test_a_cut_before_any_attempt_tested_nothing() -> None:
    log = _cut(_attempts_at({}), machine_gone=True)
    assert log.complete
    assert log.cut == "the stream's machine is gone: the stream logged no attempt before it"
    joined = correlate(log, None)
    assert any("nothing was tested" in p for p in joined.problems)


def test_a_last_line_the_machine_cut_off_is_tolerated() -> None:
    log = _cut(_run(end=False) + b'{"event": "attempt", "se', machine_gone=True)
    assert log.complete, log.problems
    assert log.cut is not None
    assert log.cut.endswith("its last line was cut off")


def test_only_attempts_that_may_have_been_in_flight_are_excused() -> None:
    budget = STREAM.stimulus._budget()
    late = 100.0 + 2 * budget
    # seq 2 was missing long before the cut: a lost line. seq 5 started at most
    # 0.2s before the last logged attempt: it may still have been in flight.
    log = _cut(_attempts_at({1: 100.0, 3: 100.2, 4: late, 6: late + 0.2}), machine_gone=True)
    assert not log.complete
    assert "1 attempt(s) missing from the log, first seq 2" in log.problems
    assert log.cut is not None
    assert "1 attempt(s) that may have been in flight then were never logged, first seq 5" in (
        log.cut
    )
    # seq 2 and 3 started no later than seq 4, which is recent: they may have
    # started just before it, and still been in flight.
    judged = _cut(_attempts_at({1: 100.0, 4: late, 6: late + 0.2}), machine_gone=True)
    assert judged.complete, judged.problems
    assert "3 attempt(s) that may have been in flight then were never logged, first seq 2" in (
        judged.cut or ""
    )


def test_a_machine_end_needs_one_claim_and_the_final_log() -> None:
    with pytest.raises(ValueError, match="not both"):
        _cut(_run(end=False), boot_id_after=OTHER_BOOT, machine_gone=True)
    with pytest.raises(ValueError, match="final=True"):
        StreamLog.parse(_run(end=False), PREFIX, final=False, stream=STREAM, machine_gone=True)


def test_a_cut_log_correlates_conclusively_with_its_orphan_on_the_wire() -> None:
    """The packet of the attempt in flight at the reboot is reported, not lost."""
    log = _cut(_run(end=False), boot_id_after=OTHER_BOOT)
    capture = _complete_capture()
    joined = correlate(log, [_packet(s) for s in (1, 2, 3, 4)], capture=capture)
    assert joined.conclusive, joined.describe()
    assert joined.cut == log.cut
    (orphan,) = joined.orphans
    assert (orphan.seq, orphan.status, orphan.attempt, orphan.on_wire) == (4, "on_wire", None, True)
    assert "1 seen with no logged attempt (seq 4)" in joined.describe()
    assert "cut: the stream's machine rebooted" in joined.describe()


def _complete_capture() -> Any:
    from nse import CaptureReport

    return CaptureReport(
        iface="veth0",
        netns=None,
        requested_filter=None,
        effective_filter="x",
        default_filter_replaced=False,
        backend="scapy",
        backend_version="2.6",
        output_mode="memory",
        termination="stopped",
        start_requested_at=1.0,
        started_at=1.0,
        stopped_at=2.0,
        packets_observed=0,
        bytes_observed=0,
        packets_stored=0,
        kernel_packets=0,
        kernel_drops=0,
    )


def test_an_orphan_is_placed_on_the_capture_clock_by_its_own_packet() -> None:
    log = _cut(_attempts_at({s: 100.0 + 0.1 * s for s in range(1, 10)}), machine_gone=True)
    orphan = _packet(10)
    orphan.time = 1151.05
    joined = correlate(log, [*(_packet(s) for s in range(1, 10)), orphan], clock=_two_beacon_map())
    placed = joined.fates[-1]
    assert (placed.seq, placed.capture_time, placed.capture_uncertainty) == (10, 1151.05, 0.0)
    inside = joined.between(1151.0, 1151.1)
    assert [f.seq for f in inside.fates] == [10]
    assert inside.with_status("on_wire")[0].orphan


def test_an_orphan_only_the_receiver_logged_cannot_be_placed_on_the_capture_clock() -> None:
    from nse import Endpoint, Receipt, ReceiptLog

    log = _cut(_attempts_at({s: 100.0 + 0.1 * s for s in range(1, 4)}), machine_gone=True)
    receipt = Receipt(
        seq=1,
        transport="udp",
        kind="datagram",
        family=4,
        source=Endpoint(address="10.0.1.2", port=40000),
        destination=Endpoint(address=DEST, port=PORT),
        monotonic=1.0,
        wall=1.0,
        size=10,
        data=b"",
        response="none",
        probe_id=f"{PREFIX}{5:08x}",
    )
    joined = correlate(
        log, None, ReceiptLog(receipts=(receipt,), complete=True), clock=_two_beacon_map()
    )
    assert joined.orphans[0].capture_time is None
    assert any("seen only by the receiver), first seq 5" in p for p in joined.problems)


def test_a_real_stream_killed_like_a_vanished_machine_is_judged_to_its_cut() -> None:
    """The agent itself, killed without warning mid-stream: its output is what a dead guest leaves."""
    stream = StimulusStream(stimuli.udp("127.0.0.1", 9), period=0.01)
    argv, stream_id = stream.command(python=sys.executable)
    process = subprocess.Popen(argv, stdout=subprocess.PIPE)
    assert process.stdout is not None
    output = b""
    while output.count(b'"attempt"') < 5:
        output += process.stdout.read1(65536)
    process.kill()
    output += process.stdout.read()
    process.wait(timeout=10)
    killed = StreamLog.parse(output, stream_id, final=True, stream=stream)
    assert not killed.complete
    log = StreamLog.parse(output, stream_id, final=True, stream=stream, machine_gone=True)
    assert log.complete, log.problems
    assert log.cut is not None
    assert f"judged up to seq {log.attempts[-1].seq}" in log.cut
    assert len(log.attempts) >= 5


# --------------------------------------------------------------------------- the beacon before an attempt


def test_not_before_is_the_last_beacon_sent_before_the_time() -> None:
    clock = _two_beacon_map()  # beacons at boottime 150 and 151, seen 1000s later
    assert clock.not_before(BOOT, 149.0) is None
    assert clock.not_before(BOOT, 150.0) is None  # its follow-up came after
    assert clock.not_before(BOOT, 150.5) == 1150.0005
    assert clock.not_before(BOOT, 152.0) == 1151.0005
    assert clock.not_before(OTHER_BOOT, 150.5) is None
    assert clock.not_before(BOOT, None) is None


def _at(packet: Any, time: float) -> Any:
    packet.time = time
    return packet


def test_a_packet_captured_before_the_beacon_preceding_its_attempt_is_a_contradiction() -> None:
    """Attempts start after the beacon at boottime 150; yet the ID says whose the packet is."""
    log = _cut(_attempts_at({s: 100.0 + 0.1 * s for s in range(1, 4)}), machine_gone=True)
    capture = _complete_capture()
    stale = [_at(_packet(s), 1149.9) for s in (1, 2, 3, 4)]
    joined = correlate(log, stale, capture=capture, clock=_two_beacon_map())
    assert [f.status for f in joined.fates] == ["on_wire"] * 4
    assert len([c for c in joined.contradictions if "before the beacon" in c]) == 3
    assert not joined.conclusive
    fresh = [_at(_packet(s), 1150.2) for s in (1, 2, 3, 4)]
    joined = correlate(log, fresh, capture=capture, clock=_two_beacon_map())
    assert [f.status for f in joined.fates] == ["on_wire"] * 4
    assert joined.contradictions == ()
    # Without a clock map nothing bounds the time: the stale packets match.
    assert correlate(log, stale, capture=capture).counts() == {"on_wire": 4}


def test_a_boot_id_read_from_a_file_is_the_same_boot() -> None:
    log = _cut(_run(end=False), boot_id_after=BOOT.upper() + "\n")
    assert not log.complete
    assert log.cut is None
    assert "still on boot" in " ".join(log.problems)
    assert _cut(_run(end=False), boot_id_after=OTHER_BOOT + "\n").cut is not None
    with pytest.raises(ValueError):
        _cut(_run(end=False), boot_id_after="")
