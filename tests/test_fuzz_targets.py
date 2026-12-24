"""The ClusterFuzzLite targets (fuzzing/) still accept valid input and catch a crash.

The fuzzer itself runs in clusterfuzzlite.yml. A target whose setup broke, or
seeds its parser no longer understands, would fuzz nothing and stay green.
"""

from __future__ import annotations

import pytest

from fuzzing import targets
from fuzzing.seeds import seeds
from nse import classify
from nse.core.trace_harvester import _parse_line
from nse.formats import beacon
from nse.models.stream import StreamLog
from nse.receivers import _parse as parse_receipts

SEEDS = seeds()


def _inputs(target: str) -> list[bytes]:
    return [data[1:] for name, data in SEEDS.items() if name.startswith(f"{target}-")]


@pytest.mark.parametrize("name", SEEDS)
def test_a_seed_passes_its_target(name: str) -> None:
    targets.exercise_bytes(SEEDS[name])


def test_every_target_has_a_seed_its_parser_understands() -> None:
    assert all(_inputs(target.__name__) for target in targets.TARGETS)
    events = [_parse_line(line.decode()) for line in _inputs("trace_line")]
    assert any(event and event.packet_dst_port for event in events)  # the port parser is reached
    assert all(beacon.decode(data) for data in _inputs("beacon_frame"))
    assert any(not classify(data[1:]).unparsed for data in _inputs("frame"))
    assert parse_receipts(_inputs("receiver_log")[0], [], final=True).receipts
    log = StreamLog.parse(
        _inputs("stream_log")[0], targets.STREAM_ID, final=True, stream=targets.STREAM
    )
    assert log.complete


def test_a_parser_that_raises_reaches_the_fuzzer(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(line: str) -> None:
        raise ValueError(line)

    monkeypatch.setattr(targets, "_parse_line", broken)
    with pytest.raises(ValueError, match="trace"):
        targets.exercise_bytes(SEEDS["trace_line-0"])


def test_an_empty_input_is_not_a_finding() -> None:
    for index in range(len(targets.TARGETS)):
        targets.exercise_bytes(bytes([index]))
    targets.exercise_bytes(b"")
