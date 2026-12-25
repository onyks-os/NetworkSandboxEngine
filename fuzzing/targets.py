# Copyright (c) 2026 onyks
# SPDX-License-Identifier: MIT
"""The parsers of untrusted bytes, each with the properties it must keep.

The same parsers as ``tests/test_fuzz_parsers.py``, for a fuzzer that hands over
plain bytes: the first byte picks the target, the rest is its input. A target
returns, or raises on a broken property; any exception is a finding.
"""

from __future__ import annotations

import atexit
import tempfile
import typing
from collections.abc import Callable
from pathlib import Path

from nse import StimulusStream, classify, stimuli
from nse.core.trace_harvester import _parse_line
from nse.formats import beacon, pcap
from nse.formats.ip import PacketKind
from nse.models.capture_report import CaptureReport
from nse.models.process import EffectiveIdentity, ProcessResult
from nse.models.stream import StreamLog
from nse.receivers import _parse as parse_receipts

KINDS = set(typing.get_args(PacketKind))
LINK_TYPES = (1, 101, 113, 228, 229, 276, 0, 105)
STREAM_ID = "0123456789abcdef"
PROBE_ID = "p" * 24
PROBE = stimuli.udp("10.0.0.1", 9999)
STREAM = StimulusStream(PROBE, period=0.1)
IDENTITY = EffectiveIdentity.from_status(
    "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\n"
    "CapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t0\nCapAmb:\t0\n"
)
_scratch = tempfile.TemporaryDirectory(prefix="nse-fuzz-")
atexit.register(_scratch.cleanup)


def pcap_file(data: bytes) -> None:
    path = Path(_scratch.name) / "capture.pcap"
    path.write_bytes(data)
    contents = pcap.read(path)
    for record in contents.records:
        assert len(record.data) <= record.original_length
    if contents.error is None:  # read to the end: every byte is accounted for
        size = pcap.FILE_HEADER + sum(pcap.RECORD_HEADER + len(r.data) for r in contents.records)
        assert size == len(data)
    report, packets = CaptureReport.from_pcap(path)
    assert len(packets) <= report.packets_observed
    if contents.error is not None:
        assert report.errors
        assert not report.window_complete


def trace_line(data: bytes) -> None:
    _parse_line(data.decode(errors="replace"))


def frame(data: bytes) -> None:
    """The first byte picks the link type."""
    if not data:
        return
    link_type, data = LINK_TYPES[data[0] % len(LINK_TYPES)], data[1:]
    shape = classify(data, link_type=link_type)
    assert shape.kind in KINDS
    assert shape.unparsed == (shape.reason is not None)
    shape.describe()
    if shape.carried is not None:
        assert shape.carried in data


def beacon_frame(data: bytes) -> None:
    decoded = beacon.decode(data)
    if decoded is not None:
        assert len(decoded.token) == 2 * beacon.TOKEN_BYTES
        if beacon.parse(data) is not None:
            assert not decoded.follow_up


def receiver_log(data: bytes) -> None:
    for final in (False, True):
        log = parse_receipts(data, [], final=final)
        assert not (log.complete and log.problems)


def stream_log(data: bytes) -> None:
    for final in (False, True):
        log = StreamLog.parse(data, STREAM_ID, final=final, stream=STREAM)
        assert not (log.complete and log.problems)


def probe_report(data: bytes) -> None:
    for complete in (False, True):
        process = ProcessResult(
            argv=["python"],
            command=["python"],
            pid=1000,
            identity=IDENTITY,
            termination="exited",
            returncode=0,
            stdout=data,
            stderr=b"",
            started_at=0,
            ended_at=1,
            output_complete=complete,
        )
        result = PROBE._result(PROBE_ID, process)
        assert complete or result.outcome == "could_not_run"


# In a fixed order: a saved crash input names its target by position.
TARGETS: tuple[Callable[[bytes], None], ...] = (
    pcap_file,
    trace_line,
    frame,
    beacon_frame,
    receiver_log,
    stream_log,
    probe_report,
)


def exercise_bytes(data: bytes) -> None:
    if data:
        TARGETS[data[0] % len(TARGETS)](data[1:])
