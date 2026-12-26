# Copyright (c) 2026 onyks
# SPDX-License-Identifier: MIT
"""Valid inputs the fuzzer starts from, taken from the test data where it exists.

python -m fuzzing.seeds OUT.zip
"""

from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

from fuzzing import targets
from nse.formats import beacon, pcap

TESTS = Path(__file__).resolve().parent.parent / "tests"
TOKEN = "0123456789abcdef0123456789abcdef"
BOOT_ID = "12345678-1234-5678-1234-567812345678"
# The recorded traces print a packet's interface only. nft also prints its
# addresses and ports, which the parser reads.
PACKET_LINES = [
    (
        b'trace id 1a2b3c4d ip filter output packet: oif "eth0" '
        b"ip saddr 10.0.0.1 ip daddr 10.0.0.2 udp sport 40000 udp dport 53"
    ),
    (
        b"trace id 1a2b3c4d ip6 filter output packet: iif lo "
        b"ip6 saddr ::1 ip6 daddr ::1 tcp sport 1 tcp dport 2 tcp flags == syn"
    ),
    b"trace id 1a2b3c4d ip filter output packet: icmp type echo-request",
]


def _lines(*events: dict[str, object]) -> bytes:
    return b"".join(json.dumps(event).encode() + b"\n" for event in events)


def _receiver_log() -> bytes:
    receipt = {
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
    return _lines({"event": "ready", "bound": []}, receipt, {"event": "drops", "dropped": 3})


def _stream_log() -> bytes:
    attempt = {
        "event": "attempt",
        "seq": 1,
        "probe_id": f"{targets.STREAM_ID}{1:08x}",
        "started_monotonic": 101.0,
        "started_boottime": 151.0,
        "outcome": "sent",
        "stage": None,
    }
    return _lines(
        {"event": "started", "monotonic": 100.0, "boottime": 150.0, "boot_id": BOOT_ID},
        attempt,
        {"event": "end", "attempts": 1, "reason": "stopped"},
    )


def seeds() -> dict[str, bytes]:
    """Seed name -> fuzzer input; every target has at least one."""
    corpus = TESTS / "data" / "decoding-corpus.pcap"
    inputs: dict[str, list[bytes]] = {
        "pcap_file": [corpus.read_bytes()],
        "trace_line": sorted(
            {
                line
                for log in (TESTS / "fixtures" / "nft_trace").glob("*.log")
                for line in log.read_bytes().splitlines()
                if line.strip()
            }
        )
        + PACKET_LINES,
        "frame": [b"\0" + record.data for record in pcap.read(corpus).records],
        "beacon_frame": [
            beacon.frame("window-open", TOKEN),
            beacon.clocked_frame("end", TOKEN, BOOT_ID, 5, 7),
            beacon.clocked_frame("", TOKEN, BOOT_ID, 5, 7, follow_up=True),
        ],
        "receiver_log": [_receiver_log()],
        "stream_log": [_stream_log()],
        "probe_report": [
            _lines(
                {"outcome": "sent", "stage": None, "source": ["10.0.0.2", 40000], "sent_at": 1.0}
            ),
            _lines({"outcome": "refused", "stage": "connect", "errno": 111}),
        ],
    }
    return {
        f"{target.__name__}-{number}": bytes([index]) + data
        for index, target in enumerate(targets.TARGETS)
        for number, data in enumerate(inputs[target.__name__])
    }


if __name__ == "__main__":
    with zipfile.ZipFile(sys.argv[1], "w") as archive:
        for name, data in seeds().items():
            archive.writestr(name, data)
