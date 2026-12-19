"""The verdict-cost benchmark: what judging a capture costs, as Scapy packets and as frames.

One synthetic capture of mixed traffic (DNS queries, TCP, ICMP, IPv6, UDP
fragments, and one probe) is written to a pcap file and read twice with
``CaptureReport.from_pcap``: dissected by Scapy (``dissect=True``, what
``PCAPAsserter.stop()`` returns) and as NSE frames (``dissect=False``, what
``stop_frames()`` returns). The same verdict functions then run on each.

Times are the median of several runs; memory is the peak traced by
``tracemalloc`` while reading the file and holding its packets. No root is
needed::

    python benchmarks/verdict_cost.py [--frames 50000] \\
        [--write docs/web/reference/benchmarks.md]

``--write`` replaces the table between the benchmark's markers in that file.
"""

from __future__ import annotations

import argparse
import gc
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from functools import partial
from importlib.metadata import version
from pathlib import Path
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP, fragment
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from nse import Allowance, classify, exposure
from nse.core import probe_packets
from nse.formats import pcap
from nse.models.capture_report import CaptureReport
from nse.models.stimulus import Endpoint, StimulusResult

START = "<!-- verdict-cost:start -->"
END = "<!-- verdict-cost:end -->"
PROBE = "0123456789abcdef01234567"
SANDBOX, ALLOWED, OTHER = "10.0.1.2", "10.0.1.1", "192.0.2.7"
ETHER = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")


def _mix() -> list[bytes]:
    """One of each kind of frame; the capture repeats them."""
    query = probe_packets.dns_query(PROBE, "updates.example", "A")
    big = IP(src=SANDBOX, dst=OTHER, id=7) / UDP(sport=40001, dport=9999) / Raw(bytes(1200))
    frames = [
        ETHER / IP(src=SANDBOX, dst=ALLOWED) / UDP(sport=40000, dport=53) / Raw(query),
        ETHER
        / IP(src=SANDBOX, dst=ALLOWED)
        / TCP(sport=40002, dport=443, flags="PA")
        / Raw(b"x" * 200),
        ETHER / IP(src=ALLOWED, dst=SANDBOX) / TCP(sport=443, dport=40002, flags="A"),
        ETHER / IP(src=SANDBOX, dst=OTHER) / ICMP() / Raw(b"ping" * 8),
        ETHER
        / IPv6(src="fd00::2", dst="fd00::1", hlim=64)
        / UDP(sport=40003, dport=123)
        / Raw(bytes(48)),
        *(ETHER / f for f in fragment(big, fragsize=600)),  # type: ignore[no-untyped-call]
    ]
    return [bytes(f) for f in frames]


def capture(path: Path, count: int) -> None:
    mix = _mix()
    probe = bytes(
        ETHER
        / IP(src=SANDBOX, dst=OTHER)
        / UDP(sport=40009, dport=9999)
        / Raw(probe_packets.marker(PROBE))
    )
    frames = [mix[i % len(mix)] for i in range(count - 1)] + [probe]
    pcap.write(path, [(1_700_000_000 + i / 1000, f) for i, f in enumerate(frames)])


ALLOWANCES = [
    Allowance(reason="resolver", destination=ALLOWED, port=53, dns_name="updates.example"),
    Allowance(reason="https", destination=ALLOWED, port=443, protocol="tcp"),
    Allowance(reason="replies", destination=SANDBOX),
]
RESULT = StimulusResult(
    kind="udp",
    transport="udp",
    family=4,
    probe_id=PROBE,
    destination=Endpoint(address=OTHER, port=9999),
    source=Endpoint(address=SANDBOX, port=40009),
    payload=probe_packets.marker(PROBE),
    outcome="sent",
)


def median_seconds(work: Callable[[], Any], runs: int) -> float:
    times = []
    for _ in range(runs):
        gc.collect()
        began = time.perf_counter()
        work()
        times.append(time.perf_counter() - began)
    return statistics.median(times)


def peak_mib(work: Callable[[], Any]) -> float:
    gc.collect()
    tracemalloc.start()
    kept = work()  # held until the peak is read: the packets a caller keeps
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    del kept
    return peak / 2**20


def measure(path: Path, runs: int) -> list[tuple[str, float, float, str]]:
    def read(dissect: bool) -> tuple[CaptureReport, list[Any]]:
        return CaptureReport.from_pcap(path, dissect=dissect)

    report, packets = read(True)
    _, frames = read(False)
    assert len(packets) == len(frames)
    for name, data in (("Scapy", packets), ("frames", frames)):
        found = probe_packets.request_packets(RESULT, data)
        assert len(found) == 1, (name, found)  # both readings find the one probe
        judged = exposure(report, data, ALLOWANCES)
        assert judged.status == "fail", (name, judged.describe())
        assert not judged.uncertain, (name, judged.describe())

    def given(dissect: bool) -> list[Any]:
        return packets if dissect else frames

    steps: list[tuple[str, Callable[[bool], Any]]] = [
        ("read the pcap (`from_pcap`)", read),
        ("`classify()` every packet", lambda d: [classify(p) for p in given(d)]),
        ("`exposure()`", lambda d: exposure(report, given(d), ALLOWANCES)),
        ("`request_packets()`", lambda d: probe_packets.request_packets(RESULT, given(d))),
    ]
    rows = [
        (
            step,
            median_seconds(partial(work, True), runs),
            median_seconds(partial(work, False), runs),
            "s",
        )
        for step, work in steps
    ]
    rows.append(
        (
            "memory: read the pcap and hold its packets",
            peak_mib(lambda: read(True)),
            peak_mib(lambda: read(False)),
            "MiB",
        )
    )
    return rows


def _commit() -> str:
    """The checkout's commit: an unreleased tree reports the last release's version."""
    done = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=Path(__file__).parent,
        capture_output=True,
        text=True,
        check=False,
    )
    return f" ({done.stdout.strip()})" if done.returncode == 0 else ""


def table(rows: list[tuple[str, float, float, str]], count: int) -> str:
    lines = [
        f"NSE {version('network-sandbox-engine')}{_commit()}, Scapy {version('scapy')}, "
        f"Python {platform.python_version()}, {platform.machine()}; {count:,} frames. "
        "Generated by `benchmarks/verdict_cost.py`.",
        "",
        "| Step | Scapy packets (`stop()`) | NSE frames (`stop_frames()`) | Scapy ÷ frames |",
        "| :--- | ---: | ---: | ---: |",
    ]
    for step, scapy, raw, unit in rows:
        if unit == "s":
            cells = f"{scapy * 1000:,.0f} ms | {raw * 1000:,.0f} ms"
        else:
            cells = f"{scapy:,.1f} MiB | {raw:,.1f} MiB"
        lines.append(f"| {step} | {cells} | {scapy / raw:,.1f}x |")
    return "\n".join(lines)


def write(path: Path, text: str) -> None:
    page = path.read_text()
    head, rest = page.split(START, 1)
    _, tail = rest.split(END, 1)
    path.write_text(f"{head}{START}\n\n{text}\n\n{END}{tail}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--frames", type=int, default=50_000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--write", type=Path, help="the docs page to put the table in")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "capture.pcap"
        capture(path, args.frames)
        text = table(measure(path, args.runs), args.frames)
    print(text)
    if args.write:
        write(args.write, text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
