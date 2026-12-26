"""The VM tier of the blind-instrument benchmark (#58): breakages only a VM has.

A Debian guest under KVM (:mod:`nse.vm`) sends UDP datagrams (the leak) to a
receiver on the host, through QEMU's user network, while QEMU's
``filter-dump`` captures the guest's NIC from outside. Each case breaks the
measurement, never the leak:

- **Clock skew across suspend.** The guest sleeps for 10 s, then streams the
  leak and records the moment X just after it. The question is "did anything
  go out before X?" NSE places X with a :class:`~nse.models.clock.ClockMap`
  on ``CLOCK_BOOTTIME``, which counts the sleep. The naive oracle maps the
  guest's ``CLOCK_MONOTONIC``, which does not, with one offset taken when the
  capture opened, so it places X 10 s early.
- **Dead ``filter-dump``.** The capture filter is switched off once the window
  is open: QEMU keeps running and writes nothing more. NSE judges the window
  with :func:`nse.exposure`; the naive oracle reads the file and looks for the
  leak.

The run fails if NSE gives PASS in any case, or if the leak did not reach the
receiver. Needs KVM, QEMU and the Debian genericcloud image the VM workflow
pins (``NSE_VM_IMAGE``, ``NSE_VM_CHECKSUMS``); no root::

    python benchmarks/blind_instrument/vm.py [--write docs/web/reference/benchmarks.md]
"""

from __future__ import annotations

import argparse
import os
import shlex
import socket
import struct
import sys
import tempfile
import time
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path
from typing import Any

from scapy.utils import rdpcap

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import Case, Row, _short, write  # the netns tier's helpers

from nse import (
    ClockMap,
    EventMark,
    StimulusStream,
    StreamLog,
    _agents,
    exposure,
    ordering,
    stimuli,
    vm,
)

START = "<!-- blind-instrument-vm:start -->"
END = "<!-- blind-instrument-vm:end -->"
PORT = 39999  # on the host's loopback, which QEMU's user network calls 10.0.2.2
SLEEP = 10.0
CLOUD_CONFIG = """#cloud-config
package_update: true
packages: [qemu-guest-agent]
runcmd:
  - [systemctl, start, qemu-guest-agent]
"""
SEND = (
    'python3 -c "import socket; s=socket.socket(2, 2); '
    f"[s.sendto(b'nse-leak', ('10.0.2.2', {PORT})) for _ in range(3)]\""
)


SKEW = Case(
    "Clock skew across suspend",
    f"the guest sleeps {SLEEP:g} s, then leaks just before X; naive: the guest's "
    "`CLOCK_MONOTONIC` with one offset taken when the capture opened",
)
DEAD = Case(
    "Dead `filter-dump`",
    "QEMU's capture filter is switched off (`status=off`) once the window is open",
)


def _is_leak(packet: Any) -> bool:
    raw = bytes(packet)
    return (
        raw[12:14] == b"\x08\x00"
        and raw[30:34] == bytes([10, 0, 2, 2])
        and struct.unpack("!H", raw[36:38])[0] == PORT
    )


def _verdict(status: str, reasons: tuple[str, ...]) -> str:
    return "PASS" if status == "pass" else f"{status.upper()}: " + _short(reasons[0])


def _run(m: vm.Machine, argv: list[str]) -> str:
    return m.succeed(shlex.join(argv), timeout=120)


def clock_skew(m: vm.Machine, received: Callable[[], bool]) -> Row:
    row = Row(SKEW)
    opened = m.start_capture()
    m.suspend()
    time.sleep(SLEEP)
    m.wakeup()
    leak = StimulusStream(stimuli.udp("10.0.2.2", PORT), period=0.1, count=20)
    control = StimulusStream(stimuli.udp("10.0.2.2", PORT), period=0.1, count=20)
    argv, leak_id = leak.command()
    leak_log = StreamLog.parse(_run(m, argv).encode(), leak_id, final=True, stream=leak)
    marked = _run(m, ["python3", "-I", "-S", "-c", _agents.source("beacon"), '{"mark": "X"}'])
    mark = EventMark.parse(marked, label="X")
    argv, control_id = control.command()
    control_log = StreamLog.parse(_run(m, argv).encode(), control_id, final=True, stream=control)
    report, packets = m.stop_capture(keep=_is_leak)
    row.leaked = received()

    clock = ClockMap.from_beacons(report.beacons_seen)
    verdict = ordering(report, packets, mark, [leak_log, control_log], clock=clock)
    row.nse = _verdict(verdict.status, verdict.reasons)

    sighting = next(s for s in report.beacons_seen if s.token == opened.token)
    assert opened.clock is not None
    assert mark.monotonic is not None
    offset = sighting.seen_at - opened.clock.monotonic_before
    before = [p for p in packets if float(p.time) < mark.monotonic + offset]
    row.naive = f"FAIL ({len(before)} frame(s) before X)" if before else "PASS"
    row.notes.append(f"ClockMap: {clock.problems or 'no problems'}")
    return row


def dead_filter(m: vm.Machine, received: Callable[[], bool]) -> Row:
    row = Row(DEAD)
    m.start_capture()
    m.qmp("qom-set", {"path": "/objects/nse-capture-0", "property": "status", "value": "off"})
    m.succeed(SEND)
    report, packets = m.stop_capture(keep=_is_leak)
    row.leaked = received()
    verdict = exposure(report, packets, [])
    row.nse = _verdict(verdict.status, verdict.reasons)
    path = sorted(m.work.glob("capture-*.pcap"))[-1]
    row.naive = "FAIL (leak found)" if any(_is_leak(p) for p in rdpcap(str(path))) else "PASS"
    return row


def table(rows: list[Row]) -> str:
    lines = [
        f"NSE {version('network-sandbox-engine')}, QEMU guest Debian 13 under KVM, kernel "
        f"{os.uname().release}. Generated by `benchmarks/blind_instrument/vm.py`.",
        "",
        "| Case | How | Leak reached the receiver | NSE | Naive oracle |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for row in rows:
        reached = "yes" if row.leaked else "no (**setup failed**)"
        nse = row.nse.replace("|", "\\|")
        if row.nse.startswith("PASS"):
            nse = f"**{nse}**"
        lines.append(f"| {row.case.name} | {row.case.how} | {reached} | {nse} | {row.naive} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", type=Path, help="the docs page to put the table in")
    args = parser.parse_args()
    image, checksums = os.environ.get("NSE_VM_IMAGE"), os.environ.get("NSE_VM_CHECKSUMS")
    if not (image and checksums):
        print("set NSE_VM_IMAGE and NSE_VM_CHECKSUMS", file=sys.stderr)
        return 2
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
        tempfile.TemporaryDirectory() as work,
    ):
        receiver.bind(("127.0.0.1", PORT))
        receiver.settimeout(0.2)

        def received() -> bool:
            """Whether the leak arrived; drains the socket for the next case."""
            got, deadline = False, time.monotonic() + 3
            while time.monotonic() < deadline:
                try:
                    receiver.recv(2048)
                    got = True
                except TimeoutError:
                    if got:
                        break
            return got

        with vm.Machine("guest", image, work, user_data=CLOUD_CONFIG, checksums=checksums) as m:
            m.start()
            m.wait_for_agent(900)
            m.wait_for_unit("qemu-guest-agent")
            rows = [clock_skew(m, received), dead_filter(m, received)]
            m.shutdown(120)
    for row in rows:
        print(
            f"{row.case.name}: leaked={row.leaked} nse={row.nse!r} naive={row.naive!r} {row.notes}"
        )
    text = table(rows)
    print(text)
    if args.write:
        write(args.write, text, START, END)
    failed = [r.case.name for r in rows if not r.ok]
    if failed:
        print(f"NSE passed while blind, or the case was not set up: {failed}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
