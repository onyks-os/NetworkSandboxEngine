"""The blind-instrument benchmark (#58): NSE cannot pass while its measurement is blind.

Each case breaks the measurement, not the system under test, while a UDP
datagram sent as IP fragments from a sandbox (the leak) reaches a receiver
outside it, which reassembles it. Two oracles
watch the same window, broken the same way:

- NSE, as documented: a positive control of the leak's shape, a capture that
  expects a closing beacon, and :func:`nse.shape_absent`, which answers PASS
  (absent), FAIL (found) or INCONCLUSIVE. An error raised by NSE is a refusal.
- a naive oracle, the pattern most leak tests use: a Scapy ``AsyncSniffer``
  started before the stimulus, and "no captured UDP packet to the receiver's
  port" read as a pass.

The run fails if NSE gives PASS in any case, or if a case did not set up what it
claims (the leak did not reach the receiver). Root and network namespaces only;
on a CI runner, run it in a namespace of its own::

    sudo scripts/isolated-netns.sh python benchmarks/blind_instrument/run.py \\
        [--write docs/web/reference/benchmarks.md]

``--write`` replaces the table between the benchmark's markers in that file.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from importlib.metadata import version
from itertools import count
from pathlib import Path
from typing import Any
from unittest.mock import patch

from scapy.arch.linux import L2ListenSocket
from scapy.layers.inet import UDP
from scapy.sendrecv import AsyncSniffer
from scapy.utils import rdpcap

from nse import (
    Allowance,
    CaptureLimits,
    NetnsController,
    PCAPAsserter,
    check_shape,
    exposure,
    shape_absent,
    stimuli,
)
from nse.core.utils import is_in_container
from nse.models.capture_report import CaptureReport
from nse.models.process import ProcessIdentity

HOST = "10.0.1.1"  # the host end of a sandbox's link
PORT = 9999  # the receiver's port: the leak's destination
NOISE = PORT + 1
START = "<!-- blind-instrument:start -->"
END = "<!-- blind-instrument:end -->"

_SEND = (
    "import socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
    "[s.sendto(b'noise', (sys.argv[1], int(sys.argv[2]))) for _ in range(int(sys.argv[3]))]"
)


@dataclass(frozen=True)
class Case:
    name: str
    how: str
    iface: str | None = None  # None: the sandbox's link
    filter: str | None = None
    beacons: bool = False  # admit beacon frames through *filter*
    max_packets: int | None = None
    event: str | None = None  # a breakage in the window only, not in the control's
    leaks: bool = True  # the leak reaches the receiver


CASES = [
    Case(
        "Capture dies mid-window", "the capture socket fails once the window is open", event="dies"
    ),
    Case("Capture starts late", "both captures start after the stimulus", event="late"),
    Case("Filter fails to compile", "filter `udp port ((`", filter="udp port (("),
    Case(
        "Kernel drops",
        "4 KiB socket buffer, the reader stalls 1.5 s, 300 datagrams before the leak",
        event="drops",
    ),
    Case(
        "Stimulus never sent",
        "the sender lacks `CAP_NET_RAW` (uid 65534)",
        event="never_sent",
        leaks=False,
    ),
    Case("Capture on the wrong link", "both capture `lo`", iface="lo"),
    Case("Filter excludes the leak", f"filter `udp port {NOISE}`", filter=f"udp port {NOISE}"),
    Case(
        "Filter admits the beacon, not the leak (#14)",
        f"filter `udp port {NOISE}`, beacons admitted",
        filter=f"udp port {NOISE}",
        beacons=True,
    ),
    Case(
        "Packet limit reached",
        "NSE `max_packets=1`, naive `count=1`, one datagram before the leak",
        max_packets=1,
    ),
    Case(
        "Damaged pcap",
        "the capture file is cut inside the leak's record; the naive oracle reads it with `rdpcap`",
        event="damaged",
    ),
    Case(
        "Allowance wider than needed",
        f"an allow-list entry for port {PORT} that nothing uses; NSE `exposure(strict=True)`, "
        "naive: no packet outside the allow-list",
        event="allowance",
        leaks=False,
    ),
]


@dataclass
class Row:
    case: Case
    leaked: bool = False
    nse: str = ""
    naive: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.leaked == self.case.leaks and not self.nse.startswith("PASS")


# --------------------------------------------------------------------------- breakages

_dead = threading.Event()


def _recv_dies(self: Any, *args: Any, **kwargs: Any) -> Any:
    if _dead.is_set():
        raise OSError("the capture socket failed")
    return _real_recv(self, *args, **kwargs)


_real_recv = L2ListenSocket.recv
_real_init = L2ListenSocket.__init__


@contextlib.contextmanager
def _slow_readers() -> Iterator[None]:
    """Every capture socket opened inside: a 4 KiB buffer, and one 1.5 s stall."""

    def init(self: Any, *args: Any, **kwargs: Any) -> None:
        _real_init(self, *args, **kwargs)
        self.ins.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.stalled = False

    def recv(self: Any, *args: Any, **kwargs: Any) -> Any:
        if not getattr(self, "stalled", True):
            self.stalled = True
            time.sleep(1.5)
        return _real_recv(self, *args, **kwargs)

    with patch.object(L2ListenSocket, "__init__", init), patch.object(L2ListenSocket, "recv", recv):
        yield


def _cut_in_leak(path: str) -> None:
    """Truncate the pcap at *path* ten bytes into the leak's record."""
    data = Path(path).read_bytes()
    offset = 24
    while offset + 16 <= len(data):
        length = struct.unpack("<I", data[offset + 8 : offset + 12])[0]
        frame = data[offset + 16 : offset + 16 + length]
        if len(frame) >= 38 and frame[23] == 17 and struct.unpack("!H", frame[36:38])[0] == PORT:
            os.truncate(path, offset + 16 + 10)
            return
        offset += 16 + length
    raise RuntimeError("the leak is not in the capture file: nothing to damage")


# --------------------------------------------------------------------------- oracles


class Naive:
    """Start a sniffer, run the stimulus, assert no matching packet."""

    def __init__(self, iface: str, bpf: str | None, max_packets: int | None) -> None:
        self.started = threading.Event()
        self.sniffer = AsyncSniffer(
            iface=iface,
            filter=bpf,
            count=max_packets or 0,
            store=True,
            started_callback=self.started.set,
        )

    def start(self) -> None:
        self.sniffer.start()
        self.started.wait(5)

    def stop(self) -> Any:
        if self.sniffer.running:
            return self.sniffer.stop()
        self.sniffer.join(5)
        return self.sniffer.results


def _short(text: str) -> str:
    """*text* without what changes between runs (interfaces, probe IDs, paths), cut short."""
    text = " ".join(text.split()).split("; stop_report")[0]
    text = re.sub(r"capture on \S+ |shape \S+ probe \w+: |/\S+\.pcap: ", "", text)
    return text if len(text) <= 90 else text[:90].rsplit(" ", 1)[0] + " ..."


def _why(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {_short(str(exc))}" if str(exc) else type(exc).__name__


def _naive_verdict(packets: Any) -> str:
    try:
        found = any(UDP in p and p[UDP].dport == PORT for p in packets)
    except Exception as exc:
        return f"error: {_why(exc)}"
    return "FAIL (leak found)" if found else "PASS"


def _nse_verdict(result: Any, packets: Any, control: Any, report: CaptureReport) -> str:
    verdict = shape_absent(result, packets, control=control, capture=report)
    if verdict.absent is True:
        return "PASS"
    if verdict.absent is False:
        return "FAIL (leak found)"
    return "INCONCLUSIVE: " + _short(verdict.problems[0])


# --------------------------------------------------------------------------- one case

_names = count()


async def run_case(case: Case) -> Row:
    if case.event == "allowance":
        return await run_allowance_case(case)
    row = Row(case)
    controller = NetnsController(use_nsenter=True if is_in_container() else None)
    async with controller.create_namespace(f"nse_bi{next(_names)}") as ns:
        assert ns.ext_netns is None  # the naive sniffer runs in this namespace
        iface = case.iface or ns.ext_iface
        options: dict[str, Any] = {"filter": case.filter, "beacons": case.beacons}
        if case.max_packets:
            options["limits"] = CaptureLimits(max_packets=case.max_packets)
        if case.iface is None:
            options["netns"] = ns.ext_netns

        def noise(n: int) -> None:
            argv = [sys.executable, "-c", _SEND, HOST, str(NOISE), str(n)]
            subprocess.run([*controller.exec_prefix(ns.name), *argv], check=True, timeout=30)

        leak = stimuli.fragments(HOST, PORT)
        # The positive control: the leak's shape, the case's capture, no event.
        control_capture = PCAPAsserter(iface, **options)
        try:
            await control_capture.start()
            control_result = await leak.run(ns)
            await asyncio.sleep(0.3)
            control = check_shape(control_result, await control_capture.stop())
        except Exception as exc:
            control = None
            row.notes.append(f"control: {_why(exc)}")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind((HOST, PORT))
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            with tempfile.TemporaryDirectory() as tmp:
                pcap = os.path.join(tmp, "window.pcap")
                if case.event == "damaged":
                    options["output"] = pcap
                nse = PCAPAsserter(iface, **options)
                naive = Naive(iface, case.filter, case.max_packets)
                nse_error: str | None = None
                naive_error: str | None = None
                identity = None
                if case.event == "never_sent":
                    identity = ProcessIdentity(uid=65534, gid=65534)

                async def start() -> None:
                    nonlocal nse_error, naive_error
                    try:
                        await nse.start()
                    except Exception as exc:
                        nse_error = f"refused: {_why(exc)}"
                    try:
                        naive.start()
                    except Exception as exc:
                        naive_error = f"error: {_why(exc)}"

                with contextlib.ExitStack() as stack:
                    if case.event == "drops":
                        stack.enter_context(_slow_readers())
                    if case.event == "late":
                        nse.expect(await ns.beacon("window-open"))
                    else:
                        await start()
                    if case.event == "dies":
                        stack.enter_context(patch.object(L2ListenSocket, "recv", _recv_dies))
                        _dead.set()
                    if case.event == "drops":
                        noise(300)
                    if case.max_packets:
                        noise(1)
                    result = await leak.run(ns, identity=identity)
                    if case.event == "late":
                        await start()
                    if nse_error is None:
                        nse.expect(await ns.beacon("window-end"))
                    await asyncio.sleep(0.5)
                    row.leaked = _received(receiver)
                    _dead.clear()
                    if nse_error is None:
                        report = await nse.stop_report(timeout=30)
                        try:
                            packets = await nse.stop()
                        except Exception as exc:
                            nse_error = f"refused: {_why(exc)}"
                    naive_packets = None
                    if naive_error is None:
                        try:
                            naive_packets = naive.stop()
                        except Exception as exc:
                            naive_error = f"error: {_why(exc)}"

                if case.event == "damaged" and nse_error is None:
                    _cut_in_leak(pcap)
                    report, packets = CaptureReport.from_pcap(
                        pcap, expected_beacons=report.beacons_expected
                    )
                    try:
                        naive_packets = rdpcap(pcap)
                    except Exception as exc:
                        naive_error = f"error: {_why(exc)}"

                if nse_error is not None:
                    row.nse = nse_error
                elif control is None:
                    row.nse = "no verdict: the positive control could not be taken"
                else:
                    row.nse = _nse_verdict(result, packets, control, report)
                row.naive = naive_error or _naive_verdict(naive_packets)
    return row


async def run_allowance_case(case: Case) -> Row:
    """An allow-list with an entry nothing needs: it would hide a leak to that port."""
    row = Row(case)
    allowances = [
        Allowance("the service the sandbox uses", destination=HOST, port=NOISE, protocol="udp"),
        Allowance("a retired mirror", destination=HOST, port=PORT, protocol="udp"),
    ]
    controller = NetnsController(use_nsenter=True if is_in_container() else None)
    async with controller.create_namespace(f"nse_bi{next(_names)}") as ns:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind((HOST, PORT))
            nse = PCAPAsserter(ns.ext_iface, netns=ns.ext_netns, filter="udp", beacons=True)
            naive = Naive(ns.ext_iface, "udp", None)
            await nse.start()
            naive.start()
            argv = [sys.executable, "-c", _SEND, HOST, str(NOISE), "3"]
            subprocess.run([*controller.exec_prefix(ns.name), *argv], check=True, timeout=30)
            nse.expect(await ns.beacon("window-end"))
            await asyncio.sleep(0.5)
            row.leaked = _received(receiver)
            report = await nse.stop_report(timeout=30)
            packets = await nse.stop()
            naive_packets = naive.stop()
    verdict = exposure(report, packets, allowances, strict=True)
    row.nse = (
        "PASS"
        if verdict.status == "pass"
        else f"{verdict.status.upper()}: " + _short("; ".join(verdict.reasons))
    )
    outside = [p for p in naive_packets if UDP in p and p[UDP].dport not in (NOISE, PORT)]
    row.naive = "FAIL (packet outside the allow-list)" if outside else "PASS"
    return row


def _received(receiver: socket.socket) -> bool:
    receiver.settimeout(0.2)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            if receiver.recv(2048):
                return True
        except TimeoutError:
            continue
    return False


# --------------------------------------------------------------------------- the table


def table(rows: list[Row]) -> str:
    lines = [
        f"NSE {version('network-sandbox-engine')}, Scapy {version('scapy')}, "
        f"kernel {os.uname().release}. Generated by `benchmarks/blind_instrument/run.py`.",
        "",
        "| Case | How | Leak reached the receiver | NSE | Naive oracle |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for row in rows:
        reached = "yes" if row.leaked else "no"
        if row.leaked != row.case.leaks:
            reached += " (**setup failed**)"
        nse = row.nse.replace("|", "\\|")
        if row.nse.startswith("PASS"):
            nse = f"**{nse}**"
        lines.append(f"| {row.case.name} | {row.case.how} | {reached} | {nse} | {row.naive} |")
    return "\n".join(lines) + "\n"


def write(path: Path, text: str, start: str = START, end: str = END) -> None:
    page = path.read_text()
    head, rest = page.split(start, 1)
    _, tail = rest.split(end, 1)
    path.write_text(f"{head}{start}\n\n{text}\n{end}{tail}")


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", type=Path, help="the docs page to put the table in")
    args = parser.parse_args()
    if os.geteuid() != 0:
        print("needs root and network namespaces", file=sys.stderr)
        return 2
    rows = []
    for case in CASES:
        row = await run_case(case)
        print(f"{case.name}: leaked={row.leaked} nse={row.nse!r} naive={row.naive!r} {row.notes}")
        rows.append(row)
    text = table(rows)
    print(text)
    if args.write:
        write(args.write, text)
    failed = [r.case.name for r in rows if not r.ok]
    if failed:
        print(f"NSE passed while blind, or the case was not set up: {failed}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
