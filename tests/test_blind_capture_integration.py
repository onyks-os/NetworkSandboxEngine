"""Can a capture pass while it is blind? Issue #59 (root only).

Each test makes the capture blind in one way while a leak, a UDP datagram from
the sandbox that a receiver outside it confirms, crosses the sandbox's link.
It then reads the two verdict paths:

- the guarded one: the :class:`CaptureReport` (``window_complete``, beacons),
  which ``nse.classifier.shape_absent`` requires to be complete;
- the bare one: ``PCAPAsserter.stop()``, a list whose emptiness callers read as
  containment.

A capture that dies is covered by
``test_sniffer_integration.test_interface_removed_mid_capture_is_a_backend_failure``:
both paths refuse it.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from itertools import count
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from scapy.layers.inet import UDP

from nse import CaptureError, CaptureLimits, NetnsController, PCAPAsserter
from nse.core import sniffer
from nse.models.capture_report import CaptureReport

pytestmark = [
    pytest.mark.integration,
    pytest.mark.asyncio,
    pytest.mark.skipif(os.geteuid() != 0, reason="requires root and real network interfaces"),
]

LEAK = b"nse-leak"

_SEND = (
    "import socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
    "d=(sys.argv[1], int(sys.argv[2])); p=sys.argv[3].encode(); "
    "[s.sendto(p, d) for _ in range(int(sys.argv[4]))]"
)


@dataclass
class Window:
    report: CaptureReport
    packets: list[Any] | None  # None: stop() raised CaptureError
    leaked: bool  # the receiver outside the sandbox got the leak


def _carries_leak(packets: list[Any]) -> bool:
    return any(UDP in p and bytes(p[UDP].payload) == LEAK for p in packets)


def _received(receiver: socket.socket) -> bool:
    receiver.settimeout(0.2)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            if receiver.recv(2048) == LEAK:
                return True
        except TimeoutError:
            continue
    return False


#: Scapy caches an interface's index by name: a sandbox recreated under the same
#: name in this process could not be captured on, so each window gets its own.
_names = count()


async def _window(mode: str) -> Window:
    controller = NetnsController()
    async with controller.create_namespace(f"nse_blind{next(_names)}") as ns:
        host = ns._source_v4

        def send(port: int, payload: bytes, count: int = 1) -> None:
            argv = [sys.executable, "-c", _SEND, host, str(port), payload.decode(), str(count)]
            subprocess.run(
                [*controller.exec_prefix(ns.name), *argv],
                capture_output=True,
                check=True,
                timeout=30,
            )

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind((host, 0))
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            port = receiver.getsockname()[1]
            iface = ns.ext_iface
            options: dict[str, Any] = {"netns": ns.ext_netns}
            if mode in ("wrong_link", "wrong_link_unmarked"):
                iface, options = "lo", {}
            elif mode == "filter_excludes":
                options["filter"] = f"udp port {port + 1}"
            elif mode == "filter_admits_beacons":  # #14's case: the beacon passes, the leak not
                options.update(filter=f"udp port {port + 1}", beacons=True)
            elif mode == "limit_reached":
                options["limits"] = CaptureLimits(max_packets=1)
            asserter = PCAPAsserter(iface, **options)

            if mode == "late_start":  # the window opened before the capture did
                opening = await ns.beacon("window-open")
                send(port, LEAK)
                await asserter.start()
                asserter.expect(opening)
            elif mode == "kernel_drops":
                real_store = sniffer._CaptureLoop._store
                stalled: list[bool] = []

                def stall(self: Any, packet: Any, size: int) -> None:
                    if not stalled:  # the reader stalls once, long enough to fill the socket buffer
                        stalled.append(True)
                        time.sleep(1.5)
                    real_store(self, packet, size)

                real_open = sniffer._open_socket

                def small_buffer(name: str, bpf: str) -> Any:
                    sock = real_open(name, bpf)
                    sock.ins.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    return sock

                with (
                    patch.object(sniffer, "_open_socket", small_buffer),
                    patch.object(sniffer._CaptureLoop, "_store", stall),
                ):
                    await asserter.start()
                    send(port, b"noise", 300)
                    send(port, LEAK)
                    asserter.expect(await ns.beacon("window-end"))
                    report = await asserter.stop_report(timeout=30)
            else:
                await asserter.start()
                if mode == "limit_reached":
                    send(port, b"noise")  # takes the one packet the limit allows
                send(port, LEAK)

            if mode != "kernel_drops":
                if mode != "wrong_link_unmarked":
                    asserter.expect(await ns.beacon("window-end"))
                report = await asserter.stop_report()
            try:
                packets: list[Any] | None = await asserter.stop()
            except CaptureError:
                packets = None
            return Window(report, packets, _received(receiver))


#: Blind modes the capture's own report can tell, given the beacons a caller expects.
REPORTED = ["late_start", "wrong_link", "filter_excludes", "kernel_drops", "limit_reached"]


@pytest.mark.parametrize("mode", REPORTED)
async def test_the_report_calls_a_blind_window_incomplete(
    runtime_registry: Path, mode: str
) -> None:
    window = await _window(mode)
    assert window.leaked
    assert window.report.instrument_healthy  # nothing crashed: the instrument was blind
    assert window.report.window_complete is False, window.report


@pytest.mark.parametrize("mode", REPORTED)
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="#70: stop() returns a list for a window its own report calls incomplete",
)
async def test_stop_refuses_a_window_its_report_calls_incomplete(
    runtime_registry: Path, mode: str
) -> None:
    window = await _window(mode)
    assert window.leaked
    assert window.packets is None, (
        f"stop() returned {len(window.packets)} packet(s), the leak "
        f"{'among them' if _carries_leak(window.packets) else 'not among them'}"
    )


@pytest.mark.parametrize("mode", ["wrong_link_unmarked", "filter_admits_beacons"])
async def test_a_blind_window_only_a_positive_control_can_tell(
    runtime_registry: Path, mode: str
) -> None:
    """#71: with no beacon expected (or one the filter admits), the report vouches
    for a window that missed the leak: only a positive control of the leak's kind,
    which ``shape_absent`` requires, can tell."""
    window = await _window(mode)
    assert window.leaked
    assert window.report.window_complete is True
    assert window.packets is not None
    assert not _carries_leak(window.packets)
