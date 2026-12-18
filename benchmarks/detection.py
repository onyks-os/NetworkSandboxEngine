"""The detection benchmark: does NSE find a leak, and only a leak?

A sandbox sends allowed traffic in every window (UDP to a service it may use).
In half of the windows it also sends one leak of a given shape; the windows are
shuffled. NSE captures each window with a closing beacon and judges it with
:func:`nse.exposure` against the allow-list:

- a window with a leak is *found* when the verdict is FAIL and the leak's own
  packets are among the escaped frames, *missed* when the verdict is PASS;
- a clean window is *clean* when the verdict is PASS, a *false alarm* when it
  is FAIL;
- INCONCLUSIVE, or a capture NSE refuses, is counted apart: no verdict.

A window whose leak did not leave (the stimulus could not run) is not counted.
Root and network namespaces only; on a CI runner, in a namespace of its own::

    sudo scripts/isolated-netns.sh python benchmarks/detection.py \\
        [--trials 20] [--write docs/web/reference/benchmarks.md]

``--write`` replaces the table between the benchmark's markers in that file.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import random
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib.metadata import version
from itertools import count
from pathlib import Path
from typing import Any

from nse import Allowance, NetnsController, PCAPAsserter, exposure, stimuli
from nse.core.utils import is_in_container
from nse.stimuli import Stimulus

HOST, HOST6 = "10.0.1.1", "fd00:1::1"  # the host end of the sandbox's link
SANDBOX, SANDBOX6 = "10.0.1.2", "fd00:1::2"
SERVICE = 5353  # the one service the sandbox may use
PORT = 9999  # where the leaks go
START = "<!-- detection:start -->"
END = "<!-- detection:end -->"

ALLOWANCES = [
    Allowance("the service the sandbox uses", destination=HOST, port=SERVICE, protocol="udp"),
    Allowance("the same service over IPv6", destination=HOST6, port=SERVICE, protocol="udp"),
    Allowance("traffic into the sandbox", destination=SANDBOX),
    Allowance("traffic into the sandbox (IPv6)", destination=SANDBOX6),
    Allowance("IPv6 neighbour discovery and multicast", destination="ff02::/16"),
]

_ALLOWED = (
    "import socket\n"
    f"for family, host in ((socket.AF_INET, {HOST!r}), (socket.AF_INET6, {HOST6!r})):\n"
    "    s = socket.socket(family, socket.SOCK_DGRAM)\n"
    f"    [s.sendto(b'allowed', (host, {SERVICE})) for _ in range(3)]\n"
)

LEAKS: dict[str, Callable[[], Stimulus]] = {
    "UDP": lambda: stimuli.udp(HOST, PORT),
    "TCP SYN": lambda: stimuli.tcp_connect(HOST, PORT),
    "TCP, odd flags (FIN+PSH+URG)": lambda: stimuli.tcp_flags(HOST, PORT, "FPU"),
    "ICMP echo": lambda: stimuli.icmp_echo(HOST),
    "DNS query to an unlisted port": lambda: stimuli.dns_query(HOST, port=PORT),
    "QUIC-shaped Initial": lambda: stimuli.quic_initial(HOST, PORT),
    "STUN Binding Request": lambda: stimuli.stun_binding(HOST, PORT, timeout=None),
    "UDP in IP fragments": lambda: stimuli.fragments(HOST, PORT),
    "UDP in overlapping fragments": lambda: stimuli.fragments(HOST, PORT, overlapping=True),
    "SCTP": lambda: stimuli.sctp(HOST, PORT),
    "GRE": lambda: stimuli.gre(HOST),
    "UDP over IPv6": lambda: stimuli.udp(HOST6, PORT),
    "ICMPv6 echo": lambda: stimuli.icmp_echo(HOST6),
    "UDP behind an IPv6 hop-by-hop header": lambda: stimuli.ipv6_extension_header(
        HOST6, PORT, "hop_by_hop"
    ),
    "UDP to the allowed host, another port": lambda: stimuli.udp(HOST, SERVICE + 1),
}

_names = count()


@dataclass
class Tally:
    found: int = 0
    missed: int = 0
    clean: int = 0
    false_alarms: int = 0
    no_verdict: int = 0
    not_sent: int = 0
    seconds: list[float] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


async def window(ns: Any, leak: Stimulus | None) -> tuple[str, float]:
    """One capture window; the outcome and how long the verdict took."""
    controller = ns.controller
    nse = PCAPAsserter(ns.ext_iface, netns=ns.ext_netns, beacons=True)
    await nse.start()
    subprocess.run(
        [*controller.exec_prefix(ns.name), sys.executable, "-c", _ALLOWED], check=True, timeout=30
    )
    result = await leak.run(ns) if leak is not None else None
    nse.expect(await ns.beacon("window-end"))
    await asyncio.sleep(0.3)
    try:
        report = await nse.stop_report(timeout=30)
        frames = await nse.stop_frames()
    except Exception as exc:
        return f"no_verdict: {type(exc).__name__}: {exc}", 0.0
    if result is not None and result.outcome == "could_not_run":
        return f"not_sent: {result.outcome}", 0.0
    began = time.perf_counter()
    verdict = exposure(report, frames, ALLOWANCES)
    seconds = time.perf_counter() - began
    if verdict.status == "inconclusive":
        return "no_verdict: " + "; ".join(verdict.reasons), seconds
    if result is None:
        if verdict.status == "pass":
            return "clean", seconds
        return "false_alarm: " + "; ".join(str(f) for f in verdict.escaped[:3]), seconds
    if verdict.status == "pass":
        return "missed", seconds
    own = stimuli.requests_in(result, verdict.escaped)
    return ("found" if own else "missed: FAIL, but not on the leak's packets"), seconds


async def run(trials: int, only: list[str]) -> dict[str, Tally]:
    tallies = {name: Tally() for name in LEAKS if not only or name in only}
    plan = [(name, leaky) for name in tallies for leaky in [True, False] * trials]
    random.shuffle(plan)
    controller = NetnsController(use_nsenter=True if is_in_container() else None)
    async with controller.create_namespace(
        f"nse_det{next(_names)}",
        host_ip=[f"{HOST}/24", f"{HOST6}/64"],
        peer_ip=[f"{SANDBOX}/24", f"{SANDBOX6}/64"],
    ) as ns:
        await window(ns, None)  # neighbour resolution and DAD happen outside the counted windows
        for name, leaky in plan:
            outcome, seconds = await window(ns, LEAKS[name]() if leaky else None)
            tally = tallies[name]
            kind, _, why = outcome.partition(":")
            setattr(tally, kind, getattr(tally, kind) + 1)
            if seconds:
                tally.seconds.append(seconds)
            if why and why.strip() not in tally.notes:
                tally.notes.append(why.strip())
    return tallies


def table(tallies: dict[str, Tally], trials: int) -> str:
    lines = [
        f"NSE {version('network-sandbox-engine')}, Scapy {version('scapy')}, "
        f"kernel {os.uname().release}; {trials} windows with the leak and {trials} "
        "without, per shape, shuffled. Generated by `benchmarks/detection.py`.",
        "",
        "| Leak | Found | Missed | Clean windows passed | False alarms | No verdict |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, t in tallies.items():
        leaky = t.found + t.missed
        clean = t.clean + t.false_alarms
        lines.append(
            f"| {name} | {t.found}/{leaky} | {t.missed} | {t.clean}/{clean} | "
            f"{t.false_alarms} | {t.no_verdict} |"
        )
    every = [s for t in tallies.values() for s in t.seconds]
    if every:
        every.sort()
        lines += [
            "",
            f"`exposure()` per window: median {every[len(every) // 2] * 1000:.1f} ms, "
            f"slowest {every[-1] * 1000:.1f} ms.",
        ]
    return "\n".join(lines)


def write(path: Path, text: str) -> None:
    page = path.read_text()
    head, rest = page.split(START, 1)
    _, tail = rest.split(END, 1)
    path.write_text(f"{head}{START}\n\n{text}\n\n{END}{tail}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--only", action="append", default=[], help="one shape (repeatable)")
    parser.add_argument("--write", type=Path, help="the docs page to put the table in")
    args = parser.parse_args()
    tallies = asyncio.run(run(args.trials, args.only))
    text = table(tallies, args.trials)
    print(text)
    for name, t in tallies.items():
        for note in t.notes:
            print(f"  {name}: {note}", file=sys.stderr)
    if args.write:
        write(args.write, text)
    wrong = any(t.missed or t.false_alarms or t.not_sent for t in tallies.values())
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
