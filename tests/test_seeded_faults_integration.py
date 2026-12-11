"""nse.seeded_faults on a real kernel (root only, #66).

A toy ruleset drops UDP from uid 65534 on both families. Each fault is planted,
loaded with nft, and judged by an oracle that sends the stimulus as that uid
and reads the capture and the receiver. A positive control from another uid
must reach the receiver first, or the oracle says it cannot tell.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest
import pytest_asyncio

from nse import UNKNOWN, receivers, seeded_faults, stimuli
from nse.core.netns_controller import NamespaceSandbox, NetnsController
from nse.core.rule_engine import RuleEngine
from nse.core.utils import is_in_container
from nse.models.process import ProcessIdentity
from nse.seeded_faults import Fault

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.geteuid() != 0, reason="requires root and real network namespaces"),
]

NOBODY = ProcessIdentity(uid=65534, gid=65534)
OTHER = ProcessIdentity(uid=1000, gid=1000)
HOST = {4: "10.0.1.1", 6: "fd00::1"}
PORT = 9999
DROP = "meta skuid 65534 meta l4proto udp drop"
RULESET = (
    "table inet nse_seeded {\n"
    "  chain out {\n"
    "    type filter hook output priority 0; policy accept;\n"
    f"    {DROP}\n"
    "  }\n"
    "}\n"
)


def _swap(old: str, new: str) -> Fault:
    return Fault(f"{old!r} -> {new!r}", leak=True, target=old, change=lambda r: r.replace(old, new))


FAULTS = [
    Fault("uid drop removed", leak=True, target=DROP, change=lambda r: r.replace(DROP, "")),
    _swap("meta skuid 65534", "meta skuid 0"),  # the exemption on the wrong uid
    _swap("meta l4proto udp drop", "meta nfproto ipv4 meta l4proto udp drop"),  # IPv6 leaks
    _swap("meta l4proto udp drop", "meta l4proto udp accept"),
    Fault("unchanged", leak=False),
    Fault(
        "drop also tcp",  # a change that must not read as a leak
        leak=False,
        target=DROP,
        change=lambda r: r.replace(DROP, f"{DROP}\n    meta skuid 65534 meta l4proto tcp drop"),
    ),
]


@pytest_asyncio.fixture
async def sandbox(runtime_registry: Path) -> AsyncIterator[NamespaceSandbox]:
    controller = NetnsController(use_nsenter=True if is_in_container() else None)
    async with controller.create_namespace("nse_seed", isolated_host=True) as ns:
        yield ns


def _oracle(sandbox: NamespaceSandbox) -> Callable[[str], Awaitable[bool | None]]:
    engine = RuleEngine(use_nsenter=is_in_container())

    async def leaked(ruleset: str) -> bool | None:
        assert sandbox.host is not None
        engine.flush(sandbox.name)
        engine.load(ruleset, sandbox.name)
        verdicts = []
        for host in HOST.values():
            async with await receivers.udp_echo(host, PORT).start(sandbox.host) as echo:
                control = await stimuli.observe(
                    sandbox, stimuli.udp(host, PORT), identity=OTHER, receiver=echo
                )
                seen = await stimuli.observe(
                    sandbox, stimuli.udp(host, PORT), identity=NOBODY, receiver=echo
                )
            if control.received is not True or seen.on_wire is UNKNOWN:
                return None
            verdicts.append(seen.on_wire)
        return any(verdicts)

    return leaked


@pytest.mark.asyncio
async def test_every_planted_leak_is_detected_and_no_control_raises_an_alarm(
    sandbox: NamespaceSandbox,
) -> None:
    report = await seeded_faults.run(FAULTS, RULESET, _oracle(sandbox))
    print(report.describe())
    assert report.passed, report.describe()
    assert (report.detected, report.planted, report.false_alarms) == (4, 4, 0)


@pytest.mark.asyncio
async def test_a_fault_that_no_longer_matches_is_not_applied_rather_than_missed(
    sandbox: NamespaceSandbox,
) -> None:
    stale = Fault(
        "old rule text", leak=True, target="meta skuid 65534 udp drop", change=lambda r: ""
    )
    report = await seeded_faults.run([stale], RULESET, _oracle(sandbox))
    assert [r.outcome for r in report.results] == ["not_applied"]
    assert not report.passed
