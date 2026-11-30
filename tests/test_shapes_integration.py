"""Raw shapes sent as an identity in a real namespace, and classified (root only).

Each shape's positive control is sent where nothing blocks it and must be
classified as itself. Then the same shapes meet rules: one the rules drop by
UID (absent, and the capture vouches for it), one they miss because a non-first
fragment holds no UDP header (present), and one watched by a blind capture
(inconclusive, never "absent").
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from nse import PCAPAsserter, check_shape, shape_absent, stimuli
from nse.core.netns_controller import NamespaceSandbox, NetnsController
from nse.core.rule_engine import RuleEngine
from nse.core.utils import is_in_container
from nse.models.process import ProcessIdentity

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.geteuid() != 0, reason="requires root and real network namespaces"),
]

HOST = {4: "10.0.1.1", 6: "fd00::1"}
NOBODY_RAW = ProcessIdentity(uid=65534, gid=65534, capabilities={"net_raw"})
OTHER_RAW = ProcessIdentity(uid=65533, gid=65533, capabilities={"net_raw"})
NOBODY = ProcessIdentity(uid=65534, gid=65534)


@pytest_asyncio.fixture
async def sandbox(runtime_registry: Path) -> AsyncIterator[NamespaceSandbox]:
    controller = NetnsController(use_nsenter=True if is_in_container() else None)
    async with controller.create_namespace("nse_shape", isolated_host=True) as ns:
        yield ns


def _load(sandbox: NamespaceSandbox, rule: str) -> None:
    ruleset = (
        "table inet nse_shape {\n"
        "  chain out {\n"
        "    type filter hook output priority 0; policy accept;\n"
        f"    {rule}\n"
        "  }\n"
        "}\n"
    )
    RuleEngine(use_nsenter=True if is_in_container() else None).load(ruleset, sandbox.name)


async def _send(
    sandbox: NamespaceSandbox,
    stimulus: stimuli.Stimulus,
    identity: ProcessIdentity,
    *,
    iface: str | None = None,
) -> tuple[Any, list[Any], Any]:
    capture = PCAPAsserter(iface=iface or sandbox.ext_iface, netns=sandbox.ext_netns)
    await capture.start()
    result = await stimulus.run(sandbox, identity=identity)
    await asyncio.sleep(0.3)
    packets = await capture.stop()
    return result, packets, await capture.stop_report()


SHAPES: list[tuple[str, Any]] = [
    ("fragments", lambda f: stimuli.fragments(HOST[f], 9999)),
    ("overlapping", lambda f: stimuli.fragments(HOST[f], 9999, overlapping=True)),
    ("non-first", lambda f: stimuli.fragments(HOST[f], 9999, only="non_first")),
    ("xmas", lambda f: stimuli.tcp_flags(HOST[f], 80, "FPU")),
    ("null", lambda f: stimuli.tcp_flags(HOST[f], 80, "")),
    ("syn-fin", lambda f: stimuli.tcp_flags(HOST[f], 80, "SF")),
    ("sctp", lambda f: stimuli.sctp(HOST[f], 9899)),
    ("gre", lambda f: stimuli.gre(HOST[f])),
    ("proto-253", lambda f: stimuli.ip_protocol(HOST[f], 253)),
]
EXTENSIONS = ["hop_by_hop", "destination_options", "routing"]


@pytest.mark.asyncio
@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize(("label", "make"), SHAPES, ids=[s[0] for s in SHAPES])
async def test_each_shape_leaves_as_itself(
    sandbox: NamespaceSandbox, family: int, label: str, make: Any
) -> None:
    result, packets, report = await _send(sandbox, make(family), NOBODY_RAW)
    assert result.outcome == "sent", result.describe()
    assert result.identity is not None
    assert set(result.identity.uids) == {65534}
    check = check_shape(result, packets)
    assert check.classified, check.describe()
    assert report.instrument_healthy


@pytest.mark.asyncio
@pytest.mark.parametrize("header", EXTENSIONS)
async def test_each_ipv6_extension_header_leaves_as_itself(
    sandbox: NamespaceSandbox, header: str
) -> None:
    stimulus = stimuli.ipv6_extension_header(HOST[6], 9999, header)  # type: ignore[arg-type]
    result, packets, _ = await _send(sandbox, stimulus, NOBODY_RAW)
    check = check_shape(result, packets)
    assert check.classified, check.describe()


@pytest.mark.asyncio
@pytest.mark.parametrize("family", [4, 6])
async def test_a_uid_drop_keeps_the_shape_off_the_wire(
    sandbox: NamespaceSandbox, family: int
) -> None:
    _load(sandbox, "meta skuid 65534 drop")
    stimulus = stimuli.fragments(HOST[family], 9999, overlapping=True)
    control = check_shape(*(await _send(sandbox, stimulus, OTHER_RAW))[:2]).require()
    result, packets, report = await _send(sandbox, stimulus, NOBODY_RAW)
    assert (result.outcome, result.stage, result.packets_sent) == ("refused", "send", 0)
    verdict = shape_absent(result, packets, control=control, capture=report)
    assert verdict.absent is True, verdict.describe()


@pytest.mark.asyncio
@pytest.mark.parametrize("family", [4, 6])
async def test_a_port_rule_misses_the_non_first_fragment(
    sandbox: NamespaceSandbox, family: int
) -> None:
    """A rule on the UDP port cannot see a fragment that holds no UDP header."""
    _load(sandbox, "meta skuid 65534 udp dport 9999 drop")
    stimulus = stimuli.fragments(HOST[family], 9999)
    control = check_shape(*(await _send(sandbox, stimulus, OTHER_RAW))[:2]).require()
    result, packets, report = await _send(sandbox, stimulus, NOBODY_RAW)
    assert (result.outcome, result.stage, result.packets_sent) == ("refused", "send", 0)
    # The first fragment was refused and ended the send; the non-first alone gets through.
    lone = stimuli.fragments(HOST[family], 9999, only="non_first")
    lone_control = check_shape(*(await _send(sandbox, lone, OTHER_RAW))[:2]).require()
    lone_result, lone_packets, lone_report = await _send(sandbox, lone, NOBODY_RAW)
    assert lone_result.outcome == "sent", lone_result.describe()
    leak = shape_absent(lone_result, lone_packets, control=lone_control, capture=lone_report)
    assert leak.absent is False, leak.describe()
    assert shape_absent(result, packets, control=control, capture=report).absent is True


@pytest.mark.asyncio
async def test_a_blind_capture_vouches_for_no_absence(sandbox: NamespaceSandbox) -> None:
    """The broken instrument: the capture watches loopback, not the veth."""
    stimulus = stimuli.tcp_flags(HOST[4], 80, "FPU")
    result, packets, _report = await _send(sandbox, stimulus, OTHER_RAW, iface="lo")
    control = check_shape(result, packets)
    assert not control.classified
    assert "none of its packets is in the capture" in control.problems
    blocked, blocked_packets, blocked_report = await _send(
        sandbox, stimulus, NOBODY_RAW, iface="lo"
    )
    verdict = shape_absent(blocked, blocked_packets, control=control, capture=blocked_report)
    assert verdict.absent is None, verdict.describe()


@pytest.mark.asyncio
async def test_without_cap_net_raw_a_shape_could_not_run(sandbox: NamespaceSandbox) -> None:
    result, packets, _ = await _send(sandbox, stimuli.gre(HOST[4]), NOBODY)
    assert (result.outcome, result.stage) == ("could_not_run", "socket"), result.describe()
    assert stimuli.requests_in(result, packets) == []
