"""Every public name is used by a test through its public import path (#69).

The declared API (``tests/data/api-3.0.0.json``) is the requirement for the
API: a name a test reaches only through an internal module could break on its
public path unseen. This reads every test file and fails on a public name no
test imports or uses through the public path, unless it is in
``NOT_YET_USED``. That list may only shrink: a listed name that a test now
uses fails too, so it comes off the list.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import nse
from nse import classifier, receivers, stimuli, streams
from nse.core import beacons
from nse.formats import beacon

TESTS = Path(__file__).parent
API = json.loads((TESTS / "data" / "api-3.0.0.json").read_text())

#: Public names with no test through their public path yet (2026-12-11).
#: Mostly types a function returns and constants; take one off when a test uses it.
NOT_YET_USED = {
    "nse.BootClock",
    "nse.Correlation",
    "nse.ManagedProcess",
    "nse.MappedTime",
    "nse.PacketClass",
    "nse.Receiver",
    "nse.ShapeAbsence",
    "nse.ShapeCheck",
    "nse.Window",
    "nse.agents",
    "nse.formats",
    "nse.classifier.Fragment",
    "nse.classifier.LINKTYPE_ETHERNET",
    "nse.classifier.LINKTYPE_IPV6",
    "nse.classifier.PacketClass",
    "nse.classifier.ShapeAbsence",
    "nse.classifier.ShapeCheck",
    "nse.core.beacons.CLOCKED_VERSION",
    "nse.core.beacons.FILTER",
    "nse.core.beacons.VERSION",
    "nse.formats.beacon.CLOCKED_VERSION",
    "nse.formats.beacon.FILTER",
    "nse.formats.beacon.MIN_FRAME",
    "nse.formats.beacon.VERSION",
    "nse.formats.pcap.PcapContents",
    "nse.receivers.Receiver",
    "nse.seeded_faults.Outcome",
    "nse.seeded_faults.SeededReport",
    "nse.seeded_faults.SeededResult",
    "nse.stimuli.Window",
}


def test_a_name_exported_twice_is_one_object() -> None:
    """The root package and the compatibility modules re-export, never copy."""
    pairs = [
        (nse.Observation, stimuli.Observation),
        (nse.Stimulus, stimuli.Stimulus),
        (nse.observe, stimuli.observe),
        (nse.observe_window, stimuli.observe_window),
        (nse.ReceiverSpec, receivers.ReceiverSpec),
        (nse.ReceiverStartError, receivers.ReceiverStartError),
        (nse.RunningStream, streams.RunningStream),
        (nse.correlate, streams.correlate),
        (nse.classify, classifier.classify),
        (nse.check_shape, classifier.check_shape),
        (nse.shape_absent, classifier.shape_absent),
        (nse.beacons, beacons),
        (beacon.BeaconFrame, beacons.BeaconFrame),
        (beacon.MAGIC, beacons.MAGIC),
        (beacon.MAX_LABEL_BYTES, beacons.MAX_LABEL_BYTES),
        (beacon.clocked_frame, beacons.clocked_frame),
        (beacon.decode, beacons.decode),
    ]
    assert [a is b for a, b in pairs] == [True] * len(pairs)


def _used() -> set[str]:
    """``module.name`` for each public name a test imports or reads through a public path."""
    used = set()
    for path in TESTS.glob("*.py"):
        tree = ast.parse(path.read_text())
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    if node.module in API:
                        used.add(f"{node.module}.{alias.name}")
                    if f"{node.module}.{alias.name}" in API:
                        aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in API:
                        aliases[alias.asname or alias.name] = alias.name
        for node in ast.walk(tree):
            chain: list[str] = []
            while isinstance(node, ast.Attribute):
                chain.insert(0, node.attr)
                node = node.value
            if not chain or not isinstance(node, ast.Name) or node.id not in aliases:
                continue
            module = aliases[node.id]
            for part in chain:
                if f"{module}.{part}" not in API:
                    used.add(f"{module}.{part}")
                    break
                module = f"{module}.{part}"
    return used


def test_every_public_name_is_used_through_its_public_path() -> None:
    declared = {f"{m}.{n}" for m, names in API.items() for n in names if not n.startswith("__")}
    used = _used() & declared
    unused = declared - used - NOT_YET_USED
    assert not unused, f"public names no test uses through the public path: {sorted(unused)}"
    now_used = NOT_YET_USED & used
    assert not now_used, f"used now, take them off NOT_YET_USED: {sorted(now_used)}"
    assert declared >= NOT_YET_USED, sorted(NOT_YET_USED - declared)
