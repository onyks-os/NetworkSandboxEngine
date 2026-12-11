"""NSE's decoding against tshark on a labelled corpus (#64).

Scapy cannot check NSE's decoding: NSE uses Scapy and would share its
mistakes. tshark is an independent decoder. Each frame of
``tests/data/decoding-corpus.pcap`` has a label written from the fields it was
built with (``scripts/make_decoding_corpus.py``); the label, NSE's
``classify`` and tshark must agree on every packet. A disagreement names who
departs from the other two.

Skips where tshark is missing; CI installs it and sets ``NSE_REQUIRE_TSHARK``,
so there it fails instead of skipping.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from nse import classify
from nse.formats import pcap

DATA = Path(__file__).parent / "data"
CORPUS = DATA / "decoding-corpus.pcap"
FIELDS = (
    "kind",
    "family",
    "source",
    "destination",
    "protocol",
    "source_port",
    "destination_port",
    "tcp_flags",
    "icmp_type",
    "fragment",
    "vlan_ids",
)
TSHARK_FIELDS = (
    "frame.protocols",
    "eth.type",
    "_ws.short",
    "vlan.id",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.flags.mf",
    "ip.frag_offset",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.nxt",
    "ipv6.hopopts.nxt",
    "ipv6.dstopts.nxt",
    "ipv6.routing.nxt",
    "ipv6.fraghdr.nxt",
    "ipv6.fraghdr.offset",
    "ipv6.fraghdr.more",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "udp.srcport",
    "udp.dstport",
    "sctp.srcport",
    "sctp.dstport",
    "icmp.type",
    "icmpv6.type",
)
TRANSPORTS = {"tcp", "udp", "sctp", "icmp", "icmpv6", "gre"}
IPV6_EXTENSIONS = {0, 43, 44, 60}
FLAG_LETTERS = "FSRPAUEC"  # bit 0 upwards, as NSE writes them


def _tshark() -> str:
    found = shutil.which("tshark")
    if found is None:
        if os.environ.get("NSE_REQUIRE_TSHARK"):
            pytest.fail("NSE_REQUIRE_TSHARK is set but tshark is not on PATH")
        pytest.skip("tshark is not installed: the differential check needs an independent decoder")
    return found


def _first(value: str) -> str | None:
    return value.split(",")[0] if value else None


def _number(value: str) -> int | None:
    first = _first(value)
    return int(first, 0) if first is not None else None


def _true(value: str) -> bool:
    return _first(value) in ("True", "1")


def _from_tshark(row: dict[str, str]) -> dict[str, Any]:
    """What tshark says a frame is, in NSE's terms."""
    tokens = row["frame.protocols"].split(":")
    view: dict[str, Any] = dict.fromkeys(FIELDS)
    view["vlan_ids"] = [int(v) for v in row["vlan.id"].split(",")] if row["vlan.id"] else []
    # shortcut: every cut frame in the corpus is cut inside its headers, so a
    # record tshark calls short is one NSE must call unparsed. A frame cut in its
    # payload would need tshark's per-layer truncation instead.
    if row["_ws.short"]:
        view["kind"] = "unparsed"
        return view
    if "arp" in tokens:
        view["kind"] = "arp"
        return view
    network = next((t for t in tokens if t in ("ip", "ipv6")), None)
    if network is None:
        ether = row["eth.type"].split(",")[-1]
        view["kind"] = "beacon" if int(ether, 16) == 0x88B5 else "unparsed"
        return view
    after = tokens[tokens.index(network) + 1 :]
    transport = next((t for t in after if not t.startswith("ipv6.")), None)
    if network == "ip":
        view.update(family=4, source=_first(row["ip.src"]), destination=_first(row["ip.dst"]))
        view["protocol"] = _number(row["ip.proto"])
        offset, more = _number(row["ip.frag_offset"]) or 0, _true(row["ip.flags.mf"])
    else:
        view.update(family=6, source=_first(row["ipv6.src"]), destination=_first(row["ipv6.dst"]))
        chain = (
            "ipv6.nxt",
            "ipv6.hopopts.nxt",
            "ipv6.dstopts.nxt",
            "ipv6.routing.nxt",
            "ipv6.fraghdr.nxt",
        )
        numbers = [_number(row[name]) for name in chain if row[name]]
        view["protocol"] = next(n for n in numbers if n not in IPV6_EXTENSIONS)
        offset, more = _number(row["ipv6.fraghdr.offset"]) or 0, _true(row["ipv6.fraghdr.more"])
    view["fragment"] = "non_first" if offset else ("first" if more else None)
    view["kind"] = transport if transport in TRANSPORTS else "ip_protocol"
    if view["fragment"] == "non_first":  # data only: no transport header to read
        view["kind"] = {6: "tcp", 17: "udp", 132: "sctp", 1: "icmp", 58: "icmpv6", 47: "gre"}.get(
            view["protocol"], "ip_protocol"
        )
        return view
    if transport in ("tcp", "udp", "sctp"):
        view["source_port"] = _number(row[f"{transport}.srcport"])
        view["destination_port"] = _number(row[f"{transport}.dstport"])
    if transport == "tcp":
        bits = _number(row["tcp.flags"]) or 0
        view["tcp_flags"] = "".join(c for i, c in enumerate(FLAG_LETTERS) if bits >> i & 1)
    if transport in ("icmp", "icmpv6"):
        view["icmp_type"] = _number(row[f"{transport}.type"])
    return view


def _from_nse(record: pcap.PcapRecord, link_type: int) -> dict[str, Any]:
    shape = classify(record.data, link_type=link_type)
    view = {name: getattr(shape, name) for name in FIELDS}
    view["vlan_ids"] = list(shape.vlan_ids)
    if shape.kind in ("arp", "beacon", "unparsed"):  # nothing else is read from them
        view = {**dict.fromkeys(FIELDS), "kind": shape.kind, "vlan_ids": view["vlan_ids"]}
    return view


def _from_label(label: dict[str, Any]) -> dict[str, Any]:
    return {name: label.get(name, [] if name == "vlan_ids" else None) for name in FIELDS}


def test_nse_and_tshark_agree_with_every_label() -> None:
    tshark = _tshark()
    labels = json.loads((DATA / "decoding-corpus.json").read_text())
    contents = pcap.read(CORPUS)
    assert contents.error is None, contents.error
    assert contents.link_type is not None
    assert len(contents.records) == len(labels)
    # The pcap goes in on stdin: Ubuntu's AppArmor profile keeps tshark out of the
    # runner's workspace.
    command = [tshark, "-r", "-", "-n", "-o", "ip.defragment:FALSE"]
    command += ["-o", "ipv6.defragment:FALSE", "-T", "fields", "-E", "occurrence=a"]
    command += [arg for name in TSHARK_FIELDS for arg in ("-e", name)]
    done = subprocess.run(
        command, input=CORPUS.read_bytes(), capture_output=True, check=False, timeout=60
    )
    assert done.returncode == 0, (
        f"tshark failed ({done.returncode}): {done.stderr.decode().strip()}"
    )
    out = done.stdout.decode()
    rows = [dict(zip(TSHARK_FIELDS, line.split("\t"), strict=True)) for line in out.splitlines()]
    assert len(rows) == len(labels)

    disagreements = []
    for record, label, row in zip(contents.records, labels, rows, strict=True):
        views = {
            "label": _from_label(label),
            "nse": _from_nse(record, contents.link_type),
            "tshark": _from_tshark(row),
        }
        for name in FIELDS:
            values = {who: view[name] for who, view in views.items()}
            if len({json.dumps(v) for v in values.values()}) == 1:
                continue
            odd = [w for w, v in values.items() if list(values.values()).count(v) == 1]
            wrong = odd[0] if len(odd) == 1 else "all three"
            disagreements.append(f"#{record.index} {label['name']}: {name} {values} -> {wrong}")
    assert not disagreements, "\n".join(disagreements)


def test_the_corpus_covers_what_it_claims() -> None:
    """Every kind NSE classifies has a frame; the shapes of #14 and #91 are there."""
    labels = json.loads((DATA / "decoding-corpus.json").read_text())
    kinds = {label["kind"] for label in labels}
    assert kinds >= {
        "udp",
        "tcp",
        "sctp",
        "icmp",
        "icmpv6",
        "gre",
        "ip_protocol",
        "arp",
        "beacon",
        "unparsed",
    }
    names = {label["name"] for label in labels}
    assert {"icmpv6 echo to a global address", "icmpv6 nd ra", "udp behind hop_by_hop"} <= names
