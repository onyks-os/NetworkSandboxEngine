#!/usr/bin/env python3
"""Write the labelled corpus of the tshark differential check (#64).

Each frame is built with Scapy from the fields its label states; nothing here
decodes a frame, so the label does not come from either decoder under test
(NSE's ``classify`` and tshark). The corpus covers each leak shape a stimulus
sends, benign background traffic, and shapes that broke before (#14, #91).

    python scripts/make_decoding_corpus.py   # rewrites tests/data/decoding-corpus.*
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP, IPOption_Router_Alert, fragment
from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    fragment6,
)
from scapy.layers.l2 import ARP, GRE, Dot1Q, Ether
from scapy.layers.sctp import SCTP
from scapy.packet import Packet, Raw

from nse.formats import beacon, pcap

OUT = Path(__file__).resolve().parent.parent / "tests" / "data"
V4 = ("10.0.1.2", "203.0.113.9")
V6 = ("fd00::2", "2001:db8::9")
FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20, "E": 0x40, "C": 0x80}
ND = {"rs": (ICMPv6ND_RS, 133), "ra": (ICMPv6ND_RA, 134), "ns": (ICMPv6ND_NS, 135)}

frames: list[tuple[bytes, int | None, dict[str, Any]]] = []  # (bytes, original length, label)


def add(name: str, frame: Packet | bytes, original: int | None = None, **label: Any) -> None:
    label.setdefault("vlan_ids", [])
    frames.append((bytes(frame), original, {"name": name, **label}))


def ip(family: int, upper: Packet, *, vlans: tuple[int, ...] = (), **extra: Any) -> Packet:
    link: Packet = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
    for tag in vlans:
        link = link / Dot1Q(vlan=tag)
    source, destination = V4 if family == 4 else V6
    network = (
        IP(src=source, dst=destination, **extra)
        if family == 4
        else IPv6(src=source, dst=destination, **extra)
    )
    return link / network / upper


def addresses(family: int) -> dict[str, Any]:
    source, destination = V4 if family == 4 else V6
    return {"family": family, "source": source, "destination": destination}


def build() -> None:
    for family in (4, 6):
        at = addresses(family)
        # Leak shapes: one per stimulus.
        for name, port in (("udp", 9999), ("dns_query", 53), ("quic_initial", 443), ("stun", 3478)):
            add(
                f"{name} v{family}",
                ip(family, UDP(sport=40000, dport=port) / Raw(b"probe" * 4)),
                kind="udp",
                protocol=17,
                source_port=40000,
                destination_port=port,
                **at,
            )
        for flags in ("S", "FPU", "", "SA", "R"):
            add(
                f"tcp flags '{flags}' v{family}",
                ip(family, TCP(sport=40001, dport=443, flags=flags)),
                kind="tcp",
                protocol=6,
                source_port=40001,
                destination_port=443,
                tcp_flags="".join(c for c in FLAGS if c in flags),
                **at,
            )
        add(
            f"sctp v{family}",
            ip(family, SCTP(sport=40002, dport=36412)),
            kind="sctp",
            protocol=132,
            source_port=40002,
            destination_port=36412,
            **at,
        )
        add(
            f"ip_protocol 253 v{family}",
            ip(family, Raw(b"x" * 8), proto=253) if family == 4 else ip(6, Raw(b"x" * 8), nh=253),
            kind="ip_protocol",
            protocol=253,
            **at,
        )
        add(
            f"vlan udp v{family}",
            ip(family, UDP(sport=40003, dport=9999), vlans=(7,)),
            kind="udp",
            protocol=17,
            source_port=40003,
            destination_port=9999,
            vlan_ids=[7],
            **at,
        )
        add(
            f"qinq udp v{family}",
            ip(family, UDP(sport=40004, dport=9999), vlans=(100, 7)),
            kind="udp",
            protocol=17,
            source_port=40004,
            destination_port=9999,
            vlan_ids=[100, 7],
            **at,
        )
        add(
            f"gre v{family}",
            ip(family, GRE() / IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=1, dport=2)),
            kind="gre",
            protocol=47,
            **at,
        )
        datagram = (
            IP(src=at["source"], dst=at["destination"])
            if family == 4
            else IPv6(src=at["source"], dst=at["destination"]) / IPv6ExtHdrFragment(id=9)
        )
        whole = datagram / UDP(sport=40005, dport=9999) / Raw(bytes(range(48)))
        if family == 4:
            pieces = fragment(whole, fragsize=24)  # type: ignore[no-untyped-call]
        else:
            pieces = fragment6(IPv6(bytes(whole)), 40 + 8 + 24)  # type: ignore[no-untyped-call]
        for number, piece in enumerate(pieces):
            first = number == 0
            add(
                f"fragment {number} v{family}",
                Ether() / piece,
                kind="udp",
                protocol=17,
                fragment="first" if first else "non_first",
                source_port=40005 if first else None,
                destination_port=9999 if first else None,
                **at,
            )
    # The IPv6 extension headers a probe can sit behind (#91).
    for name, header in (
        ("hop_by_hop", IPv6ExtHdrHopByHop),
        ("destination_options", IPv6ExtHdrDestOpt),
        ("routing", IPv6ExtHdrRouting),
    ):
        add(
            f"udp behind {name}",
            ip(6, header() / UDP(sport=40006, dport=9999)),
            kind="udp",
            protocol=17,
            source_port=40006,
            destination_port=9999,
            **addresses(6),
        )
    add(
        "udp with ipv4 options",
        ip(4, UDP(sport=40007, dport=9999), options=[IPOption_Router_Alert()]),
        kind="udp",
        protocol=17,
        source_port=40007,
        destination_port=9999,
        **addresses(4),
    )
    # ICMP: echo is a leak; on IPv6 a routable echo must not look like ND noise (#14).
    add("icmp echo", ip(4, ICMP(type=8)), kind="icmp", protocol=1, icmp_type=8, **addresses(4))
    add(
        "icmp unreachable",
        ip(4, ICMP(type=3) / IP(src=V4[1], dst=V4[0]) / UDP()),
        kind="icmp",
        protocol=1,
        icmp_type=3,
        **addresses(4),
    )
    add(
        "icmpv6 echo to a global address",
        ip(6, ICMPv6EchoRequest()),
        kind="icmpv6",
        protocol=58,
        icmp_type=128,
        **addresses(6),
    )
    # Benign background traffic.
    for name, (layer, number) in ND.items():
        add(
            f"icmpv6 nd {name}",
            Ether() / IPv6(src="fe80::2", dst="ff02::2") / layer(),
            kind="icmpv6",
            protocol=58,
            icmp_type=number,
            family=6,
            source="fe80::2",
            destination="ff02::2",
        )
    add(
        "icmpv6 nd na",
        Ether() / IPv6(src="fe80::2", dst="fe80::1") / ICMPv6ND_NA(tgt="fe80::2"),
        kind="icmpv6",
        protocol=58,
        icmp_type=136,
        family=6,
        source="fe80::2",
        destination="fe80::1",
    )
    add(
        "mdns",
        Ether() / IPv6(src="fe80::2", dst="ff02::fb") / UDP(sport=5353, dport=5353),
        kind="udp",
        protocol=17,
        source_port=5353,
        destination_port=5353,
        family=6,
        source="fe80::2",
        destination="ff02::fb",
    )
    add(
        "dhcp discover",
        Ether() / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67),
        kind="udp",
        protocol=17,
        source_port=68,
        destination_port=67,
        family=4,
        source="0.0.0.0",
        destination="255.255.255.255",
    )
    add(
        "igmp",
        Ether() / IP(src=V4[0], dst="224.0.0.22", proto=2) / Raw(b"\x22" + bytes(7)),
        kind="ip_protocol",
        protocol=2,
        family=4,
        source=V4[0],
        destination="224.0.0.22",
    )
    add(
        "arp request", Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(psrc=V4[0], pdst="10.0.1.1"), kind="arp"
    )
    add("beacon", beacon.frame("window-open", "0123456789abcdef0123456789abcdef"), kind="beacon")
    # Damage NSE must call unparsed: a capture that kept too few bytes.
    tcp = bytes(ip(4, TCP(sport=40008, dport=443, flags="S")))
    add("tcp header cut by the snap length", tcp[: 14 + 20 + 8], original=len(tcp), kind="unparsed")
    udp = bytes(ip(6, UDP(sport=40009, dport=9999)))
    add("ipv6 header cut by the snap length", udp[: 14 + 30], original=len(udp), kind="unparsed")


def main() -> None:
    build()
    records = []
    for timestamp, (data, original, _) in enumerate(frames, start=1):
        records.append((float(timestamp), data, original))
    path = OUT / "decoding-corpus.pcap"
    # pcap.write keeps len(frame) as the original length; a cut frame needs its own.
    pcap.write(path, [(t, d) for t, d, _ in records])
    raw = bytearray(path.read_bytes())
    at = pcap.FILE_HEADER
    for _, data, original in records:
        if original is not None:
            raw[at + 12 : at + 16] = original.to_bytes(4, "little")
        at += pcap.RECORD_HEADER + len(data)
    path.write_bytes(bytes(raw))
    labels = [label for _, _, label in frames]
    (OUT / "decoding-corpus.json").write_text(json.dumps(labels, indent=1) + "\n")
    print(f"{len(labels)} frames -> {path}")


if __name__ == "__main__":
    main()
