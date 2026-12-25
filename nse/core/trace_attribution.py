"""Attribute traces before NAT while retaining responses and background events."""

from __future__ import annotations

import re
from collections.abc import Collection
from ipaddress import ip_address
from typing import Literal

from nse.models.test_request import PacketSpec
from nse.models.trace_event import TraceEvent

_ICMP_TYPE = re.compile(r"\bicmp(?:v6)? type (\S+)")

_TCP_FLAGS = re.compile(r"\btcp flags (?:== )?([^0-9]*?)(?= tcp | @|$)")


def _is_foreign_reset(event: TraceEvent, spec: PacketSpec) -> bool:
    """A reset *spec* did not ask for: the kernel's own, closing the handshake a
    forged SYN began. It has the stimulus's tuple and is no stimulus."""
    flags = _TCP_FLAGS.search(event.raw_message or "")
    return flags is not None and "rst" in flags.group(1) and "R" not in (spec.tcp_flags or ())


def packet_matches(event: TraceEvent, spec: PacketSpec, *, reverse: bool = False) -> bool:
    source, destination = (spec.dst_ip, spec.src_ip) if reverse else (spec.src_ip, spec.dst_ip)
    if (
        not event.packet_src_ip
        or not event.packet_dst_ip
        or ip_address(event.packet_src_ip) != ip_address(source)
        or ip_address(event.packet_dst_ip) != ip_address(destination)
        or event.packet_protocol != spec.protocol
    ):
        return False
    if spec.protocol == "icmp":
        # The injector sends echo requests only. Neighbour Discovery between
        # the same two addresses (a unicast NUD probe, for instance) shares
        # their tuple and would otherwise count as a further stimulus.
        icmp_type = _ICMP_TYPE.search(event.raw_message or "")
        return reverse or icmp_type is None or icmp_type.group(1) == "echo-request"
    if spec.protocol == "tcp" and not reverse and _is_foreign_reset(event, spec):
        return False
    sport, dport = spec.src_port or 12345, spec.dst_port or 80
    if reverse:
        sport, dport = dport, sport
    return (event.packet_src_port, event.packet_dst_port) == (sport, dport)


class TraceAttribution:
    def __init__(self, packets: list[PacketSpec]) -> None:
        self.packets = packets
        self.roles: dict[str, Literal["stimulus", "response", "background"]] = {}
        #: Trace id -> indices of the packets its first hook matches. Identical
        #: packets cannot be told apart, so a trace may match several.
        self.stimuli: dict[str, tuple[int, ...]] = {}
        #: Trace ids that entered one base chain twice. The kernel derives a
        #: trace id from the skb's address, which is soon reused: a packet
        #: enters each base chain once, so a second entry is another packet.
        self.reused: set[str] = set()
        #: Trace ids of another packet that a stimulus was then given: its verdict
        #: is lost under them.
        self.lost: set[str] = set()
        self._entered: dict[str, set[tuple[str | None, str | None, str | None]]] = {}

    def observe(self, event: TraceEvent) -> None:
        if not event.trace_id:
            return
        if event.type == "hook":
            chain = (event.family, event.table, event.chain)
            entered = self._entered.setdefault(event.trace_id, set())
            if chain in entered:
                self.reused.add(event.trace_id)
                if self.roles.get(event.trace_id) != "stimulus" and any(
                    packet_matches(event, packet) for packet in self.packets
                ):
                    self.lost.add(event.trace_id)
            entered.add(chain)
        if event.trace_id not in self.roles and event.packet_src_ip and event.packet_dst_ip:
            # The first hook precedes user NAT chains. Later hooks may expose
            # translated addresses; they must inherit, not replace, attribution.
            role: Literal["stimulus", "response", "background"] = "background"
            matched = tuple(
                index for index, packet in enumerate(self.packets) if packet_matches(event, packet)
            )
            if matched:
                role = "stimulus"
                self.stimuli[event.trace_id] = matched
            elif any(packet_matches(event, packet, reverse=True) for packet in self.packets):
                role = "response"
            self.roles[event.trace_id] = role
        event.packet_role = self.roles.get(event.trace_id)

    def reuse_problems(self, ignore: Collection[str] = ()) -> list[str]:
        """Why a stimulus's verdict cannot be trusted: another packet shared its trace id.

        Its events would be counted as the stimulus's, and a DROP of the other
        packet would read as the stimulus's. Or they would be left out with the
        other packet's: under the trace id of a canary (those in *ignore*), or
        of a packet that is not a stimulus.
        """
        lost = self.lost | {trace_id for trace_id in self.stimuli if trace_id in ignore}
        return [
            f"trace id {trace_id} of a stimulus also belongs to another packet: "
            "the stimulus's verdict was left out with that packet's"
            for trace_id in sorted(lost)
        ] + [
            f"trace id {trace_id} of a stimulus entered a chain twice: the kernel "
            "reused it for another packet, so the stimulus's verdict cannot be told "
            "apart from that packet's"
            for trace_id in sorted(self.reused)
            if trace_id in self.stimuli and trace_id not in ignore
        ]
