"""Responses stay available but cannot be counted as additional stimuli."""

from __future__ import annotations

import pytest

from nse.cli.runner import evaluate_case, reduce_verdicts
from nse.core.trace_attribution import TraceAttribution, packet_matches
from nse.core.trace_harvester import _parse_line
from nse.models.test_request import PacketSpec
from nse.models.trace_event import TraceEvent


def hook(trace: str, body: str) -> TraceEvent:
    event = _parse_line(f'trace id {trace} inet nse_trace pre packet: iif "veth0" {body}')
    assert event is not None
    return event


def test_gateway_echo_response_is_retained_without_inflating_the_stimulus_count() -> None:
    packets = [
        PacketSpec(protocol="udp", src_ip="10.0.1.1", dst_ip="10.0.2.2", dst_port=port)
        for port in (53, 80)
    ]
    attribution = TraceAttribution(packets)
    events = []
    for trace, body, verdict in (
        ("a1", "ip saddr 10.0.1.1 ip daddr 10.0.2.2 udp sport 12345 udp dport 53", "ACCEPT"),
        ("a2", "ip saddr 10.0.2.2 ip daddr 10.0.1.1 udp sport 53 udp dport 12345", "DROP"),
        ("a3", "ip saddr 10.0.1.1 ip daddr 10.0.2.2 udp sport 12345 udp dport 80", "DROP"),
    ):
        for event in (
            hook(trace, body),
            TraceEvent(type="verdict", trace_id=trace, table="filter", verdict=verdict),
        ):
            attribution.observe(event)
            events.append(event)
    assert [e.packet_role for e in events] == [
        "stimulus",
        "stimulus",
        "response",
        "response",
        "stimulus",
        "stimulus",
    ]
    assert reduce_verdicts(events) == ["ACCEPT", "DROP"]
    assert evaluate_case("gateway", ["ACCEPT", "DROP"], events).passed
    # A missing or duplicated injected trace still fails the exact count gate.
    assert evaluate_case("missing", ["ACCEPT", "DROP", "DROP"], events).oracle_error
    extra = TraceEvent(
        type="verdict", trace_id="a4", table="filter", verdict="DROP", packet_role="stimulus"
    )
    assert evaluate_case("extra", ["ACCEPT", "DROP"], [*events, extra]).oracle_error


@pytest.mark.parametrize("protocol", ["udp", "tcp", "icmp"])
@pytest.mark.parametrize("ipv6", [False, True])
def test_tuple_matching_normalizes_ipv6_and_checks_ports_and_direction(
    protocol: str, ipv6: bool
) -> None:
    src, dst, layer = ("fd00::1", "fd00::2", "ip6") if ipv6 else ("192.0.2.1", "192.0.2.2", "ip")
    spec = PacketSpec(protocol=protocol, src_ip=src, dst_ip=dst)
    transport = (
        f"{protocol} sport 12345 {protocol} dport 80"
        if protocol != "icmp"
        else f"{'icmpv6' if ipv6 else 'icmp'} type echo-request"
    )
    event = hook("a1", f"{layer} saddr {src} {layer} daddr {dst} {transport}")
    assert packet_matches(event, spec)
    assert not packet_matches(event, spec, reverse=True)
    assert not packet_matches(TraceEvent(type="verdict"), spec)
    if protocol != "icmp":
        event.packet_dst_port = 81
        assert not packet_matches(event, spec)


def test_the_kernels_reset_after_an_accepted_syn_is_not_another_stimulus() -> None:
    """No socket sent the forged SYN, so its host answers the SYN/ACK with a reset,
    on the stimulus's own tuple."""
    tuple_ = "ip saddr 10.0.0.1 ip daddr 10.0.0.2 tcp sport 12345 tcp dport 80 tcp flags =="
    syn, reset = (
        hook("a1", f"{tuple_} syn tcp window 8192"),
        hook("a2", f"{tuple_} rst tcp window 0"),
    )
    spec = PacketSpec(protocol="tcp")
    assert packet_matches(syn, spec)
    assert not packet_matches(reset, spec)
    assert packet_matches(
        reset, PacketSpec(protocol="tcp", tcp_flags=["R"])
    )  # one that was asked for
    attribution = TraceAttribution([spec])
    attribution.observe(syn)
    attribution.observe(reset)
    assert attribution.stimuli == {"a1": (0,)}


def test_first_hook_attribution_survives_nat_and_missing_packet_fields() -> None:
    attribution = TraceAttribution([PacketSpec(protocol="udp")])
    first = hook("a1", "ip saddr 10.0.0.1 ip daddr 10.0.0.2 udp sport 12345 udp dport 80")
    attribution.observe(first)
    translated = hook("a1", "ip saddr 203.0.113.1 ip daddr 192.0.2.9 udp sport 12345 udp dport 80")
    attribution.observe(translated)
    assert translated.packet_role == "stimulus"
    background = hook("a2", "ip6 saddr fe80::1 ip6 daddr ff02::16 ip6 nexthdr 0")
    attribution.observe(background)
    assert background.packet_role == "background"
    unidentified = TraceEvent(type="verdict", trace_id="a3", verdict="DROP", table="filter")
    attribution.observe(unidentified)
    assert unidentified.packet_role is None
    attribution.observe(TraceEvent(type="error"))
    # An unclassified verdict is preserved in legacy reduction; never rounded
    # to a clean result simply because packet metadata was missing.
    assert reduce_verdicts([unidentified]) == ["DROP"]


@pytest.mark.parametrize(
    ("layer", "src", "dst", "icmp"),
    [("ip6", "fd00::1", "fd00::2", "icmpv6"), ("ip", "192.0.2.1", "192.0.2.2", "icmp")],
)
def test_icmp_traffic_other_than_the_echo_request_is_not_a_stimulus(
    layer: str, src: str, dst: str, icmp: str
) -> None:
    # A unicast neighbour solicitation (NUD probe) between the injected
    # addresses shares their tuple; the ipv6.yaml ruleset accepts it, so
    # counting it as a stimulus produced a fifth, nondeterministic ACCEPT.
    attribution = TraceAttribution([PacketSpec(protocol="icmp", src_ip=src, dst_ip=dst)])
    other = "nd-neighbor-solicit" if icmp == "icmpv6" else "timestamp-request"
    roles = {}
    for trace, body in (
        ("a1", f"{layer} saddr {src} {layer} daddr {dst} {icmp} type echo-request"),
        ("a2", f"{layer} saddr {src} {layer} daddr {dst} {icmp} type {other}"),
        ("a3", f"{layer} saddr {dst} {layer} daddr {src} {icmp} type echo-reply"),
    ):
        event = hook(trace, body)
        attribution.observe(event)
        roles[trace] = event.packet_role
    assert roles == {"a1": "stimulus", "a2": "background", "a3": "response"}
    assert list(attribution.stimuli) == ["a1"]


def _reuse_run(stimulus_trace: str, other_body: str) -> TraceAttribution:
    """A stimulus traced through two chains, then a second packet under *stimulus_trace*."""
    attribution = TraceAttribution([PacketSpec(protocol="udp", dst_port=53)])
    stimulus = "ip saddr 10.0.0.1 ip daddr 10.0.0.2 udp sport 12345 udp dport 53"
    for line in (
        f'trace id {stimulus_trace} inet nse_trace pre packet: iif "veth0" {stimulus}',
        f'trace id {stimulus_trace} ip filter input packet: iif "veth0" {stimulus}',
        f'trace id {stimulus_trace} inet nse_trace pre packet: iif "veth0" {other_body}',
    ):
        event = _parse_line(line)
        assert event is not None
        attribution.observe(event)
    return attribution


def test_a_stimulus_trace_id_reused_by_another_packet_is_an_oracle_problem() -> None:
    other = "ip6 saddr fe80::1 ip6 daddr ff02::2 icmpv6 type nd-router-solicit"
    attribution = _reuse_run("a1", other)
    assert attribution.reused == {"a1"}
    [problem] = attribution.reuse_problems()
    assert "a1" in problem
    assert "reused" in problem
    # Under a canary's trace id the stimulus's verdict is dropped with the canary's.
    assert "another packet" in attribution.reuse_problems(ignore={"a1"})[0]
    assert attribution.reuse_problems(ignore={"b2"}) == attribution.reuse_problems()


def test_one_packet_through_several_chains_is_not_a_reuse() -> None:
    attribution = TraceAttribution([PacketSpec(protocol="udp", dst_port=53)])
    body = "ip saddr 10.0.0.1 ip daddr 10.0.0.2 udp sport 12345 udp dport 53"
    for chain in ("nse_trace pre", "filter input", "filter forward"):
        event = hook("a1", body)
        event.table, event.chain = chain.split()
        attribution.observe(event)
    assert attribution.reused == set()
    assert attribution.reuse_problems() == []


def test_a_reused_background_trace_id_is_not_a_problem() -> None:
    attribution = TraceAttribution([PacketSpec(protocol="udp", dst_port=53)])
    body = "ip6 saddr fe80::1 ip6 daddr ff02::2 icmpv6 type nd-router-solicit"
    for _ in range(2):
        attribution.observe(hook("b1", body))
    assert attribution.reused == {"b1"}
    assert attribution.reuse_problems() == []  # its verdicts are never counted


def test_a_stimulus_given_the_id_of_a_background_packet_is_reported() -> None:
    attribution = TraceAttribution([PacketSpec(protocol="udp", dst_port=53)])
    background = "ip6 saddr fe80::1 ip6 daddr ff02::2 icmpv6 type nd-router-solicit"
    stimulus = "ip saddr 10.0.0.1 ip daddr 10.0.0.2 udp sport 12345 udp dport 53"
    for body in (background, background):
        event = _parse_line(f'trace id a1 inet nse_trace pre packet: iif "veth0" {body}')
        assert event is not None
        attribution.observe(event)
    assert attribution.reuse_problems() == []
    event = _parse_line(f'trace id a1 inet nse_trace pre packet: iif "veth0" {stimulus}')
    assert event is not None
    attribution.observe(event)
    [problem] = attribution.reuse_problems()
    assert "left out with that packet's" in problem
