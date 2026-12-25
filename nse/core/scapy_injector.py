# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
ScapyInjector: forge and inject raw packets into a network namespace.
"""

from __future__ import annotations

import logging
import subprocess
import sys
from collections.abc import Iterable
from ipaddress import ip_address
from typing import TYPE_CHECKING

from nse.core.paths import resolve

if TYPE_CHECKING:
    from nse.models.test_request import PacketSpec

logger = logging.getLogger("nse.core.scapy_injector")


#: The sandbox and the server of the default networks.
_DEFAULT_INSIDE = ("10.0.0.2", "fd00::2", "10.0.2.2", "fd00:2::2")


class ScapyInjector:
    """Build and inject a packet described by a PacketSpec into a netns."""

    def __init__(
        self, use_nsenter: bool = False, *, inside: Iterable[str] = _DEFAULT_INSIDE
    ) -> None:
        """*inside*: the addresses (a prefix length is ignored) behind the injection
        link. A packet from one of them is sent from that end, not from the host's."""
        self.use_nsenter = use_nsenter
        self.inside = frozenset(ip_address(address.split("/")[0]) for address in inside)

    def inject(
        self,
        spec: PacketSpec,
        netns_name: str,
        veth_host: str,
        veth_peer: str,
        host_netns: str | None = None,
    ) -> None:
        """
        Construct and send a packet matching *spec* inside or into *netns_name*.

        Args:
            spec:        The packet to forge.
            netns_name:  Namespace owning *veth_peer*.
            veth_host:   Interface the packet is sent from.
            veth_peer:   Interface inside *netns_name*.
            host_netns:  Namespace owning *veth_host*, or None when it is in the
                         root namespace. The caller knows this; it used to be
                         guessed from the interface name and the guess produced a
                         namespace ("nse_router_<suffix>") that never existed, so
                         the MAC lookup could only ever fail.
        """
        logger.info(
            "Injecting %s packet: %s -> %s (netns=%s)",
            spec.protocol.upper(),
            spec.src_ip,
            spec.dst_ip,
            netns_name,
        )

        try:
            host_ns = host_netns
            host_mac = mac_address(veth_host, host_ns, self.use_nsenter)
            peer_mac = mac_address(veth_peer, netns_name, self.use_nsenter)
        except Exception as exc:
            logger.error("Failed to retrieve MAC addresses: %s", exc)
            raise RuntimeError(f"Failed to retrieve MAC addresses: {exc}") from exc

        # A source inside the sandbox is outgoing (Netns -> Host); any other is
        # incoming (Host -> Netns).
        is_incoming = ip_address(spec.src_ip) not in self.inside

        if is_incoming and host_netns is not None:
            # Incoming from an isolated host endpoint: the host interface lives
            # in its own namespace, so the frame is sent from inside it.
            self._inject_in_netns(spec, host_netns, veth_host, host_mac, peer_mac)
        elif is_incoming:
            # Incoming: Host -> Netns.
            # Src MAC = host, Dst MAC = peer. Send on host interface.
            src_mac = host_mac
            dst_mac = peer_mac
            inject_interface = veth_host

            try:
                logger.debug(
                    "Performing in-process L2 injection on host interface %s",
                    inject_interface,
                )
                from scapy.all import (  # type: ignore[attr-defined]
                    ICMP,
                    IP,
                    TCP,
                    UDP,
                    Ether,
                    ICMPv6EchoRequest,
                    IPv6,
                    conf,
                    sendp,
                )

                conf.verb = 0

                proto = spec.protocol.lower()
                src_port = spec.src_port or 12345
                dst_port = spec.dst_port or 80

                # Formulate Layer 4 packet payload
                is_ipv6 = ":" in spec.src_ip
                if proto == "tcp":
                    tcp_flags_str = "".join(spec.tcp_flags) if spec.tcp_flags else ""
                    l4 = TCP(sport=src_port, dport=dst_port, flags=tcp_flags_str)
                elif proto == "udp":
                    l4 = UDP(sport=src_port, dport=dst_port)
                elif proto == "icmp":
                    l4 = ICMPv6EchoRequest() if is_ipv6 else ICMP()
                else:
                    l4 = TCP(sport=src_port, dport=dst_port)

                if is_ipv6:
                    l3 = IPv6(src=spec.src_ip, dst=spec.dst_ip)
                else:
                    l3 = IP(src=spec.src_ip, dst=spec.dst_ip)

                pkt = Ether(src=src_mac, dst=dst_mac) / l3 / l4
                sendp(pkt, iface=inject_interface, verbose=False)
                logger.debug("In-process packet sent successfully: %s", pkt.summary())
            except Exception as exc:
                logger.error("In-process Scapy injection failed: %s", exc)
                raise RuntimeError(f"Packet injection failed: {exc}") from exc

        else:
            # Outgoing: Netns -> Host.
            # Src MAC = peer, Dst MAC = host. Send on peer interface from inside netns context.
            self._inject_in_netns(spec, netns_name, veth_peer, peer_mac, host_mac)

    def _inject_in_netns(
        self, spec: PacketSpec, netns_name: str, interface: str, src_mac: str, dst_mac: str
    ) -> None:
        """Send the frame on *interface* from a child process inside *netns_name*."""
        script = _build_scapy_script(
            spec=spec,
            interface=interface,
            src_mac=src_mac,
            dst_mac=dst_mac,
        )
        logger.debug("Running injection inside netns %s on interface %s", netns_name, interface)
        cmd = []
        if self.use_nsenter:
            cmd += [resolve("nsenter"), f"--net=/var/run/netns/{netns_name}", "--"]
        else:
            cmd += [resolve("ip"), "netns", "exec", netns_name]
        cmd += [
            sys.executable,
            "-I",
            "-c",
            script,
        ]  # -I: the working directory must not shadow scapy

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )

        if result.returncode != 0:
            logger.error("Scapy injection failed:\n%s", result.stderr)
            raise RuntimeError(f"Packet injection failed: {result.stderr.strip()}")

        logger.debug("Injection stdout: %s", result.stdout.strip())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def mac_address(interface: str, netns_name: str | None = None, use_nsenter: bool = False) -> str:
    """Retrieve the MAC address of a network interface (optionally in a netns)."""
    import re

    cmd = []
    if netns_name:
        if use_nsenter:
            cmd += [resolve("nsenter"), f"--net=/var/run/netns/{netns_name}", "--"]
        else:
            cmd += [resolve("ip"), "netns", "exec", netns_name]
    cmd += [resolve("ip"), "-o", "link", "show", "dev", interface]

    result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=10.0)
    m = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", result.stdout)
    if not m:
        raise RuntimeError(
            f"Could not parse MAC address for interface {interface} from: {result.stdout}"
        )
    return m.group(1)


def _build_scapy_script(spec: PacketSpec, interface: str, src_mac: str, dst_mac: str) -> str:
    """
    Build a self-contained Python/Scapy one-liner script.
    """
    proto = spec.protocol.lower()
    src_ip = spec.src_ip or "10.0.0.1"
    dst_ip = spec.dst_ip or "10.0.0.2"
    src_port = spec.src_port or 12345
    dst_port = spec.dst_port or 80
    is_ipv6 = ":" in src_ip

    tcp_flags_str = ""
    if spec.tcp_flags:
        tcp_flags_str = "".join(spec.tcp_flags)

    if proto == "tcp":
        l4 = f"TCP(sport={src_port}, dport={dst_port}, flags={tcp_flags_str!r})"
    elif proto == "udp":
        l4 = f"UDP(sport={src_port}, dport={dst_port})"
    elif proto == "icmp":
        l4 = "ICMPv6EchoRequest()" if is_ipv6 else "ICMP()"
    else:
        l4 = f"TCP(sport={src_port}, dport={dst_port})"

    l3_class = "IPv6" if is_ipv6 else "IP"

    script = f"""
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest, sendp, conf
conf.verb = 0
pkt = Ether(src={src_mac!r}, dst={dst_mac!r}) / {l3_class}(src={src_ip!r}, dst={dst_ip!r}) / {l4}
sendp(pkt, iface={interface!r})
print("Packet sent:", pkt.summary())
"""
    return script
