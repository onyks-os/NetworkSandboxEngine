# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Send one packet shape through a raw IP socket, as whoever runs this.

NSE runs this inside a sandbox as the identity under test, which needs
``CAP_NET_RAW``: the firewall sees the packets as that identity's, in its output
hook. The argument is a JSON plan (see ``nse.stimuli``)::

    {"family": 4, "host": ..., "port": ..., "payload": <hex>, "source_port": ...,
     "shape": {"name": "fragments" | "extension_header" | "tcp_flags" | "ip_protocol",
               ...its options}}

It builds the whole IP packet (or the fragments) itself: the source address is
the one the kernel would pick for *host*, read from a connected UDP socket that
sends nothing. It prints one JSON line with the same report keys as the
stimulus agent, plus ``packets`` (how many were sent).

Every packet of a shape carries the payload (the probe marker) somewhere in
its bytes, so a capture can find each one by its probe ID: both fragments of a
fragmented datagram carry it, and the first fragment is never smaller than the
second, so that a sender that reassembles and fragments again cuts it the same
way.

Standard library only: NSE's tests import this module to check what it builds.
"""

from __future__ import annotations

import errno
import json
import random
import socket
import struct
import sys
import time
from typing import Any

FRAGMENT_DATA = 48  # bytes of the datagram in each fragment (a multiple of 8)
OVERLAP = 16  # bytes the second of two overlapping fragments rewrites
TCP_FLAG_BITS = {
    "F": 0x01,
    "S": 0x02,
    "R": 0x04,
    "P": 0x08,
    "A": 0x10,
    "U": 0x20,
    "E": 0x40,
    "C": 0x80,
}
HOP_BY_HOP, ROUTING, FRAGMENT, DESTINATION_OPTIONS = 0, 43, 44, 60
EXTENSION_HEADERS = {
    "hop_by_hop": HOP_BY_HOP,
    "routing": ROUTING,
    "destination_options": DESTINATION_OPTIONS,
}
GRE_PROTOCOL = 0x88B5  # IEEE local experimental: what a GRE probe says it carries
TCP, UDP, GRE, SCTP = 6, 17, 47, 132


# ------------------------------------------------------------------ checksums


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total: int = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _crc32c_table() -> list[int]:
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC32C = _crc32c_table()


def crc32c(data: bytes) -> int:
    """CRC-32C (Castagnoli), SCTP's checksum (RFC 9260, appendix A)."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32C[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def pseudo_header(family: int, source: str, destination: str, protocol: int, length: int) -> bytes:
    if family == 4:
        return (
            socket.inet_pton(socket.AF_INET, source)
            + socket.inet_pton(socket.AF_INET, destination)
            + struct.pack("!BBH", 0, protocol, length)
        )
    return (
        socket.inet_pton(socket.AF_INET6, source)
        + socket.inet_pton(socket.AF_INET6, destination)
        + struct.pack("!I3xB", length, protocol)
    )


# ------------------------------------------------------------- upper layers


def udp(family: int, source: str, destination: str, sport: int, dport: int, data: bytes) -> bytes:
    length = 8 + len(data)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    value = checksum(pseudo_header(family, source, destination, UDP, length) + header + data)
    return struct.pack("!HHHH", sport, dport, length, value or 0xFFFF) + data


def tcp_flags(flags: str) -> int:
    value = 0
    for letter in flags:
        if letter not in TCP_FLAG_BITS:
            raise ValueError(f"unknown TCP flag {letter!r} (use {''.join(TCP_FLAG_BITS)})")
        value |= TCP_FLAG_BITS[letter]
    return value


def tcp(
    family: int,
    source: str,
    destination: str,
    sport: int,
    dport: int,
    flags: str,
    data: bytes,
    seq: int,
) -> bytes:
    bits = tcp_flags(flags)
    ack = seq ^ 0x5A5A5A5A if bits & TCP_FLAG_BITS["A"] else 0
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, bits, 1024, 0, 0)
    value = checksum(
        pseudo_header(family, source, destination, TCP, 20 + len(data)) + header + data
    )
    return header[:16] + struct.pack("!H", value) + header[18:] + data


def sctp(sport: int, dport: int, data: bytes, tag: int) -> bytes:
    """A common header and one DATA chunk (B and E set) carrying *data*."""
    chunk = struct.pack("!BBHIHHI", 0, 0x03, 16 + len(data), 1, 0, 0, 0) + data
    chunk += b"\x00" * (-len(chunk) % 4)
    packet = struct.pack("!HHII", sport, dport, tag, 0) + chunk
    return packet[:8] + struct.pack("<I", crc32c(packet)) + packet[12:]


def gre(data: bytes) -> bytes:
    """A GRE header (RFC 2784, no options) saying it carries EtherType 0x88B5."""
    return struct.pack("!HH", 0, GRE_PROTOCOL) + data


# ------------------------------------------------------------------ IP


def ipv4(
    source: str,
    destination: str,
    protocol: int,
    payload: bytes,
    *,
    ident: int,
    offset: int = 0,
    more: bool = False,
) -> bytes:
    flags = (0x2000 if more else 0) | (offset // 8)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        ident,
        flags,
        64,
        protocol,
        0,
        socket.inet_pton(socket.AF_INET, source),
        socket.inet_pton(socket.AF_INET, destination),
    )
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload


def ipv6(source: str, destination: str, next_header: int, payload: bytes) -> bytes:
    return (
        struct.pack("!IHBB", 6 << 28, len(payload), next_header, 64)
        + socket.inet_pton(socket.AF_INET6, source)
        + socket.inet_pton(socket.AF_INET6, destination)
        + payload
    )


def ip(
    family: int, source: str, destination: str, protocol: int, payload: bytes, ident: int
) -> bytes:
    if family == 4:
        return ipv4(source, destination, protocol, payload, ident=ident)
    return ipv6(source, destination, protocol, payload)


def extension_header(name: str, next_header: int) -> bytes:
    """Eight bytes of *name*: options are one PadN; a routing header is type 0
    with no segments left, which a node processes as if it were absent."""
    if name == "routing":
        return struct.pack("!BBBB4x", next_header, 0, 0, 0)
    return struct.pack("!BBBB4x", next_header, 0, 1, 4)


# ------------------------------------------------------------------ shapes


def _padded(marker: bytes, size: int) -> bytes:
    return (marker + b"\x00" * size)[:size]


def fragments(plan: dict[str, Any], source: str, ident: int) -> list[bytes]:
    """A UDP datagram cut in two, each fragment holding the marker.

    The first fragment is the UDP header and 40 bytes; the second, 48 bytes,
    starts where the first ends. With ``overlapping`` it starts 16 bytes
    earlier, over different bytes: the datagram's length and checksum are
    those of the second fragment winning. ``only`` sends just one of them.
    """
    shape = plan["shape"]
    family, host, marker = plan["family"], plan["host"], bytes.fromhex(plan["payload"])
    first_data = _padded(marker, FRAGMENT_DATA - 8)
    second = _padded(marker, FRAGMENT_DATA)
    offset = FRAGMENT_DATA - (OVERLAP if shape.get("overlapping") else 0)
    datagram = udp(
        family, source, host, plan["source_port"], plan["port"], first_data[: offset - 8] + second
    )
    first = datagram[:8] + first_data
    parts = [(0, first, True), (offset, second, False)]
    if shape.get("only") == "first":
        parts = parts[:1]
    elif shape.get("only") == "non_first":
        parts = parts[1:]
    if family == 4:
        return [
            ipv4(source, host, UDP, data, ident=ident, offset=at, more=more)
            for at, data, more in parts
        ]
    return [
        ipv6(source, host, FRAGMENT, struct.pack("!BBHI", UDP, 0, at | int(more), ident) + data)
        for at, data, more in parts
    ]


def build(
    plan: dict[str, Any], source: str, *, ident: int | None = None, seq: int | None = None
) -> list[bytes]:
    """The packets *plan* asks for, from *source*."""
    shape = plan["shape"]
    family, host, marker = plan["family"], plan["host"], bytes.fromhex(plan["payload"])
    sport, dport = plan.get("source_port") or 0, plan.get("port") or 0
    ident = random.randrange(1, 1 << 16 if family == 4 else 1 << 32) if ident is None else ident
    name = shape["name"]
    if name == "fragments":
        return fragments(plan, source, ident)
    if name == "extension_header":
        if family != 6:
            raise ValueError("extension headers are IPv6")
        payload = extension_header(shape["header"], UDP) + udp(
            family, source, host, sport, dport, marker
        )
        return [ipv6(source, host, EXTENSION_HEADERS[shape["header"]], payload)]
    if name == "tcp_flags":
        seq = random.randrange(1 << 32) if seq is None else seq
        segment = tcp(family, source, host, sport, dport, shape["flags"], marker, seq)
        return [ip(family, source, host, TCP, segment, ident)]
    if name == "ip_protocol":
        protocol = shape["ip_protocol"]
        if protocol == SCTP:
            body = sctp(sport, dport, marker, ident or 1)
        elif protocol == GRE:
            body = gre(marker)
        else:
            body = marker
        return [ip(family, source, host, protocol, body, ident)]
    raise ValueError(f"unknown shape {name!r}")


# ------------------------------------------------------------------ sending


def sockaddr(family: int, host: str, port: int) -> Any:
    """*host*, *port* as the kernel needs them: a scope (``fe80::1%eth0``) becomes its index."""
    return socket.getaddrinfo(host, port, family_constant(family), 0, 0, socket.AI_NUMERICHOST)[0][
        4
    ]


class HelperError(OSError):
    """The socket that looks up the source address could not be created or bound."""


def source_address(family: int, target: Any) -> str:
    """The address the kernel picks toward *target*, a :func:`sockaddr` (nothing is sent).

    :class:`HelperError` when the helper socket itself is not to be had: that
    says nothing about the path.
    """
    try:
        probe = socket.socket(family_constant(family), socket.SOCK_DGRAM)
    except OSError as exc:
        raise HelperError(exc.errno, str(exc)) from exc
    with probe:
        try:
            probe.bind(("0.0.0.0" if family == 4 else "::", 0))
        except OSError as exc:  # out of ports: connect() would report it as its own failure
            raise HelperError(exc.errno, str(exc)) from exc
        probe.connect(target)
        return str(probe.getsockname()[0])


def family_constant(family: int) -> int:
    return socket.AF_INET if family == 4 else socket.AF_INET6


def run(plan: dict[str, Any]) -> dict[str, Any]:
    family, host = plan["family"], plan["host"]
    report: dict[str, Any] = {
        "outcome": "sent",
        "stage": None,
        "errno": None,
        "error": None,
        "packets": 0,
    }
    try:
        target = sockaddr(family, host, plan.get("port") or 9)
    except socket.gaierror as exc:  # its scope is no interface here: nothing was tried
        return {
            **report,
            "outcome": "could_not_run",
            "stage": "connect",
            "errno": exc.errno,
            "error": str(exc),
        }
    try:
        source = source_address(family, target)
    except HelperError as exc:
        return {
            **report,
            "outcome": "could_not_run",
            "stage": "socket",
            "errno": exc.errno,
            "error": str(exc),
        }
    except OSError as exc:
        return {
            **report,
            "outcome": "refused",
            "stage": "connect",
            "errno": exc.errno,
            "error": str(exc),
        }
    report["source"] = [source, plan.get("source_port") or 0]
    packets = build({**plan, "host": target[0]}, source)  # the header holds no scope
    try:
        sock = socket.socket(family_constant(family), socket.SOCK_RAW, socket.IPPROTO_RAW)
    except OSError as exc:
        return {
            **report,
            "outcome": "could_not_run",
            "stage": "socket",
            "errno": exc.errno,
            "error": str(exc),
        }
    with sock:
        report["sent_at"] = time.time()
        report["sent_monotonic"] = time.monotonic()
        for packet in packets:
            try:
                sock.sendto(packet, (target[0], 0, *target[2:]))
            except OSError as exc:
                report.update(outcome="refused", stage="send", errno=exc.errno, error=str(exc))
                break
            report["packets"] += 1
    report["ended_monotonic"] = time.monotonic()
    return report


def _undumpable() -> None:
    """Keep code with this process's UID out of it (/proc/<pid>/fd, ptrace): it reports verdicts."""
    import ctypes

    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE, 0
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")
    # A tracer attached before that call stays attached: refuse to report through it.
    with open("/proc/self/status") as status:
        tracer = next((line.split()[1] for line in status if line.startswith("TracerPid:")), "0")
    if tracer != "0":
        raise PermissionError(errno.EPERM, f"process {tracer} is tracing this one")


def main(argv: list[str]) -> int:
    try:
        _undumpable()
        plan = json.loads(argv[1])
        report = run(plan)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        print(json.dumps({"event": "error", "error": repr(exc)}), flush=True)
        return 1
    print(json.dumps(report), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
