# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
Pydantic models for incoming test requests.
"""

from __future__ import annotations

import ipaddress
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

from nse.models.network_config import GatewayNetwork, SimpleNetwork

#: Different (protocol, destination port) pairs of one request.
MAX_LISTENERS = 256


class TopologyType(str, Enum):
    SIMPLE = "simple"
    GATEWAY = "gateway"


class PacketSpec(BaseModel):
    """Describes the packet to forge and inject."""

    protocol: Literal["tcp", "udp", "icmp"] = Field(
        description="Layer 4 protocol.",
        examples=["tcp"],
    )
    src_ip: str = Field(
        default="10.0.0.1",
        description="Source IP address (IPv4 or IPv6).",
        examples=["192.168.1.10", "fd00::1"],
    )
    dst_ip: str = Field(
        default="10.0.0.2",
        description="Destination IP address (IPv4 or IPv6).",
        examples=["192.168.1.1", "fd00::2"],
    )
    src_port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description="Source port (TCP/UDP only).",
        examples=[54321],
    )
    dst_port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description="Destination port (TCP/UDP only).",
        examples=[80],
    )
    tcp_flags: list[str] = Field(
        default_factory=list,
        description="TCP flags to set, one letter each (e.g. ['S'] for SYN). Left out for "
        "a tcp packet, it is ['S'], a connection attempt; [] sets no flag.",
        examples=[["S"]],
    )

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address (must be IPv4 or IPv6): {v!r}") from exc
        return v

    @field_validator("tcp_flags")
    @classmethod
    def validate_tcp_flags(cls, flags: list[str]) -> list[str]:
        valid = {"F", "S", "R", "P", "A", "U", "E", "C"}
        for f in flags:
            if f.upper() not in valid:
                raise ValueError(f"Invalid TCP flag: {f!r}. Valid: {valid}")
        return [f.upper() for f in flags]

    @model_validator(mode="after")
    def default_tcp_flags(self) -> PacketSpec:
        # A segment without flags matches no rule on new connections: its DROP
        # would say nothing about whether the port is open.
        if self.protocol == "tcp" and "tcp_flags" not in self.model_fields_set:
            self.tcp_flags = ["S"]
        return self


class TestRequest(BaseModel):
    """Top-level body for POST /api/test."""

    __test__ = False

    rules: str = Field(
        description="Raw nftables ruleset text (passed verbatim to `nft -f`).",
        min_length=1,
        examples=[
            "table ip filter {\n  chain input {\n    type filter hook input priority 0;\n    tcp dport 22 accept\n    drop\n  }\n}"
        ],
    )
    packets: list[PacketSpec] = Field(
        description="Sequence of packets to forge and inject into the sandboxed namespace.",
        min_length=1,
    )
    topology: TopologyType = Field(
        default=TopologyType.SIMPLE,
        description="Sandbox network topology configuration.",
        examples=[TopologyType.SIMPLE],
    )
    network: SimpleNetwork | GatewayNetwork | None = Field(
        default=None,
        description="Optional explicit addresses; defaults depend on the topology.",
    )

    @field_validator("packets")
    @classmethod
    def limit_listeners(cls, packets: list[PacketSpec]) -> list[PacketSpec]:
        """Each protocol and port gets a listener, a process of its own that runs until the end."""
        ports = {(p.protocol, p.dst_port) for p in packets if p.dst_port}
        if len(ports) > MAX_LISTENERS:
            raise ValueError(
                f"{len(ports)} different destination ports: at most {MAX_LISTENERS} in one "
                "request, split it"
            )
        return packets

    @field_validator("network", mode="before")
    @classmethod
    def validate_network(cls, value: object, info: ValidationInfo) -> object:
        if value is None:
            return None
        model = (
            GatewayNetwork if info.data.get("topology") == TopologyType.GATEWAY else SimpleNetwork
        )
        return model.model_validate(value)
