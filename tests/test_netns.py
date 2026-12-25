# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
Tests for the NSE core headless library.

Mirrors the previous backend/tests/ suite, updated to import from the new
root-level nse/ package layout.

Integration tests (requiring root/netns/scapy) are gated behind pytest.mark.skipif.
"""

import asyncio
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from nse.core.netns_controller import NetnsController
from nse.core.paths import resolve
from nse.core.pipeline import parse_conntrack_line
from nse.core.rule_engine import RuleEngine, RuleValidationError
from nse.core.scapy_injector import ScapyInjector
from nse.core.sniffer import PCAPAsserter
from nse.core.trace_harvester import _parse_line as _parse_trace_line
from nse.models.test_request import PacketSpec, TestRequest, TopologyType
from nse.models.trace_event import TraceEvent

# Determine if running as root
IS_ROOT = os.geteuid() == 0


# ===========================================================================
# 1. NetnsController Tests
# ===========================================================================


@patch("nse.core.netns_controller._run")
def test_netns_lifecycle(mock_run: MagicMock, resource_kernel: None) -> None:
    controller = NetnsController()

    controller.create_netns("nse_test")
    mock_run.assert_any_call([resolve("ip"), "netns", "add", "nse_test"])
    assert "nse_test" in controller._active_ns

    controller.destroy_netns("nse_test")
    mock_run.assert_any_call([resolve("ip"), "netns", "del", "nse_test"])
    assert "nse_test" not in controller._active_ns


@patch("nse.core.netns_controller._run")
def test_create_veth_pair(mock_run: MagicMock, resource_kernel: None) -> None:
    controller = NetnsController(use_nsenter=False)
    controller.create_veth_pair("nse_test", "veth-host", "veth-nse", "10.0.0.1/24", "10.0.0.2/24")

    calls = [c[0][0] for c in mock_run.call_args_list]
    creation = next(command for command in calls if command[1:3] == ["link", "add"])
    assert creation[:4] == [resolve("ip"), "link", "add", "veth-host"]
    assert creation[6:11] == ["type", "veth", "peer", "name", "veth-nse"]
    assert creation[4] == creation[11] == "address"
    assert creation[5] != creation[12]
    for interface in ("veth-host", "veth-nse"):
        alias = next(
            command
            for command in calls
            if command[1:6] == ["link", "set", "dev", interface, "alias"]
        )
        assert alias[-1].startswith("nse:")
    assert [resolve("ip"), "link", "set", "veth-nse", "netns", "nse_test"] in calls
    assert [resolve("ip"), "addr", "add", "10.0.0.1/24", "dev", "veth-host"] in calls
    assert [resolve("ip"), "link", "set", "veth-host", "up"] in calls
    assert [
        resolve("ip"),
        "netns",
        "exec",
        "nse_test",
        resolve("ip"),
        "addr",
        "add",
        "10.0.0.2/24",
        "dev",
        "veth-nse",
    ] in calls


# ===========================================================================
# 2. RuleEngine Tests
# ===========================================================================


@patch("subprocess.run")
def test_rule_engine_validation_success(mock_run: MagicMock) -> None:
    engine = RuleEngine()
    mock_run.return_value = subprocess.CompletedProcess(
        args=[resolve("nft"), "--check", "-f", "dummy.nft"], returncode=0, stdout="", stderr=""
    )

    engine.validate("table ip filter {}")
    assert mock_run.called


@patch("subprocess.run")
def test_rule_engine_validation_failure(mock_run: MagicMock) -> None:
    engine = RuleEngine()
    mock_run.return_value = subprocess.CompletedProcess(
        args=[resolve("nft"), "--check", "-f", "dummy.nft"],
        returncode=1,
        stdout="",
        stderr="/tmp/rules_abc.nft:3:12-15: Error: syntax error, unexpected policy",
    )

    with pytest.raises(RuleValidationError) as exc_info:
        engine.validate("table ip filter {}")

    errors = exc_info.value.errors
    assert len(errors) == 1
    assert errors[0]["line"] == 3
    assert "syntax error" in errors[0]["message"]


# ===========================================================================
# 3. ScapyInjector Tests
# ===========================================================================


@patch("scapy.all.sendp")
@patch("nse.core.scapy_injector.mac_address")
def test_scapy_injector_incoming(mock_get_mac: MagicMock, mock_sendp: MagicMock) -> None:
    injector = ScapyInjector()

    mock_get_mac.side_effect = lambda dev, *args, **kwargs: {
        "veth-host": "00:11:22:33:44:55",
        "veth-nse": "66:77:88:99:aa:bb",
    }[dev]

    spec = PacketSpec(protocol="tcp", src_ip="10.0.0.1", dst_ip="10.0.0.2")
    injector.inject(spec, "nse_test", "veth-host", "veth-nse")

    mock_sendp.assert_called_once()
    pkt = mock_sendp.call_args[0][0]
    assert pkt.src == "00:11:22:33:44:55"
    assert pkt.dst == "66:77:88:99:aa:bb"
    assert mock_sendp.call_args[1]["iface"] == "veth-host"


@patch("nse.core.scapy_injector.mac_address")
@patch("subprocess.run")
def test_scapy_injector_outgoing(mock_run: MagicMock, mock_get_mac: MagicMock) -> None:
    injector = ScapyInjector()

    mock_get_mac.side_effect = lambda dev, *args, **kwargs: {
        "veth-host": "00:11:22:33:44:55",
        "veth-nse": "66:77:88:99:aa:bb",
    }[dev]

    spec = PacketSpec(protocol="tcp", src_ip="10.0.0.2", dst_ip="10.0.0.1")
    mock_run.return_value = subprocess.CompletedProcess(
        args=[], returncode=0, stdout="Packet sent:"
    )

    injector.inject(spec, "nse_test", "veth-host", "veth-nse")

    called_cmd = mock_run.call_args[0][0]
    assert called_cmd[:4] == [resolve("ip"), "netns", "exec", "nse_test"]


# ===========================================================================
# 4. TraceHarvester Parser Tests
# ===========================================================================


def test_parse_hook_line() -> None:
    line = 'trace id 1be8aad4 ip filter input packet: iif "veth-nse" ether saddr 00:11:22:33:44:55'
    event = _parse_trace_line(line)

    assert event is not None
    assert event.type == "hook"
    assert event.trace_id == "1be8aad4"
    assert event.family == "ip"
    assert event.table == "filter"
    assert event.chain == "input"
    assert event.hook == "veth-nse"


def test_parse_match_line() -> None:
    line = "trace id 1be8aad4 ip filter input rule 0x4 (handle 3) tcp dport 80 drop (verdict drop)"
    event = _parse_trace_line(line)

    assert event is not None
    assert event.type == "match"
    assert event.trace_id == "1be8aad4"
    assert event.rule_handle == 3
    assert event.rule_text == "tcp dport 80 drop"
    # Normalised to upper case, like every other verdict the parser emits.
    # It used to be passed through verbatim only on `match` events, so the same
    # verdict had two spellings depending on which line it came from.
    assert event.verdict == "DROP"


def test_parse_verdict_line() -> None:
    line = "trace id 1be8aad4 ip filter input verdict accept"
    event = _parse_trace_line(line)

    assert event is not None
    assert event.type == "verdict"
    assert event.trace_id == "1be8aad4"
    assert event.verdict == "ACCEPT"


# ===========================================================================
# 5. Conntrack Parsing Tests
# ===========================================================================


def test_parse_conntrack_line_tcp_established() -> None:
    line = "ipv4     2 tcp      6 115 ESTABLISHED src=10.0.1.1 dst=10.0.2.2 sport=54321 dport=80 src=10.0.2.2 dst=10.0.1.1 sport=80 dport=54321 [ASSURED] mark=0 use=1"
    parsed = parse_conntrack_line(line)
    assert parsed is not None
    assert parsed["proto"] == "TCP"
    assert parsed["state"] == "ESTABLISHED"
    assert parsed["src"] == "10.0.1.1"
    assert parsed["dst"] == "10.0.2.2"
    assert parsed["sport"] == 54321
    assert parsed["dport"] == 80


def test_parse_conntrack_line_tcp_syn_sent() -> None:
    line = "ipv4     2 tcp      6 120 SYN_SENT src=10.0.1.1 dst=10.0.2.2 sport=54321 dport=80 [UNREPLIED] src=10.0.2.2 dst=10.0.1.1 sport=80 dport=54321 mark=0 use=1"
    parsed = parse_conntrack_line(line)
    assert parsed is not None
    assert parsed["proto"] == "TCP"
    assert parsed["state"] == "SYN_SENT"


def test_parse_conntrack_line_udp() -> None:
    line = "ipv4     2 udp      17 29 src=10.0.1.1 dst=10.0.2.2 sport=54321 dport=53 src=10.0.2.2 dst=10.0.1.1 sport=53 dport=54321 mark=0 use=1"
    parsed = parse_conntrack_line(line)
    assert parsed is not None
    assert parsed["proto"] == "UDP"
    assert parsed["state"] == "ESTABLISHED"


def test_parse_conntrack_line_ipv6() -> None:
    line = "ipv6     10 tcp      6 115 ESTABLISHED src=fd00:1::1 dst=fd00:2::2 sport=54321 dport=80 src=fd00:2::2 dst=fd00:1::1 sport=80 dport=54321 [ASSURED] mark=0 use=1"
    parsed = parse_conntrack_line(line)
    assert parsed is not None
    assert parsed["proto"] == "TCP"
    assert parsed["src"] == "fd00:1::1"


# ===========================================================================
# 6. Model Validation Tests
# ===========================================================================


def test_ipv6_packet_spec_validation() -> None:
    spec = PacketSpec(
        protocol="tcp",
        src_ip="fd00:1::1",
        dst_ip="fd00:2::2",
        src_port=123,
        dst_port=456,
    )
    assert spec.src_ip == "fd00:1::1"
    assert spec.dst_ip == "fd00:2::2"

    with pytest.raises(ValueError):
        PacketSpec(protocol="tcp", src_ip="invalid-ip-string", dst_ip="10.0.0.2")


def test_topology_types() -> None:
    assert TopologyType.SIMPLE == "simple"
    assert TopologyType.GATEWAY == "gateway"

    req = TestRequest(
        rules="table ip filter {}",
        packets=[
            PacketSpec(protocol="tcp", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            PacketSpec(protocol="udp", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        ],
        topology=TopologyType.GATEWAY,
    )
    assert len(req.packets) == 2
    assert req.topology == TopologyType.GATEWAY


def test_trace_event_serialisation() -> None:
    import json

    event = TraceEvent(
        type="verdict",
        trace_id="abcd1234",
        family="ip",
        table="filter",
        chain="input",
        verdict="DROP",
        timestamp=1700000000.0,
    )
    data = json.loads(event.model_dump_json())
    assert data["type"] == "verdict"
    assert data["verdict"] == "DROP"


# ===========================================================================
# 7. Gateway Topology Setup
# ===========================================================================


@patch("nse.core.netns_controller._run")
def test_create_gateway_topology(mock_run: MagicMock, resource_kernel: None) -> None:
    controller = NetnsController(use_nsenter=False)
    controller.create_gateway_topology(
        router_ns="nse_router_t1",
        server_ns="nse_server_t1",
        veth_host="vhr-t1",
        veth_router_host="vrh-t1",
        veth_router_server="vrs-t1",
        veth_server="veth-nse",
        host_v4="10.0.1.1/24",
        router_host_v4="10.0.1.2/24",
        router_server_v4="10.0.2.1/24",
        server_v4="10.0.2.2/24",
        host_v6="fd00:1::1/64",
        router_host_v6="fd00:1::2/64",
        router_server_v6="fd00:2::1/64",
        server_v6="fd00:2::2/64",
    )

    calls = [c[0][0] for c in mock_run.call_args_list]
    assert [resolve("ip"), "netns", "add", "nse_router_t1"] in calls
    assert [resolve("ip"), "netns", "add", "nse_server_t1"] in calls
    assert [
        resolve("ip"),
        "netns",
        "exec",
        "nse_router_t1",
        resolve("sysctl"),
        "-w",
        "net.ipv4.ip_forward=1",
    ] in calls


# ===========================================================================
# 9. PCAPAsserter Mocked Tests (Non-Root)
# ===========================================================================


@patch("nse.core.netns_controller._run")
@pytest.mark.asyncio
async def test_create_namespace_lifecycle_mocked(
    mock_run: MagicMock, resource_kernel: None
) -> None:
    controller = NetnsController()

    controller.create_veth_pair = MagicMock()
    controller.create_netns = MagicMock()
    controller._cleanup_run = MagicMock()

    async with controller.create_namespace("mock_ttp") as ns:
        assert ns.name == "mock_ttp"
        assert ns.ext_iface.startswith("vhr-")
        assert ns.peer_iface.startswith("vrh-")
        assert len(ns.ext_iface) == len(ns.peer_iface) == 15

        with patch("asyncio.create_subprocess_exec") as mock_exec:
            mock_proc = MagicMock()
            fut = asyncio.Future()
            fut.set_result((b"output", b""))
            mock_proc.communicate = MagicMock(return_value=fut)
            mock_proc.returncode = 0
            mock_exec.return_value = mock_proc

            res = await ns.exec("echo hello")
            assert res.returncode == 0
            assert res.stdout == b"output"

    controller._cleanup_run.assert_called_once()


@patch("nse.core.netns_controller.warn_if_filtered")
@patch("nse.core.netns_controller._run")
@pytest.mark.asyncio
async def test_isolated_host_keeps_every_command_out_of_nses_namespace(
    mock_run: MagicMock, warn: MagicMock, resource_kernel: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nse.core.resource_network import NetworkResources, RouteInfo

    # A host route over the sandbox subnet: irrelevant once the endpoint is isolated.
    monkeypatch.setattr(
        NetworkResources, "routes", lambda self, v: [RouteInfo(dst="10.0.1.0/24", dev="eth0")]
    )
    controller = NetnsController(use_nsenter=False)
    controller.create_netns = MagicMock()
    controller._create_owned_pair = MagicMock()
    controller._cleanup_run = MagicMock()
    in_host = [resolve("ip"), "netns", "exec", "nsh_iso"]
    in_sandbox = [resolve("ip"), "netns", "exec", "iso"]

    async with controller.create_namespace("iso", isolated_host=True) as ns:
        assert ns.ext_netns == "nsh_iso"
        assert ns.host is not None
        assert (ns.host.name, ns.host.ext_netns) == ("nsh_iso", "iso")
        assert (ns.host.ext_iface, ns.host.peer_iface) == (ns.peer_iface, ns.ext_iface)
        assert (ns._source_v4, ns.host._source_v4) == ("10.0.1.1", "10.0.1.2")

    assert [c.args[0] for c in controller.create_netns.call_args_list] == ["iso", "nsh_iso"]
    controller._create_owned_pair.assert_called_once_with(
        ns.ext_iface, ns.peer_iface, "iso", "nsh_iso"
    )
    commands = [c.args[0] for c in mock_run.call_args_list]
    assert all(cmd[:4] in (in_host, in_sandbox) for cmd in commands), commands
    assert [*in_host, resolve("ip"), "link", "set", ns.peer_iface, "netns", "iso"] in commands
    assert [*in_host, resolve("ip"), "addr", "add", "10.0.1.1/24", "dev", ns.ext_iface] in commands
    assert [*in_host, resolve("ip"), "link", "set", "lo", "up"] in commands
    assert [*in_sandbox, resolve("ip"), "addr", "add", "10.0.1.2/24", "dev", ns.peer_iface] in (
        commands
    )
    warn.assert_not_called()
    controller._cleanup_run.assert_called_once()


@patch("nse.core.netns_controller.warn_if_filtered")
@pytest.mark.asyncio
async def test_the_default_topology_checks_the_host_firewall(
    warn: MagicMock, resource_kernel: None
) -> None:
    controller = NetnsController()
    controller.create_veth_pair = MagicMock()
    controller.create_netns = MagicMock()
    controller._cleanup_run = MagicMock()

    async with controller.create_namespace("plain") as ns:
        assert ns.ext_netns is None
        assert ns.host is None

    warn.assert_called_once_with("plain", ["10.0.1.1/24", "fd00::1/64"])


@pytest.mark.asyncio
async def test_isolated_host_stops_processes_on_both_ends(resource_kernel: None) -> None:
    controller = NetnsController()
    controller.create_netns = MagicMock()
    controller._configure_pair = MagicMock()
    controller._cleanup_run = MagicMock()
    stopped: list[str] = []

    async def stop(self: object) -> None:
        stopped.append(self.name)  # type: ignore[attr-defined]

    with patch("nse.core.netns_controller.NamespaceSandbox._stop_processes", stop):
        async with controller.create_namespace("both", isolated_host=True):
            pass
    assert sorted(stopped) == ["both", "nsh_both"]


@patch("nse.core.netns_controller._run")
@pytest.mark.asyncio
async def test_the_default_topology_still_refuses_a_host_route_conflict(
    mock_run: MagicMock, resource_kernel: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nse.core.resource_network import NetworkResources, RouteInfo
    from nse.core.resource_registry import OwnershipError

    monkeypatch.setattr(
        NetworkResources, "routes", lambda self, v: [RouteInfo(dst="10.0.1.0/24", dev="eth0")]
    )
    controller = NetnsController()
    controller.create_netns = MagicMock()
    with pytest.raises(OwnershipError, match="conflicts with host route"):
        async with controller.create_namespace("clash"):
            pass
    controller.create_netns.assert_not_called()


@pytest.mark.parametrize(
    ("host_ip", "peer_ip"), [("1.1.1.0/31", "1.1.1.1/31"), ("10.0.0.1/7", "10.0.0.2/7")]
)
@patch("nse.core.netns_controller._run")
@pytest.mark.asyncio
async def test_a_public_or_too_wide_host_subnet_is_refused(
    mock_run: MagicMock, resource_kernel: None, host_ip: str, peer_ip: str
) -> None:
    # Only the default route covers these: a host address there would take host traffic.
    controller = NetnsController()
    controller.create_netns = MagicMock()
    with pytest.raises(ValueError, match="not a private range"):
        async with controller.create_namespace("public", host_ip, peer_ip):
            pass
    controller.create_netns.assert_not_called()


# PCAPAsserter unit tests live in tests/test_sniffer.py.


# ===========================================================================
# 10. Real Integration Tests (Requires Root)
# ===========================================================================


def _link_here(iface: str) -> bool:
    """Whether *iface* is in this process's namespace. /sys/class/net would show the
    namespace sysfs was mounted in, which under scripts/isolated-netns.sh is another one."""
    shown = subprocess.run([resolve("ip"), "link", "show", "dev", iface], capture_output=True)
    return shown.returncode == 0


@pytest.mark.integration
@pytest.mark.skipif(not IS_ROOT, reason="Requires root/sudo privileges")
@pytest.mark.asyncio
async def test_real_namespace_context_manager() -> None:
    controller = NetnsController()

    async with controller.create_namespace("ttp_real") as ns:
        res = await ns.exec("ip link show lo")
        assert res.returncode == 0
        assert b"UP" in res.stdout
        assert _link_here(ns.ext_iface)

    assert not _link_here(ns.ext_iface)

    with pytest.raises(subprocess.CalledProcessError):
        await asyncio.to_thread(
            subprocess.run,
            [resolve("ip"), "netns", "exec", "ttp_real", resolve("ip"), "addr"],
            check=True,
            capture_output=True,
        )


@pytest.mark.integration
@pytest.mark.skipif(not IS_ROOT, reason="Requires root/sudo privileges")
@pytest.mark.asyncio
async def test_real_pcap_assertion() -> None:
    controller = NetnsController()

    async with controller.create_namespace(
        "ttp_pcap", host_ip="10.0.0.1/24", peer_ip="10.0.0.2/24"
    ) as ns:
        # Give Linux kernel a moment to transition veth link state to UP
        await asyncio.sleep(0.5)

        # Arm the sniffer on the host interface
        sniffer = PCAPAsserter(iface=ns.ext_iface, filter="udp port 53")
        await sniffer.start()

        # Inject a DNS UDP packet originating from inside the namespace (Netns -> Host)
        await ns.inject_packet(protocol="udp", dst_port=53, dst_ip="8.8.8.8", src_ip="10.0.0.2")

        # Let the packet propagate
        await asyncio.sleep(0.15)

        captured = await sniffer.stop()
        assert len(captured) >= 1


# ---------------------------------------------------------------------------
# The host end and Router Advertisements
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("topology", ["simple", "gateway"])
def test_the_host_end_ignores_router_advertisements_before_it_is_up(
    topology: str, resource_kernel: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = tmp_path / "vhr-x"
    conf.mkdir()
    for setting in ("accept_ra", "autoconf"):
        (conf / setting).write_text("1")
    monkeypatch.setattr("nse.core.netns_controller._IPV6_CONF", tmp_path)
    at_up = []

    def run(command: list[str], *args: object, **kwargs: object) -> object:
        if command[1:] == ["link", "set", "vhr-x", "up"]:
            at_up.append([(conf / s).read_text() for s in ("accept_ra", "autoconf")])
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("subprocess.run", run)
    controller = NetnsController(use_nsenter=False)
    if topology == "simple":
        controller.create_veth_pair("nse_test", "vhr-x", "vrh-x")
    else:
        controller.create_gateway_topology("nse_r", "nse_s", "vhr-x", "vrh-x", "vrs-x", "vsr-x")
    assert at_up == [["0", "0"]]


def test_setup_fails_when_the_host_end_would_accept_advertisements(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("nse.core.netns_controller._IPV6_CONF", tmp_path)
    with pytest.raises(RuntimeError, match="cannot turn off accept_ra on vhr-x"):
        NetnsController._ignore_router_advertisements("vhr-x")
    # A read-only /proc/sys whose defaults are already off is as good.
    (tmp_path / "vhr-x").mkdir()
    for setting in ("accept_ra", "autoconf"):
        (tmp_path / "vhr-x" / setting).write_text("0\n")
    monkeypatch.setattr(Path, "write_text", MagicMock(side_effect=OSError("read-only")))
    NetnsController._ignore_router_advertisements("vhr-x")
