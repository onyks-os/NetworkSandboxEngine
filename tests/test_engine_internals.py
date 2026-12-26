# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
Unit tests for the supporting engine modules: rule loading, namespace
lifecycle, packet forging, mock listeners and container detection.

None of these need root. They cover the paths that only ever ran under `sudo`
before, which is how a namespace-name bug survived: `ScapyInjector` derived a
router namespace called `nse_router_<suffix>`, a name `naming.derive_names` has
never produced, so gateway-topology MAC lookups could only fail.
"""

from __future__ import annotations

import importlib
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from conftest import finished
from nse import PacketSpec, RuleEngine, RuleValidationError, mac_address
from nse.core.mock_listener import run_tcp_server, run_udp_server
from nse.core.naming import (
    NETNS_SWEEP_PREFIXES,
    VETH_SWEEP_PREFIXES,
    derive_names,
    interface_suffix,
)
from nse.core.netns_controller import NetnsController, _run
from nse.core.paths import resolve
from nse.core.rule_engine import _parse_nft_errors, _temp_rules_file
from nse.core.scapy_injector import _build_scapy_script
from nse.core.utils import is_in_container


@pytest.fixture
def controller(resource_kernel: None) -> NetnsController:
    """A controller whose startup sweep has been neutralised."""
    with patch.object(NetnsController, "startup_sweep", lambda self: None):
        return NetnsController(use_nsenter=False)


# ---------------------------------------------------------------------------
# naming
# ---------------------------------------------------------------------------


def test_derive_names_is_deterministic() -> None:
    assert derive_names("abc123def456") == derive_names("abc123def456")


def test_derive_names_layout() -> None:
    names = derive_names("abc123def456")
    assert names.netns == "nse_abc123def456"
    assert names.router_ns == "nsr_abc123def456"
    assert names.server_ns == "nss_abc123def456"
    assert names.veth_host == f"vhr-{interface_suffix('abc123def456')}"
    assert names.veth_router_host == f"vrh-{interface_suffix('abc123def456')}"


def test_veth_names_fit_the_kernel_limit() -> None:
    """Linux caps interface names at 15 characters; longer names fail at runtime."""
    names = derive_names("0123456789abcdef")
    for iface in (
        names.veth_host,
        names.veth_router_host,
        names.veth_router_server,
        names.veth_server,
    ):
        assert len(iface) <= 15, iface


def test_sweep_prefixes_cover_every_derived_name() -> None:
    """A prefix the sweep does not know about becomes an orphan nobody cleans."""
    names = derive_names("abc123def456")
    assert names.netns.startswith(NETNS_SWEEP_PREFIXES)
    assert names.router_ns.startswith(NETNS_SWEEP_PREFIXES)
    assert names.server_ns.startswith(NETNS_SWEEP_PREFIXES)
    for iface in (
        names.veth_host,
        names.veth_router_host,
        names.veth_router_server,
        names.veth_server,
    ):
        assert iface.startswith(VETH_SWEEP_PREFIXES)


# ---------------------------------------------------------------------------
# utils.is_in_container
# ---------------------------------------------------------------------------


def test_is_in_container_via_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("container", "podman")
    assert is_in_container() is True


def test_is_in_container_via_dockerenv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("container", raising=False)
    monkeypatch.delenv("CONTAINER", raising=False)
    with patch("os.path.exists", lambda p: p == "/.dockerenv"):
        assert is_in_container() is True


def test_is_in_container_via_cgroup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("container", raising=False)
    monkeypatch.delenv("CONTAINER", raising=False)
    cgroup = tmp_path / "cgroup"
    cgroup.write_text("0::/kubepods/besteffort/podabc\n")

    real_open = open

    def fake_open(path, *args, **kwargs):  # type: ignore[no-untyped-def]
        if path == "/proc/1/cgroup":
            return real_open(cgroup, *args, **kwargs)
        raise OSError("nope")

    with (
        patch("os.path.exists", lambda p: p == "/proc/1/cgroup"),
        patch("builtins.open", fake_open),
    ):
        assert is_in_container() is True


def test_is_in_container_false_on_a_bare_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("container", raising=False)
    monkeypatch.delenv("CONTAINER", raising=False)
    with patch("os.path.exists", lambda p: False):
        assert is_in_container() is False


def test_is_in_container_tolerates_unreadable_proc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("container", raising=False)
    monkeypatch.delenv("CONTAINER", raising=False)
    with (
        patch("os.path.exists", lambda p: p.startswith("/proc/1")),
        patch("builtins.open", side_effect=OSError("permission denied")),
    ):
        assert is_in_container() is False


# ---------------------------------------------------------------------------
# rule_engine
# ---------------------------------------------------------------------------


def test_temp_rules_file_writes_and_removes() -> None:
    with _temp_rules_file("table ip t {}") as path:
        assert Path(path).read_text() == "table ip t {}"
    assert not Path(path).exists()


def test_temp_rules_file_survives_an_already_deleted_file() -> None:
    with _temp_rules_file("x") as path:
        Path(path).unlink()
    assert not Path(path).exists()


def test_parse_nft_errors_structures_positions() -> None:
    stderr = "/tmp/r.nft:3:10-14: Error: syntax error, unexpected string"
    errors = _parse_nft_errors(stderr, "/tmp/r.nft")
    assert errors == [
        {
            "line": 3,
            "column_range": "10-14",
            "level": "Error",
            "message": "syntax error, unexpected string",
        }
    ]


def test_parse_nft_errors_attaches_context_to_the_previous_error() -> None:
    stderr = "/tmp/r.nft:3:10-14: Error: syntax error\n  tcp dport bogus accept\n"
    errors = _parse_nft_errors(stderr, "/tmp/r.nft")
    assert errors[0]["context"] == ["tcp dport bogus accept"]


def test_parse_nft_errors_keeps_unstructured_output() -> None:
    errors = _parse_nft_errors("something went wrong", "/tmp/r.nft")
    assert errors == [{"raw": "something went wrong"}]


@pytest.mark.parametrize("load", [False, True])
@pytest.mark.parametrize("indent", ["  ", ""])
def test_a_ruleset_that_includes_a_file_is_refused_before_nft_runs(load: bool, indent: str) -> None:
    engine = RuleEngine()
    rules = f'table inet t {{}}\n{indent}include "/etc/shadow"\n'
    with (
        patch("nse.core.rule_engine.subprocess.run") as run,
        pytest.raises(RuleValidationError, match="include is not allowed"),
    ):
        engine.load(rules, "ns") if load else engine.validate(rules)
    run.assert_not_called()


@pytest.mark.parametrize(
    "rules",
    [
        'add table inet t { comment "#"; }; include "/etc/shadow"\n',
        'include \\\n"/etc/shadow"\n',
        "table inet t {}; include '/etc/shadow'\n",
        'add table t { comment "x"include "/etc/shadow"\n',
        '\\\ninclude "/etc/shadow"\n',
    ],
)
def test_an_include_hidden_from_a_line_by_line_reading_is_refused(rules: str) -> None:
    with (
        patch("subprocess.run") as run,
        pytest.raises(RuleValidationError, match="include is not allowed"),
    ):
        RuleEngine().validate(rules)
    run.assert_not_called()


@pytest.mark.parametrize(
    "rules",
    [
        'table inet t { comment "include /etc/x"; }\n',
        "table inet include-me {}\n",
        'table inet t { comment "it is # here"; } # include "/etc/shadow"\n',
    ],
)
def test_the_word_include_elsewhere_is_not_refused(rules: str) -> None:
    with patch("subprocess.run") as run:
        run.return_value = subprocess.CompletedProcess([], 0, "", "")
        RuleEngine().validate(rules)
    run.assert_called()


def test_include_in_a_comment_is_not_refused() -> None:
    with patch("nse.core.rule_engine.subprocess.run") as run:
        run.return_value = subprocess.CompletedProcess([], 0, "", "")
        RuleEngine().validate('# include "/etc/shadow"\ntable inet t {}\n')
    run.assert_called_once()


def test_rule_engine_load_refuses_the_root_namespace() -> None:
    """Loading into init_net would mutate the host firewall — the one thing NSE promises not to do."""
    with pytest.raises(ValueError, match="refusing to inject into init_net"):
        RuleEngine().load("table ip t {}", "")


def test_rule_engine_load_targets_the_requested_namespace() -> None:
    with patch("subprocess.run", return_value=MagicMock(returncode=0)) as run:
        RuleEngine().load("table ip filter {}", "nse_x")
    assert run.call_count == 1
    assert run.call_args[0][0][:4] == [resolve("ip"), "netns", "exec", "nse_x"]


def test_rule_engine_load_writes_the_scaffolding_into_the_file() -> None:
    written: list[str] = []
    original = _temp_rules_file.__init__

    def capture(self, rules):  # type: ignore[no-untyped-def]
        written.append(rules)
        original(self, rules)

    with (
        patch.object(_temp_rules_file, "__init__", capture),
        patch("subprocess.run", return_value=MagicMock(returncode=0)),
    ):
        RuleEngine().load("table ip filter {}", "nse_x")

    assert "nse_trace" in written[0]
    assert "meta nftrace set 1" in written[0]
    assert "table ip filter {}" in written[0]


def test_rule_engine_load_raises_on_nft_rejection() -> None:
    failure = MagicMock(returncode=1, stderr="/tmp/r.nft:1:1-5: Error: nope")
    with patch("subprocess.run", return_value=failure), pytest.raises(RuleValidationError):
        RuleEngine().load("garbage", "nse_x")


def test_rule_engine_uses_nsenter_when_configured() -> None:
    engine = RuleEngine(use_nsenter=True)
    assert engine.exec_prefix("nse_x") == [resolve("nsenter"), "--net=/var/run/netns/nse_x", "--"]


def test_rule_engine_flush_runs_in_the_namespace() -> None:
    with patch("subprocess.run", return_value=MagicMock(returncode=0)) as run:
        RuleEngine().flush("nse_x")
    assert run.call_args[0][0][:4] == [resolve("ip"), "netns", "exec", "nse_x"]  # #61
    assert run.call_args[0][0][-2:] == ["flush", "ruleset"]


def test_a_failed_flush_raises() -> None:
    # #86: the old ruleset stays loaded; a silent failure let it hide a leak.
    failed = MagicMock(returncode=1, stderr="Error: Could not process rule\n")
    with (
        patch("subprocess.run", return_value=failed),
        pytest.raises(RuntimeError, match=r"nse_x.*exit status 1.*Could not process rule"),
    ):
        RuleEngine().flush("nse_x")


def test_rule_engine_validate_accepts_valid_rules() -> None:
    with patch("subprocess.run", return_value=MagicMock(returncode=0)):
        RuleEngine().validate("table ip filter {}")


# ---------------------------------------------------------------------------
# netns_controller
# ---------------------------------------------------------------------------


def test_run_raises_on_failure() -> None:
    with pytest.raises(subprocess.CalledProcessError):
        _run(["false"])


def test_destroy_netns_is_idempotent(controller: NetnsController) -> None:
    with patch("nse.core.netns_controller._run"):
        controller.create_netns("nse_gone")
    err = subprocess.CalledProcessError(1, "ip", stderr="Cannot remove: No such file or directory")
    with patch("nse.core.netns_controller._run", side_effect=err) as run:
        controller.destroy_netns("nse_gone")
    assert run.call_count == 1  # recognised as already-gone, not retried


def test_destroy_netns_retries_then_gives_up(controller: NetnsController) -> None:
    with patch("nse.core.netns_controller._run"):
        controller.create_netns("nse_busy")
    err = subprocess.CalledProcessError(1, "ip", stderr="Device or resource busy")
    with (
        patch("nse.core.netns_controller._run", side_effect=err) as run,
        patch("time.sleep"),
    ):
        controller.destroy_netns("nse_busy")
    assert run.call_count == 3
    assert "nse_busy" in controller._active_ns
    assert controller._registry.data is not None
    assert controller._registry.data.resources


def test_destroy_netns_survives_a_timeout(controller: NetnsController) -> None:
    with patch("nse.core.netns_controller._run"):
        controller.create_netns("nse_stuck")
    with patch(
        "nse.core.netns_controller._run",
        side_effect=subprocess.TimeoutExpired("ip", 10.0),
    ):
        controller.destroy_netns("nse_stuck")


def test_create_netns_tolerates_missing_sysctl(controller: NetnsController) -> None:
    """A namespace without IPv6 sysctls must still be usable."""
    calls: list[list[str]] = []

    def fake_run(cmd, timeout=10.0):  # type: ignore[no-untyped-def]
        calls.append(cmd)
        if "sysctl" in cmd:
            raise subprocess.CalledProcessError(1, cmd)
        return MagicMock(returncode=0)

    with patch("nse.core.netns_controller._run", side_effect=fake_run):
        controller.create_netns("nse_x")
    assert [resolve("ip"), "netns", "add", "nse_x"] in calls
    assert "nse_x" in controller._active_ns


def test_cleanup_all_destroys_every_tracked_namespace(controller: NetnsController) -> None:
    with patch("nse.core.netns_controller._run") as run:
        controller.create_netns("nse_a")
        controller.create_netns("nse_b")
        controller.cleanup_all()
    deleted = [
        call.args[0][-1] for call in run.call_args_list if call.args[0][1:3] == ["netns", "del"]
    ]
    assert set(deleted) == {"nse_a", "nse_b"}
    assert not controller._active_ns


def test_startup_sweep_preserves_unregistered_prefix_matches(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with (
        patch(
            "nse.core.resource_network.NetworkResources.unmarked",
            return_value=["nse_dead", "vhr-dead"],
        ),
        patch("nse.core.netns_controller._run") as run,
    ):
        NetnsController(use_nsenter=False)
    run.assert_not_called()
    assert "nse_dead" in caplog.text
    assert "vhr-dead" in caplog.text
    assert "left untouched" in caplog.text


def test_startup_sweep_survives_a_missing_ip_binary() -> None:
    with patch("subprocess.run", side_effect=FileNotFoundError("no ip")):
        NetnsController(use_nsenter=False)  # must not raise


def test_controller_autodetects_container_mode() -> None:
    with (
        patch.object(NetnsController, "startup_sweep", lambda self: None),
        patch("nse.core.netns_controller.is_in_container", return_value=True),
    ):
        assert NetnsController().use_nsenter is True


# ---------------------------------------------------------------------------
# scapy_injector helpers
# ---------------------------------------------------------------------------


def test_mac_address_parses_ip_output() -> None:
    out = MagicMock(
        stdout="3: veth0: <UP> mtu 1500 link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff"
    )
    with patch("subprocess.run", return_value=out):
        assert mac_address("veth0") == "aa:bb:cc:dd:ee:ff"


def test_mac_address_raises_when_absent() -> None:
    with (
        patch("subprocess.run", return_value=MagicMock(stdout="3: veth0: <UP>")),
        pytest.raises(RuntimeError, match="Could not parse MAC"),
    ):
        mac_address("veth0")


def test_mac_address_enters_the_namespace_when_asked() -> None:
    out = MagicMock(stdout="link/ether aa:bb:cc:dd:ee:ff")
    with patch("subprocess.run", return_value=out) as run:
        mac_address("veth0", netns_name="nse_x")
    assert run.call_args[0][0][:4] == [resolve("ip"), "netns", "exec", "nse_x"]


def test_mac_address_uses_nsenter_in_containers() -> None:
    out = MagicMock(stdout="link/ether aa:bb:cc:dd:ee:ff")
    with patch("subprocess.run", return_value=out) as run:
        mac_address("veth0", netns_name="nse_x", use_nsenter=True)
    assert run.call_args[0][0][0] == resolve("nsenter")


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        (PacketSpec(protocol="tcp", dst_port=80), "TCP(sport=12345, dport=80"),
        (PacketSpec(protocol="udp", dst_port=53), "UDP(sport=12345, dport=53)"),
        (PacketSpec(protocol="icmp"), "ICMP()"),
        (PacketSpec(protocol="icmp", src_ip="fd00::1", dst_ip="fd00::2"), "ICMPv6EchoRequest()"),
    ],
)
def test_build_scapy_script_layer4(spec: PacketSpec, expected: str) -> None:
    script = _build_scapy_script(spec, "veth0", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
    assert expected in script


def test_build_scapy_script_selects_ipv6() -> None:
    spec = PacketSpec(protocol="tcp", src_ip="fd00::1", dst_ip="fd00::2", dst_port=80)
    script = _build_scapy_script(spec, "veth0", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
    assert "IPv6(src='fd00::1'" in script
    assert "IP(src=" not in script


def test_build_scapy_script_carries_tcp_flags() -> None:
    spec = PacketSpec(protocol="tcp", dst_port=80, tcp_flags=["S", "a"])
    script = _build_scapy_script(spec, "veth0", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
    assert "flags='SA'" in script


def test_build_scapy_script_quotes_interface_names() -> None:
    """The script is interpolated into `python3 -c`; unquoted names would be code."""
    spec = PacketSpec(protocol="tcp", dst_port=80)
    script = _build_scapy_script(spec, "veth-a.0", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
    assert "iface='veth-a.0'" in script


# ---------------------------------------------------------------------------
# mock_listener
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_tcp_mock_listener_echoes() -> None:
    port = _free_port()
    threading.Thread(target=run_tcp_server, args=("127.0.0.1", port), daemon=True).start()
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as client:
                client.sendall(b"ping")
                assert client.recv(16) == b"ping"
                return
        except OSError:
            time.sleep(0.05)
    pytest.fail("TCP mock listener never accepted a connection")


def test_udp_mock_listener_echoes() -> None:
    port = _free_port()
    threading.Thread(target=run_udp_server, args=("127.0.0.1", port), daemon=True).start()
    deadline = time.time() + 5.0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.5)
        while time.time() < deadline:
            try:
                client.sendto(b"ping", ("127.0.0.1", port))
                assert client.recv(16) == b"ping"
                return
            except OSError:
                time.sleep(0.05)
    pytest.fail("UDP mock listener never answered")


def test_tcp_mock_listener_exits_when_the_port_is_taken() -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        port = int(taken.getsockname()[1])
        with pytest.raises(SystemExit) as exc:
            run_tcp_server("127.0.0.1", port)
    assert exc.value.code == 1


def test_udp_mock_listener_exits_when_the_port_is_taken() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as taken:
        taken.bind(("127.0.0.1", 0))
        port = int(taken.getsockname()[1])
        with pytest.raises(SystemExit) as exc:
            run_udp_server("127.0.0.1", port)
    assert exc.value.code == 1


# ---------------------------------------------------------------------------
# NamespaceSandbox
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sandbox_exec_returns_output() -> None:
    from nse.core.netns_controller import NamespaceSandbox

    proc = finished(b"hello", b"", 0)

    with patch("asyncio.create_subprocess_exec", _async_return(proc)):
        sandbox = NamespaceSandbox(
            MagicMock(exec_prefix=lambda n: [resolve("ip"), "netns", "exec", n]), "nse_x"
        )
        result = await sandbox.exec("echo hello")
    assert result.stdout == b"hello"


@pytest.mark.asyncio
async def test_sandbox_exec_raises_on_failure() -> None:
    from nse.core.netns_controller import NamespaceSandbox

    proc = finished(b"", b"boom", 2)

    sandbox = NamespaceSandbox(
        MagicMock(exec_prefix=lambda n: [resolve("ip"), "netns", "exec", n]), "nse_x"
    )
    with (
        patch("asyncio.create_subprocess_exec", _async_return(proc)),
        pytest.raises(subprocess.CalledProcessError),
    ):
        await sandbox.exec("false")


@pytest.mark.asyncio
async def test_sandbox_exec_treats_a_missing_returncode_as_failure() -> None:
    from nse.core.netns_controller import NamespaceSandbox

    proc = finished(b"", b"", None)

    sandbox = NamespaceSandbox(
        MagicMock(exec_prefix=lambda n: [resolve("ip"), "netns", "exec", n]), "nse_x"
    )
    with (
        patch("asyncio.create_subprocess_exec", _async_return(proc)),
        pytest.raises(subprocess.CalledProcessError),
    ):
        await sandbox.exec("hang")


@pytest.mark.asyncio
async def test_sandbox_inject_packet_defaults_the_source_family() -> None:
    from nse.core.netns_controller import NamespaceSandbox

    injector = MagicMock()
    with patch("nse.core.scapy_injector.ScapyInjector", lambda *a, **k: injector):
        sandbox = NamespaceSandbox(MagicMock(), "nse_x")
        await sandbox.inject_packet("udp", 53, "fd00:1::2")
    spec = injector.inject.call_args[0][0]
    assert spec.src_ip == "fd00:1::1"


@pytest.mark.asyncio
async def test_sandbox_inject_packet_defaults_ipv4_source() -> None:
    from nse.core.netns_controller import NamespaceSandbox

    injector = MagicMock()
    with patch("nse.core.scapy_injector.ScapyInjector", lambda *a, **k: injector):
        sandbox = NamespaceSandbox(MagicMock(), "nse_x")
        await sandbox.inject_packet("tcp", 80, "10.0.1.2")
    assert injector.inject.call_args[0][0].src_ip == "10.0.1.1"


@pytest.mark.asyncio
@pytest.mark.parametrize("use_nsenter", [False, True])
async def test_sandbox_inject_packet_propagates_the_controller_nsenter_choice(
    use_nsenter: bool,
) -> None:
    """Regression: the helper used to build its injector with the default, breaking containers."""
    from nse.core.netns_controller import NamespaceSandbox

    built: list[dict[str, object]] = []

    def factory(*args: object, **kwargs: object) -> MagicMock:
        built.append(kwargs)
        return MagicMock()

    with patch("nse.core.scapy_injector.ScapyInjector", factory):
        sandbox = NamespaceSandbox(MagicMock(use_nsenter=use_nsenter), "nse_x")
        await sandbox.inject_packet("udp", 53, "10.0.1.2")
    assert built == [{"use_nsenter": use_nsenter, "inside": ()}]  # always from the host's end


def _async_return(value: object):  # type: ignore[no-untyped-def]
    """Build an AsyncMock-like callable returning *value*."""

    async def _inner(*args: object, **kwargs: object) -> object:
        return value

    return _inner


# ---------------------------------------------------------------------------
# ScapyInjector.inject
# ---------------------------------------------------------------------------


def test_injector_detects_the_outgoing_direction() -> None:
    """A packet sourced from the sandbox address must be sent from inside the netns."""
    from nse.core.scapy_injector import ScapyInjector

    spec = PacketSpec(protocol="tcp", src_ip="10.0.0.2", dst_ip="10.0.0.1", dst_port=80)
    with (
        patch("nse.core.scapy_injector.mac_address", return_value="aa:bb:cc:dd:ee:ff"),
        patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as run,
    ):
        ScapyInjector().inject(spec, "nse_x", "vhr-x", "veth-nse")
    assert run.call_args[0][0][:4] == [resolve("ip"), "netns", "exec", "nse_x"]


def test_injector_raises_when_the_outgoing_script_fails() -> None:
    from nse.core.scapy_injector import ScapyInjector

    spec = PacketSpec(protocol="tcp", src_ip="10.0.0.2", dst_ip="10.0.0.1", dst_port=80)
    failed = MagicMock(returncode=1, stdout="", stderr="no such device")
    with (
        patch("nse.core.scapy_injector.mac_address", return_value="aa:bb:cc:dd:ee:ff"),
        patch("subprocess.run", return_value=failed),
        pytest.raises(RuntimeError, match="no such device"),
    ):
        ScapyInjector().inject(spec, "nse_x", "vhr-x", "veth-nse")


def test_injector_reports_a_missing_interface_clearly() -> None:
    from nse.core.scapy_injector import ScapyInjector

    spec = PacketSpec(protocol="tcp", dst_port=80)
    with (
        patch(
            "nse.core.scapy_injector.mac_address",
            side_effect=subprocess.CalledProcessError(1, "ip"),
        ),
        pytest.raises(RuntimeError, match="Failed to retrieve MAC addresses"),
    ):
        ScapyInjector().inject(spec, "nse_x", "vhr-x", "veth-nse")


def test_injector_looks_up_the_host_mac_in_the_given_namespace() -> None:
    """
    The gateway regression: the router namespace used to be *derived* from the
    interface name as "nse_router_<suffix>", which no code ever creates.
    """
    from nse.core.scapy_injector import ScapyInjector

    spec = PacketSpec(protocol="udp", dst_port=53)
    seen: list[tuple[str, str | None]] = []

    def fake_mac(iface, netns_name=None, use_nsenter=False):  # type: ignore[no-untyped-def]
        seen.append((iface, netns_name))
        return "aa:bb:cc:dd:ee:ff"

    with (
        patch("nse.core.scapy_injector.mac_address", side_effect=fake_mac),
        patch.object(ScapyInjector, "_inject_in_netns"),
    ):
        ScapyInjector().inject(spec, "nsr_abc", "vrh-abc", "veth-nse", host_netns="nsr_abc")

    assert ("vrh-abc", "nsr_abc") in seen


def test_injector_sends_from_the_host_namespace_when_it_is_not_nses() -> None:
    """An isolated host endpoint: the frame must leave from inside its namespace."""
    from nse.core.scapy_injector import ScapyInjector

    spec = PacketSpec(protocol="udp", dst_port=53, src_ip="10.0.1.1", dst_ip="10.0.1.2")
    macs = {"vhr-abc": "aa:aa:aa:aa:aa:aa", "vrh-abc": "bb:bb:bb:bb:bb:bb"}
    with (
        patch(
            "nse.core.scapy_injector.mac_address",
            side_effect=lambda iface, *_args, **_kw: macs[iface],
        ),
        patch("scapy.all.sendp") as sendp,
        patch.object(ScapyInjector, "_inject_in_netns") as in_netns,
    ):
        ScapyInjector().inject(spec, "nse_abc", "vhr-abc", "vrh-abc", host_netns="nsh_nse_abc")

    sendp.assert_not_called()
    in_netns.assert_called_once_with(
        spec, "nsh_nse_abc", "vhr-abc", "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"
    )


def test_injector_sends_ipv6_in_process() -> None:
    from nse.core.scapy_injector import ScapyInjector

    spec = PacketSpec(protocol="icmp", src_ip="fd00::1", dst_ip="fd00::2")
    with (
        patch("nse.core.scapy_injector.mac_address", return_value="aa:bb:cc:dd:ee:ff"),
        patch("scapy.all.sendp") as sendp,
    ):
        ScapyInjector().inject(spec, "nse_x", "vhr-x", "veth-nse")
    assert sendp.call_count == 1


def test_injector_wraps_scapy_failures() -> None:
    from nse.core.scapy_injector import ScapyInjector

    spec = PacketSpec(protocol="tcp", dst_port=80)
    with (
        patch("nse.core.scapy_injector.mac_address", return_value="aa:bb:cc:dd:ee:ff"),
        patch("scapy.all.sendp", side_effect=OSError("interface down")),
        pytest.raises(RuntimeError, match="Packet injection failed"),
    ):
        ScapyInjector().inject(spec, "nse_x", "vhr-x", "veth-nse")


# ---------------------------------------------------------------------------
# PCAPAsserter filter composition
# ---------------------------------------------------------------------------


def test_pcap_asserter_combines_filters() -> None:
    from nse.core.sniffer import DEFAULT_FILTER, PCAPAsserter

    with patch("scapy.all.AsyncSniffer"):
        asserter = PCAPAsserter(iface="veth0", filter="port 53")
    assert asserter.filter == f"({DEFAULT_FILTER}) and (port 53)"


def test_pcap_asserter_default_filter() -> None:
    from nse.core.sniffer import DEFAULT_FILTER, PCAPAsserter

    with patch("scapy.all.AsyncSniffer"):
        asserter = PCAPAsserter(iface="veth0")
    assert asserter.filter == DEFAULT_FILTER


def test_pcap_asserter_can_replace_the_default_filter() -> None:
    """The default is compiled into BPF and evaluated in the kernel, so a packet
    it excludes never reaches userspace. A caller that needs to assert on
    suppressed traffic has to be able to opt out, not merely add to it."""
    from nse.core.sniffer import PCAPAsserter

    with patch("scapy.all.AsyncSniffer"):
        asserter = PCAPAsserter(iface="veth0", filter="icmp6", replace_default_filter=True)
    assert asserter.filter == "icmp6"


def test_replacing_the_default_without_a_filter_still_yields_the_default() -> None:
    """`replace_default_filter=True` with nothing to replace it with must not
    produce an empty filter, which libpcap reads as "capture everything"."""
    from nse.core.sniffer import DEFAULT_FILTER, PCAPAsserter

    with patch("scapy.all.AsyncSniffer"):
        asserter = PCAPAsserter(iface="veth0", replace_default_filter=True)
    assert asserter.filter == DEFAULT_FILTER


# ---------------------------------------------------------------------------
# What the default filter actually lets through
# ---------------------------------------------------------------------------
#
# The tests above assert on the filter *string*. These assert on its *effect*,
# by compiling it with libpcap and replaying packets through it from a pcap
# file - which needs no privileges and no interface. That distinction matters
# here: the bug this filter had was not a typo in the string, it was the string
# meaning more than its author intended.


def _survives_default_filter(packet: object) -> bool:
    """True if *packet* would reach userspace through the default filter."""
    import tempfile

    from scapy.all import sniff, wrpcap

    from nse.core.sniffer import DEFAULT_FILTER

    with tempfile.NamedTemporaryFile(suffix=".pcap") as handle:
        wrpcap(handle.name, [packet])
        return len(sniff(offline=handle.name, filter=DEFAULT_FILTER)) > 0


def test_the_default_filter_compiles() -> None:
    """A malformed BPF expression changes what is captured with no error at all,
    which is the same class of failure as the one being fixed."""
    from scapy.arch.common import compile_filter

    from nse.core.sniffer import DEFAULT_FILTER

    compile_filter(DEFAULT_FILTER, linktype=1)  # DLT_EN10MB; raises on a bad expression


def test_an_icmpv6_echo_to_a_global_address_is_captured() -> None:
    """The regression. `not icmp6` discarded this - a routable cleartext packet
    leaving the host, which is exactly what a leak assertion must see."""
    from scapy.all import Ether, IPv6
    from scapy.layers.inet6 import ICMPv6EchoRequest

    packet = Ether() / IPv6(dst="2001:4860:4860::8888") / ICMPv6EchoRequest()
    assert _survives_default_filter(packet) is True


@pytest.mark.parametrize(
    ("icmp6_type", "name"),
    [
        pytest.param(128, "echo request", id="128-echo-request"),
        pytest.param(129, "echo reply", id="129-echo-reply"),
        pytest.param(132, "just below the ND range", id="132-lower-boundary"),
        pytest.param(138, "just above the ND range", id="138-upper-boundary"),
        pytest.param(139, "node information query", id="139-node-info-query"),
    ],
)
def test_routable_icmpv6_types_outside_the_nd_range_are_captured(
    icmp6_type: int, name: str
) -> None:
    """Both ends of the suppressed range are pinned, not just the middle.

    Widening the range in either direction re-creates the original defect for
    whatever it swallows, and the ND-specific tests below would not notice:
    they only prove the types inside the range stay out.
    """
    from scapy.all import Ether, IPv6, raw
    from scapy.layers.inet6 import ICMPv6Unknown

    packet = Ether() / IPv6(dst="2001:4860:4860::8888") / ICMPv6Unknown(type=icmp6_type)
    assert raw(packet)  # the packet is well-formed before we ask about the filter
    assert _survives_default_filter(packet) is True, name


@pytest.mark.parametrize(
    ("name", "layer_name"),
    [
        ("router advertisement", "ICMPv6ND_RA"),
        ("neighbour solicitation", "ICMPv6ND_NS"),
        ("neighbour advertisement", "ICMPv6ND_NA"),
    ],
)
def test_neighbour_discovery_is_still_suppressed(name: str, layer_name: str) -> None:
    """The noise the filter was always meant to drop keeps being dropped."""
    import scapy.layers.inet6 as inet6
    from scapy.all import Ether, IPv6

    packet = Ether() / IPv6(dst="ff02::1") / getattr(inet6, layer_name)()
    assert _survives_default_filter(packet) is False, name


@pytest.mark.parametrize(
    ("src", "dst", "hop_limit", "captured"),
    [
        ("fe80::1", "fe80::2", 255, False),
        ("fd00:1::1", "ff02::1:ff00:2", 255, False),
        ("fd00:1::1", "fd00:1::2", 255, False),  # neighbours with global addresses
        ("fe80::1", "fd00:1::2", 255, False),  # a router probing one: link-local source
        ("fd00:1::1", "2001:4860:4860::8888", 255, True),
        ("fd00:1::1", "fd00:2::1", 255, True),
        ("fd00:1::1", "ff05::1", 255, True),  # site scope: routers may forward it
        ("fe80::1", "fe80::2", 64, True),  # no neighbour would accept it
    ],
)
def test_only_neighbour_discovery_that_stays_on_the_link_is_suppressed(
    src: str, dst: str, hop_limit: int, captured: bool
) -> None:
    """A router forwards an ND-typed packet to a remote address, whatever it carries."""
    from scapy.all import Ether, IPv6
    from scapy.layers.inet6 import ICMPv6ND_NS

    packet = Ether() / IPv6(src=src, dst=dst, hlim=hop_limit) / ICMPv6ND_NS(tgt=dst) / b"secret"
    assert _survives_default_filter(packet) is captured


def test_arp_is_still_suppressed() -> None:
    from scapy.all import ARP, Ether

    assert _survives_default_filter(Ether() / ARP()) is False


def test_ordinary_wan_traffic_is_captured() -> None:
    """The control: a filter that drops everything would pass every test above."""
    from scapy.all import IP, TCP, Ether

    assert _survives_default_filter(Ether() / IP(dst="1.2.3.4") / TCP(dport=443)) is True


# ---------------------------------------------------------------------------
# Model validation
# ---------------------------------------------------------------------------


def test_packet_spec_rejects_unknown_tcp_flags() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="Invalid TCP flag"):
        PacketSpec(protocol="tcp", tcp_flags=["Z"])


def test_a_tcp_packet_without_flags_given_opens_a_connection() -> None:
    """A segment with no flag matches no rule on new connections, so its DROP says nothing."""
    assert PacketSpec(protocol="tcp").tcp_flags == ["S"]
    assert PacketSpec(protocol="tcp", tcp_flags=[]).tcp_flags == []
    assert not PacketSpec(protocol="udp").tcp_flags


def test_packet_spec_upper_cases_tcp_flags() -> None:
    assert PacketSpec(protocol="tcp", tcp_flags=["s", "a"]).tcp_flags == ["S", "A"]


def test_packet_spec_rejects_invalid_ip() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="Invalid IP address"):
        PacketSpec(protocol="tcp", src_ip="10.0.0.256")


def test_is_in_container_via_proc_environ(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("container", raising=False)
    monkeypatch.delenv("CONTAINER", raising=False)
    environ = tmp_path / "environ"
    environ.write_bytes(b"PATH=/usr/bin\x00container=podman\x00")

    real_open = open

    def fake_open(path, *args, **kwargs):  # type: ignore[no-untyped-def]
        if path == "/proc/1/environ":
            return real_open(environ, *args, **kwargs)
        raise OSError("nope")

    with (
        patch("os.path.exists", lambda p: p == "/proc/1/environ"),
        patch("builtins.open", fake_open),
    ):
        assert is_in_container() is True


# ---------------------------------------------------------------------------
# mock_listener entry point and loop resilience
# ---------------------------------------------------------------------------


def test_mock_listener_main_dispatches_tcp() -> None:
    from nse.core import mock_listener

    with patch.object(mock_listener, "run_tcp_server") as tcp:
        mock_listener.main(["--proto", "tcp", "--port", "8080", "--host", "127.0.0.1"])
    tcp.assert_called_once_with("127.0.0.1", 8080)


def test_mock_listener_main_dispatches_udp() -> None:
    from nse.core import mock_listener

    with patch.object(mock_listener, "run_udp_server") as udp:
        mock_listener.main(["--proto", "udp", "--port", "53"])
    udp.assert_called_once_with("::", 53)


def test_mock_listener_main_exits_cleanly_on_interrupt() -> None:
    from nse.core import mock_listener

    with (
        patch.object(mock_listener, "run_tcp_server", side_effect=KeyboardInterrupt),
        pytest.raises(SystemExit) as exc,
    ):
        mock_listener.main(["--proto", "tcp", "--port", "8080"])
    assert exc.value.code == 0


def _looping_socket(accept_effects: list[object]) -> MagicMock:
    sock = MagicMock()
    sock.accept.side_effect = accept_effects
    sock.recvfrom.side_effect = accept_effects
    return sock


def test_tcp_server_recovers_from_a_transient_accept_error() -> None:
    sock = _looping_socket([OSError("EINTR"), KeyboardInterrupt()])
    with patch("socket.socket", return_value=sock), patch("time.sleep") as sleep:
        run_tcp_server("127.0.0.1", 9999)
    assert sleep.called  # backed off instead of spinning


def test_udp_server_recovers_from_a_transient_recv_error() -> None:
    sock = _looping_socket([OSError("EINTR"), KeyboardInterrupt()])
    with patch("socket.socket", return_value=sock), patch("time.sleep") as sleep:
        run_udp_server("127.0.0.1", 9999)
    assert sleep.called


def test_tcp_server_handles_a_client_that_disconnects() -> None:
    """The echo handler must close the connection rather than leak the socket."""
    conn = MagicMock()
    conn.recv.side_effect = [b"hi", b""]
    sock = MagicMock()
    sock.accept.side_effect = [(conn, ("127.0.0.1", 1234)), KeyboardInterrupt()]

    started: list[threading.Thread] = []
    real_thread = threading.Thread

    def capture(*args: object, **kwargs: object) -> threading.Thread:
        thread = real_thread(*args, **kwargs)  # type: ignore[arg-type]
        started.append(thread)
        return thread

    with patch("socket.socket", return_value=sock), patch("threading.Thread", capture):
        run_tcp_server("127.0.0.1", 9999)

    for thread in started:
        thread.join(timeout=2.0)
    conn.sendall.assert_called_once_with(b"hi")
    conn.close.assert_called_once()


def test_tcp_server_client_handler_swallows_socket_errors() -> None:
    conn = MagicMock()
    conn.recv.side_effect = OSError("connection reset")
    sock = MagicMock()
    sock.accept.side_effect = [(conn, ("127.0.0.1", 1234)), KeyboardInterrupt()]

    started: list[threading.Thread] = []
    real_thread = threading.Thread

    def capture(*args: object, **kwargs: object) -> threading.Thread:
        thread = real_thread(*args, **kwargs)  # type: ignore[arg-type]
        started.append(thread)
        return thread

    with patch("socket.socket", return_value=sock), patch("threading.Thread", capture):
        run_tcp_server("127.0.0.1", 9999)

    for thread in started:
        thread.join(timeout=2.0)
    conn.close.assert_called_once()


def test_servers_select_the_ipv6_family_for_ipv6_hosts() -> None:
    sock = MagicMock()
    sock.recvfrom.side_effect = [KeyboardInterrupt()]
    with patch("socket.socket", return_value=sock) as factory:
        run_udp_server("fd00::1", 9999)
    assert factory.call_args[0][0] == socket.AF_INET6


# ---------------------------------------------------------------------------
# HarvestState
# ---------------------------------------------------------------------------


def test_harvest_state_healthiness() -> None:
    """Only these two states mean the oracle did its job; the rest are failures."""
    from nse import HarvestState

    assert HarvestState.STOPPED.is_healthy
    assert HarvestState.RUNNING.is_healthy
    assert not HarvestState.TIMEOUT.is_healthy
    assert not HarvestState.CLEAN_EOF.is_healthy
    assert not HarvestState.ERROR.is_healthy
    assert not HarvestState.NOT_STARTED.is_healthy


# ---------------------------------------------------------------------------
# Packaging
# ---------------------------------------------------------------------------


def test_package_version_matches_pyproject() -> None:
    """
    `nse.__version__` used to be a literal, and it drifted: it still read 2.0.0
    while pyproject declared 2.1.0. Reading it from installed metadata cannot
    drift, and this asserts the metadata matches the source of truth.
    """
    import re

    from nse import __version__

    text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text()
    # Read it the way .github/workflows/release.yml does, rather than with
    # tomllib: that is stdlib only from 3.11, and this suite runs on 3.10.
    # Matching the workflow's own parse is also the point - it is the string the
    # tag is checked against.
    match = re.search(r'^version = "([^"]+)"', text, re.M)
    assert match is not None, "pyproject.toml has no top-level version"
    assert __version__ == match.group(1)


def test_public_api_is_importable() -> None:
    nse = importlib.import_module("nse")
    for name in nse.__all__:
        assert hasattr(nse, name), name


def test_the_configured_addresses_decide_the_injection_side() -> None:
    from nse.core.pipeline import _inside
    from nse.core.scapy_injector import ScapyInjector
    from nse.models.network_config import SimpleNetwork
    from nse.models.test_request import TestRequest

    request = TestRequest(
        rules="x",
        packets=[PacketSpec(protocol="tcp")],
        network=SimpleNetwork(host_v4="10.77.0.1/24", peer_v4="10.77.0.2/24"),
    )
    spec = PacketSpec(protocol="tcp", src_ip="10.77.0.2", dst_ip="10.77.0.1", dst_port=80)
    with (
        patch("nse.core.scapy_injector.mac_address", return_value="aa:bb:cc:dd:ee:ff"),
        patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as run,
    ):
        ScapyInjector(inside=_inside(request)).inject(spec, "nse_x", "vhr-x", "veth-nse")
    assert run.call_args[0][0][:4] == [resolve("ip"), "netns", "exec", "nse_x"]


def test_quoted_text_over_two_lines_is_refused() -> None:
    with (
        patch("subprocess.run") as run,
        pytest.raises(RuleValidationError, match="line break"),
    ):
        RuleEngine().validate('add rule t c drop comment "a\nb"\n')
    run.assert_not_called()


def test_a_check_runs_in_a_namespace_of_its_own() -> None:
    with patch("subprocess.run", return_value=MagicMock(returncode=0)) as run:
        RuleEngine().validate("reset counters\n")
    assert run.call_args[0][0][:4] == [resolve("unshare"), "--net", "--", resolve("nft")]


@pytest.mark.parametrize("load", [False, True])
def test_a_comment_on_the_last_line_is_one_for_nft_too(load: bool) -> None:
    """nft ends a comment at a newline only: at the end of the file ``#`` is an error
    it recovers from, and the include after it runs."""
    given: list[str] = []

    def run(argv: list[str], **_: Any) -> Any:
        given.append(Path(argv[-1]).read_text())
        return SimpleNamespace(returncode=0, stderr="")

    rules = 'table inet t {}\n#; include "/etc/shadow"'
    with patch("nse.core.rule_engine.subprocess.run", run):
        RuleEngine().load(rules, "ns") if load else RuleEngine().validate(rules)
    assert given[0].endswith("\n")
