"""Python children that NSE starts as root run isolated (-I) from the working directory."""

from __future__ import annotations

import subprocess
from typing import Any

import pytest

from nse.core import mock_listener, scapy_injector
from nse.models.test_request import PacketSpec


@pytest.mark.asyncio
async def test_mock_listener_starts_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    async def fake_spawn(prefix: Any, argv: list[str], **kwargs: Any) -> Any:
        seen.append(argv)
        raise RuntimeError("stop here")

    monkeypatch.setattr(mock_listener, "spawn_process", fake_spawn)
    with pytest.raises(RuntimeError, match="stop here"):
        await mock_listener.start_listener([], None, "tcp", 8080)  # type: ignore[arg-type]
    assert seen[0][1] == "-I"


def test_scapy_child_starts_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(scapy_injector.subprocess, "run", fake_run)
    monkeypatch.setattr(scapy_injector, "resolve", lambda name: name)
    scapy_injector.ScapyInjector()._inject_in_netns(
        PacketSpec(protocol="udp"), "ns", "veth0", "00:00:00:00:00:01", "00:00:00:00:00:02"
    )
    cmd = seen[0]
    assert cmd[cmd.index("-c") - 1] == "-I"
