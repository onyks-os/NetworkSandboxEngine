"""Keep test ownership journals isolated from the machine's real NSE state."""

import asyncio
import os
import resource
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from hypothesis import settings

from nse.core import host_firewall, resource_registry
from nse.core.resource_network import Inspection, NetworkResources
from nse.core.resource_registry import Resource

# Property tests (#62) run the same examples on every machine: a CI failure
# reproduces locally, and a green run is not luck of the draw. fuzz.yml (#63)
# picks a random, longer profile with NSE_HYPOTHESIS_PROFILE.
settings.register_profile("nse", derandomize=True, max_examples=300, deadline=None)
settings.register_profile("fuzz", max_examples=5_000, deadline=None)
settings.register_profile("fuzz-long", max_examples=100_000, deadline=None)
settings.load_profile(os.environ.get("NSE_HYPOTHESIS_PROFILE", "nse"))


@pytest.fixture(autouse=True)
def runtime_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "runtime"
    monkeypatch.setattr(resource_registry, "RUNTIME_DIR", directory)
    return directory


@pytest.fixture(autouse=True)
def quiet_host_firewall(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never read the machine's own ruleset: the diagnostic is tested on its own."""
    monkeypatch.setattr(host_firewall, "_findings", [])
    monkeypatch.setattr(host_firewall, "_warned", False)


@pytest.fixture
def resource_kernel(monkeypatch: pytest.MonkeyPatch) -> None:
    """Kernel observations for existing tests that already mock every mutation.

    Ownership/recovery tests use their own stateful kernel or the real kernel;
    they must not use this fixture.
    """
    monkeypatch.setattr(NetworkResources, "identity", lambda self, name: (1, 1))
    monkeypatch.setattr(NetworkResources, "namespace_exists", lambda self, name: False)
    monkeypatch.setattr(NetworkResources, "links", lambda self, name: [])
    monkeypatch.setattr(NetworkResources, "routes", lambda self, version: [])
    monkeypatch.setattr(NetworkResources, "unmarked", lambda self: [])
    monkeypatch.setattr("nse.core.netns_controller._IPV6_CONF", Path("/nonexistent"))

    def inspect(self: NetworkResources, resource: Resource, marker: str) -> Inspection:
        return Inspection("owned", resource.name, resource.netns)

    monkeypatch.setattr(NetworkResources, "inspect", inspect)


def finished(stdout: bytes = b"", stderr: bytes = b"", returncode: int | None = 0) -> MagicMock:
    """A process of asyncio's that wrote this and ended."""
    proc = MagicMock(returncode=returncode, wait=AsyncMock(return_value=returncode))
    for name, data in (("stdout", stdout), ("stderr", stderr)):
        pipe = asyncio.StreamReader()
        pipe.feed_data(data)
        pipe.feed_eof()
        setattr(proc, name, pipe)
    return proc


def fake_python(directory: Path, body: str) -> str:
    """An interpreter that starts as any does, answers the launch handshake, then runs *body*."""
    script = directory / "python"
    script.write_text(
        "#!/bin/sh\n"
        "while IFS= read -r line; do printf '%s\\n' \"$line\"; done >&0 </proc/$$/status\n"
        "printf 'nse-identity-end\\n' >&0\nread -r go || exit 125\nexec </dev/null\n" + body + "\n"
    )
    script.chmod(0o755)
    return str(script)


class LocalSandbox:
    """A stand-in sandbox that runs programs in the test's own namespace.

    It goes through the real launch chain (identity handshake, output capture,
    process-group stop), so stimuli and receivers run exactly as they do in a
    namespace, on loopback, without privileges. The namespace identity is a
    placeholder: NSE refuses to signal its own namespace, and no other process
    is in this one, so only the managed process group is ever signalled.
    """

    ext_iface = "lo"
    ext_netns = None

    async def start_process(self, argv: Any, **options: Any) -> Any:
        from nse.core.process import spawn_process

        return await spawn_process([], argv, netns=(1, 1), **options)

    async def run_process(self, argv: Any, *, timeout: float | None = None, **options: Any) -> Any:
        process = await self.start_process(argv, **options)
        return await process.wait(timeout)


@pytest.fixture
def local_sandbox() -> LocalSandbox:
    return LocalSandbox()


@pytest.fixture
def many_open_files() -> Iterator[None]:
    """Every descriptor opened from here on is above 1023, where select() refuses it."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 2048:
        pytest.skip("needs 2048 open files")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 2048), hard))
    held = [os.open(os.devnull, os.O_RDONLY)]
    try:
        while held[-1] < 1023:
            held.append(os.dup(held[0]))
        yield
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
