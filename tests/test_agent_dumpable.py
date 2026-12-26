"""Every in-sandbox agent makes itself non-dumpable before it reports anything.

Code with the agent's UID could otherwise reach its stdout or memory through
/proc and ptrace, and forge the report NSE reads.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from nse import _agents
from nse.core.process import _launch_command
from nse.models.process import ProcessIdentity

_WHO = ProcessIdentity(uid=os.getuid(), gid=os.getgid())
AGENTS = ["beacon", "receiver", "shape", "stimulus"]


@pytest.mark.parametrize("name", AGENTS)
def test_the_agent_turns_off_dumpable_first_thing(name: str) -> None:
    source = _agents.source(name)
    main = source[source.index("\ndef main(") :]
    assert "_undumpable()" in main.split("\n\n")[0]
    check = (
        "import sys, ctypes\n"
        "namespace = {'__name__': 'agent'}\n"
        "exec(sys.stdin.read(), namespace)\n"
        "namespace['_undumpable']()\n"
        "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))\n"  # PR_GET_DUMPABLE
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", check],
        input=source,
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.strip() == "0"


@pytest.mark.parametrize("name", AGENTS)
def test_an_agent_already_traced_reports_nothing(name: str) -> None:
    """prctl does not detach a tracer that attached while the interpreter started."""
    traced = (
        "import ctypes, sys\n"
        "namespace = {'__name__': 'agent'}\n"
        "exec(sys.stdin.read(), namespace)\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "assert libc.ptrace(0, 0, 0, 0) == 0\n"  # PTRACE_TRACEME: the parent traces it
        "try:\n    namespace['_undumpable']()\n"
        "except PermissionError as exc:\n    print('refused', exc)\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", traced],
        input=_agents.source(name),
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.startswith("refused")
    assert "is tracing this one" in done.stdout


@pytest.mark.parametrize("name", AGENTS)
def test_an_agent_is_never_an_ordinary_process_of_its_identity(name: str) -> None:
    """setpriv and sh would leave it open to its UID until the agent's own prctl."""
    command = _launch_command([sys.executable, "-I", "-S", "-c", _agents.source(name), "{}"], _WHO)
    assert not any(part.endswith(("/setpriv", "/sh")) for part in command)
    assert command[0] == sys.executable


def test_another_program_keeps_the_ordinary_launch_chain() -> None:
    for argv in (["sleep", "1"], [sys.executable, "-I", "-S", "-c", "print(1)", "{}"]):
        assert any(part.endswith("/sh") for part in _launch_command(argv, _WHO))
