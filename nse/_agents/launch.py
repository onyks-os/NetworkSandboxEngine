# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Start an agent as another identity, with no moment at which that UID can reach it.

After ``setpriv`` changes the identity, every ``exec`` makes the process an
ordinary one again: code with the same UID can open its memory until the agent's
own ``prctl``. Here the interpreter starts with NSE's privileges, makes itself
non-dumpable, drops to the identity and then runs the agent, without an ``exec``
in between.

It speaks the protocol of the probe in :mod:`nse.core.process` on descriptor 0:
the identity as the kernel reports it, then a wait for ``go``. The agent's source
is compiled and run only after that. Arguments: the identity (JSON) and the agent's
source. The agent's own arguments follow ``go`` on its line, as a JSON list: every
process can read a command line, and they hold the probe ID that makes a packet
count as the probe's.
"""

import ctypes
import json
import os
import struct
import sys
from typing import Any

_SET_DUMPABLE, _SET_KEEPCAPS, _CAPBSET_DROP, _SET_NO_NEW_PRIVS, _AMBIENT = 4, 8, 24, 38, 47
_AMBIENT_RAISE, _AMBIENT_CLEAR = 2, 4
_CAPABILITY_VERSION_3 = 0x20080522


def _call(function: Any, *args: Any) -> None:
    if function(*args) != 0:
        code = ctypes.get_errno()
        raise OSError(code, f"{function.__name__}{args[:2]}: {os.strerror(code)}")


def drop(identity: "dict[str, Any]") -> None:
    libc = ctypes.CDLL(None, use_errno=True)

    def prctl(option: int, value: int, extra: int = 0) -> None:
        _call(libc.prctl, option, *(ctypes.c_ulong(v) for v in (value, extra, 0, 0)))

    prctl(_SET_DUMPABLE, 0)
    caps, uid, gid = identity["capabilities"], identity["uid"], identity["gid"]
    if caps is not None:
        for number in range(identity["last_cap"] + 1):
            if number not in caps:
                prctl(_CAPBSET_DROP, number)
        prctl(_SET_KEEPCAPS, 1)
    if identity["groups"] is not None:
        os.setgroups(identity["groups"])
    if gid is not None:
        os.setresgid(gid, gid, gid)
    if uid is not None:
        os.setresuid(uid, uid, uid)
    if caps is not None:
        mask = sum(1 << number for number in caps)
        low, high = mask & 0xFFFFFFFF, mask >> 32
        _call(
            libc.capset,
            struct.pack("Ii", _CAPABILITY_VERSION_3, 0),
            struct.pack("6I", low, low, low, high, high, high),
        )
        prctl(_AMBIENT, _AMBIENT_CLEAR)
        for number in caps:
            prctl(_AMBIENT, _AMBIENT_RAISE, number)
        prctl(_SET_KEEPCAPS, 0)
    if identity["no_new_privileges"]:
        prctl(_SET_NO_NEW_PRIVS, 1)
    prctl(_SET_DUMPABLE, 0)  # a change of UID sets it to fs.suid_dumpable


def main(argv: "list[str]") -> int:
    try:
        drop(json.loads(argv[1]))
    except OSError as exc:
        print(f"the identity cannot be applied: {exc}", file=sys.stderr)
        return 126
    with open("/proc/self/status", "rb") as status:
        os.write(0, status.read() + b"nse-identity-end\n")
    line = b""
    while not line.endswith(b"\n"):
        block = os.read(0, 65536)
        if not block:
            break
        line += block
    if line[:3] != b"go " or line[-1:] != b"\n":
        return 125
    null = os.open("/dev/null", os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    source = argv[2]
    sys.argv = ["-c", *json.loads(line[3:])]
    exec(compile(source, "<string>", "exec"), {"__name__": "__main__"})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
