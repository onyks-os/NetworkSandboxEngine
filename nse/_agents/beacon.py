# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Send one clocked beacon (version 2) and its follow-up on an interface.

NSE runs this anywhere a capture should be marked from: a sandbox, or a VM
over ssh. It must run as root (or with ``CAP_NET_RAW``). The argument is a
JSON plan: ``{"iface": ..., "label": ..., "token": ...}``, where ``token`` (32 hex
digits) may be left out and is then drawn here; any other key is an error.

The beacon frame carries this machine's ``boot_id`` and its CLOCK_MONOTONIC and
CLOCK_BOOTTIME read just before the frame was sent. The follow-up, with the same
token, carries the clocks read just after. It prints one JSON line with
everything it sent (``"event": "beacon"``), or ``"event": "error"`` and exits
non-zero if it could not send.

The plan ``{"iface": ..., "label": ..., "seed": ..., "interval": ...}`` sends
heartbeats until the process is killed: beacon *n* (from 0) carries the token
:func:`heartbeat_token` derives from ``seed`` (32 hex digits) and *n*, one every
``interval`` seconds. A send that fails is skipped, never retried late. It
prints nothing.

The plan ``{"mark": LABEL}`` sends nothing: it prints an event mark, one JSON
line ``{"event": "mark", "label": ..., "boot_id": ..., "boottime": ...,
"monotonic": ...}`` (seconds), the clocks the beacons carry, read now. A
program can print the same line itself, as :func:`mark` builds it, at the
moment it wants placed on the capture's clock (``nse.ordering``).

The frame layout must match ``nse.formats.beacon.clocked_frame``; NSE's tests
check that it does.

Standard library only: this runs where NSE may not be installed.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import secrets
import socket
import struct
import sys
import time
import uuid

ETHERTYPE = 0x88B5
MAGIC = b"NSE-BEACON"
CLOCKED_VERSION = 2
MIN_FRAME = 60


def clocked_frame(
    label: str, token: str, boot_id: str, mono_ns: int, boot_ns: int, follow_up: bool, mac: bytes
) -> bytes:
    encoded = b"" if follow_up else label.encode()
    if len(encoded) > 64:
        raise ValueError("a beacon label is at most 64 bytes")
    raw_token = bytes.fromhex(token)
    if len(raw_token) != 16:
        raise ValueError("a beacon token is 32 hex digits")
    body = (
        MAGIC
        + bytes([CLOCKED_VERSION, 1 if follow_up else 0, len(encoded)])
        + raw_token
        + uuid.UUID(boot_id).bytes
        + struct.pack(">QQ", mono_ns, boot_ns)
        + encoded
    )
    data = b"\xff" * 6 + mac + ETHERTYPE.to_bytes(2, "big") + body
    return data.ljust(MIN_FRAME, b"\x00")


def clocks() -> tuple[int, int]:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC), time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def boot_id() -> str:
    with open("/proc/sys/kernel/random/boot_id") as f:
        return f.read().strip()


def mark(label: str) -> dict[str, object]:
    """This moment on the beacons' clocks, as ``nse.EventMark`` reads it."""
    boot = boot_id()
    mono, boottime = clocks()
    return {
        "event": "mark",
        "label": label,
        "boot_id": boot,
        "boottime": boottime / 1e9,
        "monotonic": mono / 1e9,
    }


PLAN_KEYS = {"iface", "label", "token"}


def send(plan: dict[str, str]) -> dict[str, object]:
    if not isinstance(plan, dict) or not set(plan) <= PLAN_KEYS:
        raise ValueError(f"a beacon plan is a JSON object with keys {sorted(PLAN_KEYS)}")
    iface, label = plan["iface"], plan["label"]
    token = plan.get("token") or secrets.token_hex(16)
    boot = boot_id()
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as sock:
        sock.bind((iface, 0))
        mac = bytes(sock.getsockname()[4])[:6]
        sent_at = time.time()
        mono_before, boot_before = clocks()
        sock.send(clocked_frame(label, token, boot, mono_before, boot_before, False, mac))
        mono_after, boot_after = clocks()
        sock.send(clocked_frame(label, token, boot, mono_after, boot_after, True, mac))
    return {
        "event": "beacon",
        "iface": iface,
        "label": label,
        "token": token,
        "mac": mac.hex(":"),
        "boot_id": boot,
        "sent_at": sent_at,
        "monotonic_before": mono_before / 1e9,
        "boottime_before": boot_before / 1e9,
        "monotonic_after": mono_after / 1e9,
        "boottime_after": boot_after / 1e9,
    }


HEARTBEAT_KEYS = {"iface", "label", "seed", "interval"}


def heartbeat_token(seed: str, n: int) -> str:
    """The token of heartbeat *n*: whoever knows *seed* can tell every heartbeat apart."""
    return hashlib.sha256(bytes.fromhex(seed) + n.to_bytes(8, "big")).hexdigest()[:32]


def heartbeat(plan: dict[str, object]) -> None:
    interval = float(plan["interval"])  # type: ignore[arg-type]
    if not 0 < interval <= 60:
        raise ValueError("a heartbeat interval is in (0, 60] seconds")
    beat = {"iface": str(plan["iface"]), "label": str(plan["label"])}
    n = 0
    while True:
        with contextlib.suppress(OSError):  # a link going down: the gap shows in the capture
            send({**beat, "token": heartbeat_token(str(plan["seed"]), n)})
        n += 1
        time.sleep(interval)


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
        if isinstance(plan, dict) and set(plan) == {"mark"}:
            report = mark(str(plan["mark"]))
        elif isinstance(plan, dict) and set(plan) == HEARTBEAT_KEYS:
            heartbeat(plan)
            return 0
        else:
            report = send(plan)
    except (OSError, ValueError, KeyError, IndexError) as exc:
        print(json.dumps({"event": "error", "error": repr(exc)}), flush=True)
        return 1
    print(json.dumps(report), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
