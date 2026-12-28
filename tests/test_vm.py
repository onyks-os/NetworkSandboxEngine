"""nse.vm without QEMU (#56): a fake guest agent and a fake QMP on UNIX sockets.

The fake agent runs guest-exec locally, so status, output, timeouts and kills
are real processes; files are real files. The fake QMP creates the pcap file
filter-dump would, and the fake beacon agent appends the frames QEMU would
have seen. tests/test_vm_integration.py does the same against a real guest.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml

from nse import CaptureReport, ClockMap, TerminalEvent, _agents, stimuli, vm
from nse._agents.beacon import heartbeat_token
from nse.core import beacons
from nse.core.process import ProcessStartError
from nse.formats.beacon import clocked_frame
from nse.models.process import ProcessIdentity

BOOT = "0f0e0d0c-0b0a-0908-0706-050403020100"


class Server(threading.Thread):
    """Newline-delimited JSON on a UNIX socket, one connection at a time."""

    def __init__(
        self, path: Path, handle: Callable[[socket.socket, bytes], None], greeting: bytes = b""
    ) -> None:
        super().__init__(daemon=True)
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(path))
        self.listener.listen()
        self.handle, self.greeting = handle, greeting
        self.conn: socket.socket | None = None

    def run(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.conn = conn
            if self.greeting:
                conn.sendall(self.greeting)
            buffer = b""
            with conn:
                while True:
                    try:
                        block = conn.recv(1 << 20)
                    except OSError:
                        break
                    if not block:
                        break
                    buffer += block
                    while b"\n" in buffer:
                        line, buffer = buffer.split(b"\n", 1)
                        self.handle(conn, line)

    def emit(self, message: dict[str, Any]) -> None:
        assert self.conn is not None
        self.conn.sendall(json.dumps(message).encode() + b"\n")

    def close(self) -> None:
        self.listener.close()


def _pcap_record(frame: bytes, at: float | None = None) -> bytes:
    now = (time.time() if at is None else at) - 3558.6  # filter-dump's clock is its own
    return struct.pack("<IIII", int(now), int(now % 1 * 1e6), len(frame), len(frame)) + frame


class FakeGuest:
    """The guest agent and QMP of one fake machine."""

    def __init__(self, control: Path) -> None:
        self.processes: dict[int, subprocess.Popen[bytes]] = {}
        self.files: dict[int, Any] = {}
        self.hmp: list[str] = []
        self.links: dict[str, bool] = {}
        self.pcap: Path | None = None  # what _write() writes to
        self.pcaps: dict[int, Path] = {}  # by NIC, while its capture runs
        self.ahead: dict[Path, float] = {}  # each filter-dump counts from its own second
        self.removed: list[str] = []
        self.stale = True  # the first agent connection finds an old reply first
        self.beacon_frames = 2
        self.suspend_error = False
        self.dumps: list[dict[str, Any]] = []
        self.refuse_dump = False
        self.boot = BOOT
        self.beats: list[tuple[int, float]] = [(0, -0.4), (1, -0.2), (2, -0.1)]
        self.systemd, self.beating = 257, ""
        self.seeds: dict[int, str] = {}  # of the heartbeats, by NIC
        self.last_words: list[tuple[bytes, float]] = []  # frames around the power-off
        self.actions = {"reboot": "reset", "shutdown": "poweroff"}
        self.powers_off_instead = False
        self.ran: list[str] = []  # the QMP commands that move the machine
        self.process = subprocess.Popen(["sleep", "60"])
        self.qmp = Server(control / "qmp", self._qmp, b'{"QMP": {"version": {}}}\n')
        self.qga = Server(control / "qga", self._qga)
        self.qmp.start()
        self.qga.start()

    # ------------------------------------------------------------------ QMP

    def _qmp(self, conn: socket.socket, line: bytes) -> None:
        request = json.loads(line)
        name, args = request["execute"], request.get("arguments", {})
        reply: dict[str, Any] = {"return": {}, "id": request["id"]}
        self.qmp.emit({"event": "NOISE"})  # events arrive between replies
        if name == "object-add":
            if self.refuse_dump:
                refusal = {"class": "GenericError", "desc": "no filter"}
                conn.sendall(json.dumps({"error": refusal, "id": request["id"]}).encode() + b"\n")
                return
            self.dumps.append(args)
            self.pcap = Path(args["file"])
            self.pcaps[int(args["id"].removeprefix("nse-capture-"))] = self.pcap
            self.ahead[self.pcap] = 7 * len(self.dumps)
            self.pcap.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        elif name == "object-del":
            if self.pcaps.pop(int(args["id"].removeprefix("nse-capture-")), None) is None:
                gone = {"class": "GenericError", "desc": "no such object"}
                conn.sendall(json.dumps({"error": gone, "id": request["id"]}).encode() + b"\n")
                return
            self.removed.append(args["id"])
        elif name == "netdev_del":
            self.removed.append(args["id"])
        elif name == "query-status":
            reply["return"] = {"status": "running"}
        elif name == "set_link":
            self.links[args["name"]] = args["up"]
        elif name == "human-monitor-command":
            self.hmp.append(args["command-line"])
            reply["return"] = "Error: refused\r\n" if "bad thing" in args["command-line"] else ""
        elif name == "set-action":
            self.actions.update(args)
            self.ran.append(name)
        elif name in ("system_reset", "cont"):
            self.ran.append(name)
            if name == "system_reset":
                self.qmp.emit({"event": "RESET", "data": {"guest": False}})
        elif name == "system_wakeup":
            conn.sendall(json.dumps(reply).encode() + b"\n")
            self.qmp.emit({"event": "WAKEUP"})
            return
        elif name == "device_del":
            self.removed.append(args["id"])
            conn.sendall(json.dumps(reply).encode() + b"\n")
            self.qmp.emit({"event": "DEVICE_DELETED", "data": {"device": args["id"]}})
            return
        elif name == "boom":
            reply = {
                "error": {"class": "GenericError", "desc": "no such command"},
                "id": request["id"],
            }
        conn.sendall(json.dumps(reply).encode() + b"\n")

    # ------------------------------------------------------------------ guest agent

    def _qga(self, conn: socket.socket, line: bytes) -> None:
        if line.startswith(b"\xff"):
            token = json.loads(line[1:])["arguments"]["id"]
            if self.stale:
                self.stale = False
                conn.sendall(b'{"return": 1}\n\xff{"return": 2}\n')
            conn.sendall(b"\xff" + json.dumps({"return": token}).encode() + b"\n")
            return
        request = json.loads(line)
        name, args = request["execute"], request.get("arguments", {})
        conn.sendall(b'{"return": {}, "id": 7}\n')  # someone else's reply
        try:
            result = self._agent(name, args)
        except OSError as exc:
            reply: dict[str, Any] = {"error": {"class": "GenericError", "desc": str(exc)}}
        else:
            if result is _NO_REPLY:
                return
            reply = {"return": result}
        reply["id"] = request["id"]
        conn.sendall(json.dumps(reply).encode() + b"\n")

    def _agent(self, name: str, args: dict[str, Any]) -> Any:
        if name == "guest-ping":
            return {}
        if name == "guest-exec":
            argv = [args["path"], *args.get("arg", [])]
            if argv[:2] == ["/bin/sh", "-c"] and "systemd-run" in argv[2] and "{" not in argv[2]:
                argv = ["/bin/true" if self.systemd >= 255 else "/bin/false"]
            elif argv[:2] == ["/bin/sh", "-c"] and "systemd-run" in argv[2]:
                self.beating = argv[2]
                plan = argv[2][argv[2].rindex('{"iface"') : argv[2].rindex("}") + 1]
                self.seeds[_nic(json.loads(plan)["iface"])] = json.loads(plan)["seed"]
                self._beat(_nic(json.loads(plan)["iface"]), 0, time.time())
                argv = ["/bin/true"]
            elif argv[:2] == ["/bin/sh", "-c"] and "python3 -I -S -c" in argv[2]:
                argv = ["/bin/sh", "-c", f"echo '{json.dumps(self._beacon(argv[2]))}'"]
            elif argv[:2] == ["/bin/sh", "-c"] and "/sys/class/net/" in argv[2]:
                mac = re.search(r"= ([0-9a-f:]{17}) ", argv[2])
                assert mac is not None
                argv = ["/bin/sh", "-c", f"echo eth{int(mac[1][-2:], 16)}"]
            process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.processes[process.pid] = process
            return {"pid": process.pid}
        if name == "guest-exec-status":
            process = self.processes[args["pid"]]
            if process.poll() is None:
                return {"exited": False}
            out, err = process.communicate()
            status: dict[str, Any] = {
                "exited": True,
                "out-data": base64.b64encode(out).decode(),
                "err-data": base64.b64encode(err).decode(),
            }
            if b"TRUNCATE" in out:
                status["out-truncated"] = True
            if process.returncode < 0:
                status["signal"] = -process.returncode
            else:
                status["exitcode"] = process.returncode
            return status
        if name == "guest-file-open":
            handle = len(self.files) + 1
            self.files[handle] = open(args["path"], args["mode"])  # noqa: SIM115 - closed below
            return handle
        if name == "guest-file-write":
            return {"count": self.files[args["handle"]].write(base64.b64decode(args["buf-b64"]))}
        if name == "guest-file-read":
            data = self.files[args["handle"]].read(args["count"])
            return {"count": len(data), "buf-b64": base64.b64encode(data).decode(), "eof": not data}
        if name == "guest-file-close":
            self.files.pop(args["handle"]).close()
            return {}
        if name == "guest-suspend-ram":
            if self.suspend_error:
                raise OSError("suspend not supported")
            self.qmp.emit({"event": "SUSPEND"})
            return _NO_REPLY
        if name == "guest-shutdown":
            if args["mode"] == "reboot" and self.actions["reboot"] == "shutdown":
                assert self.actions["shutdown"] == "pause"
                self._die("guest-shutdown" if self.powers_off_instead else "guest-reset")
            elif args["mode"] == "reboot":
                self.qmp.emit({"event": "RESET", "data": {"guest": True}})
            else:
                self._die()
                self.process.terminate()
            return _NO_REPLY
        raise OSError(f"unknown command {name}")

    def _write(self, frame: bytes, at: float) -> None:
        if self.pcap is not None:
            with self.pcap.open("ab") as pcap:
                pcap.write(_pcap_record(frame, at + self.ahead[self.pcap]))

    def _beat(self, nic: int, n: int, at: float) -> None:
        self.pcap = self.pcaps[nic]
        clock, token = int(at * 1e9), heartbeat_token(self.seeds[nic], n)
        for follow_up in (False, True):
            frame = clocked_frame("heartbeat", token, BOOT, clock, clock, follow_up=follow_up)
            self._write(frame, at)

    def _die(self, reason: str = "guest-shutdown") -> None:
        """Beat until the power-off, which comes 0.4 s after the first heartbeat."""
        at = time.time() + 0.4
        for nic in self.seeds:
            for n, offset in self.beats[1:]:
                self._beat(nic, n, at + offset)
        for frame, offset in self.last_words:
            self._write(frame, at + offset)
        stamp = {"seconds": int(at), "microseconds": int(at % 1 * 1e6)}
        data = {"guest": True, "reason": reason}
        self.qmp.emit({"event": "SHUTDOWN", "timestamp": stamp, "data": data})

    def _beacon(self, command: str) -> dict[str, Any]:
        plan = json.loads(shlex.split(command)[-1])
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        mac = bytes.fromhex("525400000000")
        frames = [
            clocked_frame(
                plan["label"],
                plan["token"],
                self.boot,
                int(now * 1e9),
                int(now * 1e9),
                source_mac=mac,
            ),
            clocked_frame(
                plan["label"],
                plan["token"],
                self.boot,
                int(now * 1e9),
                int(now * 1e9),
                follow_up=True,
                source_mac=mac,
            ),
        ]
        self.pcap = self.pcaps.get(_nic(plan["iface"]))
        for frame in frames[: self.beacon_frames]:
            self._write(frame, time.time())
        return {
            "event": "beacon", "label": plan["label"], "token": plan["token"], "iface": plan["iface"],
            "sent_at": time.time(), "mac": "52:54:00:00:00:00", "boot_id": self.boot,
            "monotonic_before": now, "boottime_before": now, "monotonic_after": now, "boottime_after": now,
        }  # fmt: skip

    def close(self) -> None:
        self.qmp.close()
        self.qga.close()
        for process in [self.process, *self.processes.values()]:
            if process.poll() is None:
                process.kill()
            process.wait()
        for file in self.files.values():
            file.close()


_NO_REPLY = object()


def _nic(iface: str) -> int:
    return int(iface.removeprefix("eth"))


@pytest.fixture
def machine(tmp_path: Path) -> Iterator[tuple[vm.Machine, FakeGuest]]:
    m = vm.Machine("fake", tmp_path / "base.qcow2", tmp_path, nics=["user", "user"])
    control = tmp_path / "control"
    control.mkdir()
    guest = FakeGuest(control)
    m._control = control
    m._qmp = vm._QMP(control / "qmp")
    m.process = guest.process
    (tmp_path / "fake").mkdir()
    yield m, guest
    guest.close()
    m.close()


# --------------------------------------------------------------------------- images


def test_verify_image_by_digest_and_by_checksums(tmp_path: Path) -> None:
    image = tmp_path / "base.qcow2"
    image.write_bytes(b"image")
    sha512 = hashlib.sha512(b"image").hexdigest()
    assert vm.verify_image(image, digest=f"sha512:{sha512.upper()}") == f"sha512:{sha512}"
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(f"{hashlib.sha256(b'image').hexdigest()} *base.qcow2\nffff other.qcow2\n")
    assert vm.verify_image(image, checksums=sums).startswith("sha256:")


@pytest.mark.parametrize(
    ("sums", "match"),
    [
        ("", "0 times"),
        ("aa base.qcow2\nbb base.qcow2\n", "2 times"),
        ("abcd base.qcow2\n", "unrecognised digest"),
        (f"{'0' * 128} base.qcow2\n", "expected"),
    ],
)
def test_verify_image_refuses(tmp_path: Path, sums: str, match: str) -> None:
    image = tmp_path / "base.qcow2"
    image.write_bytes(b"image")
    (tmp_path / "SUMS").write_text(sums)
    with pytest.raises(vm.MachineError, match=match):
        vm.verify_image(image, checksums=tmp_path / "SUMS")


def test_verify_image_refuses_a_weak_digest_and_a_shared_image(tmp_path: Path) -> None:
    image = tmp_path / "base.qcow2"
    image.write_bytes(b"image")
    with pytest.raises(ValueError, match="one of"):
        vm.verify_image(image, digest=f"md5:{hashlib.md5(b'image').hexdigest()}")
    good = f"sha256:{hashlib.sha256(b'image').hexdigest()}"
    assert vm.verify_image(image, digest=good) == good
    image.chmod(0o666)
    with pytest.raises(vm.MachineError, match="another user"):
        vm.verify_image(image, digest=good)
    image.chmod(0o644)
    tmp_path.chmod(0o777)
    try:
        with pytest.raises(vm.MachineError, match="another user"):
            vm.verify_image(image, digest=good)
    finally:
        tmp_path.chmod(0o700)


def test_verify_image_needs_exactly_one_reference(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        vm.verify_image(tmp_path / "x")
    with pytest.raises(ValueError, match="exactly one"):
        vm.verify_image(tmp_path / "x", digest="sha512:00", checksums=tmp_path / "y")
    with pytest.raises(ValueError, match="algorithm"):
        vm.verify_image(tmp_path / "x", digest="md6:00")


# --------------------------------------------------------------------------- command line


def test_the_command_line_keeps_control_off_the_network(tmp_path: Path) -> None:
    code, template = tmp_path / "code.fd", tmp_path / "vars.fd"
    code.write_bytes(b"c")
    template.write_bytes(b"v")
    m = vm.Machine(
        "box", tmp_path / "base.qcow2", tmp_path, nics=["user", "socket,mcast=230.0.0.1:1234"],
        firmware=(code, template), qemu_args=["-device", "virtio-rng-pci"], qemu="/opt/qemu",
    )  # fmt: skip
    m.work.mkdir()
    m._control = tmp_path / "c"
    argv = m.command()
    joined = " ".join(argv)
    assert "-nodefaults" in argv
    assert "-device VGA" in " ".join(argv)  # or the guest may reset in a loop
    assert argv[-2:] == ["-device", "virtio-rng-pci"]
    assert "-netdev user,id=net0" in joined
    assert "-netdev socket,mcast=230.0.0.1:1234,id=net1" in joined
    assert f"id=nic1,mac={m.macs[1]}" in joined
    assert m.macs[0] != m.macs[1]
    assert "name=org.qemu.guest_agent.0" in joined
    assert f"unix:{tmp_path / 'c' / 'qmp'}" in joined
    assert (m.work / "firmware-vars.fd").read_bytes() == b"v"
    assert "seed.iso" not in joined


@pytest.mark.skipif(
    not (shutil.which("genisoimage") or shutil.which("xorriso")), reason="no ISO tool"
)
def test_user_data_becomes_a_cidata_seed(tmp_path: Path) -> None:
    m = vm.Machine("box", tmp_path / "base.qcow2", tmp_path, user_data="#cloud-config\n")
    m.work.mkdir()
    m._control = tmp_path / "c"
    m._control.mkdir()
    assert f"file={m._control / 'seed.iso'},if=virtio,format=raw,readonly=on" in m.command()
    assert b"CIDATA" in (m._control / "seed.iso").read_bytes().upper()
    assert "local-hostname: box" in (m._control / "meta-data").read_text()


def test_start_reports_what_qemu_said(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image = tmp_path / "base.qcow2"
    image.write_bytes(b"not an image at all")
    m = vm.Machine("box", image, tmp_path, qemu="false")
    info = json.dumps({"format": "raw", "virtual-size": 1 << 20})
    monkeypatch.setattr(vm, "_run", lambda argv: info if argv[1] == "info" else "")
    monkeypatch.setattr(vm, "_tool", lambda name: name)
    with pytest.raises(vm.MachineError, match="QEMU did not start"):
        m.start()
    assert m._control is None
    assert not m.booted


def test_start_checks_the_image_first(tmp_path: Path) -> None:
    image = tmp_path / "base.qcow2"
    image.write_bytes(b"image")
    m = vm.Machine("box", image, tmp_path, digest="sha512:" + "0" * 128)
    with pytest.raises(vm.MachineError, match="expected"):
        m.start()
    assert not (tmp_path / "box").exists()


def test_run_reports_the_tool_error() -> None:
    with pytest.raises(vm.MachineError, match="exited 1"):
        vm._run(["sh", "-c", "echo nope >&2; exit 1"])


def test_nothing_works_before_start(tmp_path: Path) -> None:
    m = vm.Machine("box", tmp_path / "base.qcow2", tmp_path)
    for call in (lambda: m.qmp("query-status"), lambda: m.wait_for_qmp_event("X", 1),
                 lambda: m.mark("x"), lambda: m._agent("guest-ping")):  # fmt: skip
        with pytest.raises(vm.MachineError):
            call()
    with pytest.raises(vm.MachineError, match="no capture"):
        m.stop_capture()
    m.close()  # idempotent on a machine that never started


# --------------------------------------------------------------------------- commands


def test_execute_succeed_fail(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, _guest = machine
    assert m.succeed("echo one", "echo two") == "one\ntwo\n"
    assert m.execute("echo out; echo err >&2; exit 3") == (3, "out\n")
    assert m.execute("kill -9 $$") == (137, "")
    assert m.execute("sleep 5", check_return=False) == (-1, "")
    assert m.fail("echo no; false") == "no\n"
    with pytest.raises(vm.MachineError, match="exited 1: err"):
        m.succeed("echo err >&2; false")
    with pytest.raises(vm.MachineError, match="should have failed"):
        m.fail("true")
    with pytest.raises(vm.MachineError, match="truncated"):
        m.succeed("echo TRUNCATE")


def test_a_command_past_its_timeout_is_killed(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    with pytest.raises(TimeoutError, match=r"after 0\.3s"):
        m.execute("sleep 30", timeout=0.3)
    sleeper = next(p for p in guest.processes.values() if p.args == ["/bin/sh", "-c", "sleep 30"])
    assert sleeper.wait(5) == -9


def test_waits(machine: tuple[vm.Machine, FakeGuest], tmp_path: Path) -> None:
    m, _guest = machine
    flag = tmp_path / "flag"
    threading.Timer(0.5, flag.touch).start()
    m.wait_for_file(str(flag), timeout=10)
    assert m.wait_until_succeeds(f"test -e {flag} && echo ok", 5) == "ok\n"
    assert m.wait_until_fails("false", 5) == ""
    with pytest.raises(TimeoutError, match="still exits 1"):
        m.wait_until_succeeds("false", 0.5)


def test_wait_for_unit(
    machine: tuple[vm.Machine, FakeGuest], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    states = iter(["activating\n", "active\n"])
    monkeypatch.setattr(m, "succeed", lambda command, timeout: next(states))
    m.wait_for_unit("x.service", timeout=5)
    monkeypatch.setattr(m, "succeed", lambda command, timeout: "failed\n")
    with pytest.raises(vm.MachineError, match="failed"):
        m.wait_for_unit("x.service", timeout=5)
    monkeypatch.setattr(m, "succeed", lambda command, timeout: "inactive\n")
    with pytest.raises(TimeoutError, match="inactive"):
        m.wait_for_unit("x.service", timeout=0)


def test_wait_for_open_port_asks_ss(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    seen: list[str] = []
    monkeypatch.setattr(m, "wait_until_succeeds", lambda command, timeout: seen.append(command))
    m.wait_for_open_port(22)
    assert seen == ["ss -Htln 'sport = :22' | grep -q ."]


def test_copy_both_ways(machine: tuple[vm.Machine, FakeGuest], tmp_path: Path) -> None:
    m, _guest = machine
    blob = os.urandom(vm._CHUNK * 2 + 5)
    (tmp_path / "in").write_bytes(blob)
    m.copy_from_host(tmp_path / "in", str(tmp_path / "guest" / "deep" / "blob"))
    m.copy_from_machine(str(tmp_path / "guest" / "deep" / "blob"), tmp_path / "out")
    assert (tmp_path / "out").read_bytes() == blob
    with pytest.raises(vm.MachineError, match="guest-file-open"):
        m.copy_from_machine(str(tmp_path / "missing"), tmp_path / "out2")


def test_copy_from_machine_stops_at_max_bytes(
    machine: tuple[vm.Machine, FakeGuest], tmp_path: Path
) -> None:
    m, _guest = machine
    (tmp_path / "in").write_bytes(b"x" * (vm._CHUNK + 1))
    m.copy_from_host(tmp_path / "in", str(tmp_path / "guest" / "big"))
    with pytest.raises(vm.MachineError, match="larger than"):
        m.copy_from_machine(str(tmp_path / "guest" / "big"), tmp_path / "out", max_bytes=vm._CHUNK)


def test_a_chatty_guest_cannot_hold_an_agent_call_past_its_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [0.0]

    class Chatty:
        def __init__(self, path: Path, timeout: float) -> None:
            pass

        def send(self, data: bytes) -> None:
            pass

        def read(self, timeout: float | None) -> bytes:
            if timeout is not None and timeout <= 0:
                raise TimeoutError("no reply")
            now[0] += 1
            return b'{"other": 1}'

        def close(self) -> None:
            pass

    monkeypatch.setattr(vm, "_Lines", Chatty)
    monkeypatch.setattr(vm.time, "monotonic", lambda: now[0])
    with pytest.raises(TimeoutError):
        vm._agent(Path("qga"), "guest-ping", None, reply=True)
    assert now[0] <= 11


def test_an_agent_error_is_a_machine_error(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, _guest = machine
    with pytest.raises(vm.MachineError, match="unknown command guest-nope"):
        m._agent("guest-nope")


def test_wait_for_agent_gives_up_when_qemu_is_gone(tmp_path: Path) -> None:
    m = vm.Machine("box", tmp_path / "base.qcow2", tmp_path)
    m._control = tmp_path
    m.process = subprocess.Popen(["true"])
    m.process.wait()
    with pytest.raises(vm.MachineError, match="QEMU exited"):
        m.wait_for_agent(5)
    m.process = subprocess.Popen(["sleep", "5"])
    with pytest.raises(TimeoutError, match="silent"):
        m.wait_for_agent(0)
    m.close()


# --------------------------------------------------------------------------- monitor and power


def test_qmp_events_and_monitor(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    assert m.qmp("query-status") == {"status": "running"}
    assert m.wait_for_qmp_event("NOISE", 1) == {"event": "NOISE"}
    assert m.wait_for_qmp_event(lambda e: e["event"] == "NOISE", 1)["event"] == "NOISE"
    with pytest.raises(TimeoutError, match="no NEVER QMP event"):
        m.wait_for_qmp_event("NEVER", 0.2)
    with pytest.raises(vm.MachineError, match="no such command"):
        m.qmp("boom")
    assert m.send_monitor_command("info network") == ""
    with pytest.raises(vm.MachineError, match="refused"):
        m._hmp("bad thing")
    m.block()
    assert guest.links == {"nic0": False, "nic1": False}
    m.unblock(1)
    assert guest.links == {"nic0": False, "nic1": True}
    with pytest.raises(ValueError, match="no nic2"):
        m.block(2)


def test_suspend_wakeup_reboot_shutdown(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    m.suspend(5)
    m.wakeup(5)
    m.reboot(5)
    guest.suspend_error = True
    with pytest.raises(vm.MachineError, match="suspend not supported"):
        m.suspend(5)
    m.shutdown(5)
    assert not m.booted


def test_a_shutdown_command_killed_by_the_shutdown_is_no_refusal(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    """systemd stops the agent, and the command under it, before that has ended."""
    m, guest = machine
    accept = guest._agent
    killed, starts = "child process has terminated abnormally", True

    def answer(name: str, args: dict[str, Any]) -> Any:
        if name != "guest-shutdown":
            return accept(name, args)
        if starts:
            accept(name, args)
        raise OSError(killed)

    monkeypatch.setattr(guest, "_agent", answer)
    m.reboot(5)
    m.start_capture()
    assert m.reboot_capture()[0].window_complete is True
    starts = False
    with pytest.raises(TimeoutError):  # killed by something else: the event never comes
        m.reboot(0.2)
    killed = "child process has failed to shutdown"
    with pytest.raises(vm.MachineError, match="failed to shutdown"):
        m.reboot(5)


def test_wait_for_shutdown_times_out(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, _guest = machine
    with pytest.raises(TimeoutError, match="still running"):
        m.wait_for_shutdown(0.1)
    m.crash()
    assert not m.booted


def test_swap_network(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    m.swap_network(1, "user,net=10.0.9.0/24")
    assert m.nics[1] == "user,net=10.0.9.0/24"
    assert m._netdevs[1] != "net1"
    assert guest.hmp == [
        f"netdev_add user,net=10.0.9.0/24,id={m._netdevs[1]}",
        f"device_add virtio-net-pci,netdev={m._netdevs[1]},id=nic1,mac={m.macs[1]}",
    ]


# --------------------------------------------------------------------------- capture


def test_a_capture_bracketed_by_beacons(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    start = m.start_capture()
    assert start.label == "start"
    assert start.clock is not None
    assert start.clock.boot_id == BOOT
    with pytest.raises(vm.MachineError, match="already running"):
        m.start_capture()
    assert guest.pcap is not None
    with guest.pcap.open("ab") as pcap:
        pcap.write(_pcap_record(b"\xff" * 12 + b"\x08\x00" + b"x" * 46))
    middle = m.mark("middle")
    report, packets = m.stop_capture()
    assert [b.label for b in report.beacons_expected] == ["start", "middle", "stop"]
    assert report.beacons_missing == []
    assert report.window_complete is True
    assert len(packets) == 1
    assert middle.token in {s.token for s in report.beacons_seen}
    assert not m._running


def test_a_missing_closing_beacon_makes_the_window_incomplete(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, guest = machine
    m.start_capture()
    guest.beacon_frames = 0  # QEMU never forwarded it
    # Each wait jumps 5 s ahead, so the wait for the closing beacon gives up at once.
    real_monotonic, real_sleep, skipped = time.monotonic, time.sleep, [0.0]

    def sleep(seconds: float) -> None:
        skipped[0] += 5
        real_sleep(min(seconds, 0.01))

    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(time, "monotonic", lambda: real_monotonic() + skipped[0])
    report, _packets = m.stop_capture()
    assert report.beacons_missing == ["stop"]
    assert report.window_complete is False


def test_a_capture_goes_on_across_a_swap(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    m.start_capture(1, maxlen=128)
    guest._write(b"\xff" * 12 + b"\x08\x00" + b"old" + bytes(43), time.time())
    m.swap_network(1, "user,net=10.0.9.0/24")
    guest._write(b"\xff" * 12 + b"\x08\x00" + b"new" + bytes(43), time.time())
    report, packets = m.stop_capture()
    assert [d["maxlen"] for d in guest.dumps] == [128, 128]
    assert guest.dumps[1]["netdev"] == m._netdevs[1] != guest.dumps[0]["netdev"]
    assert [b.label for b in report.beacons_seen] == ["start", "unplug", "swap", "stop"]
    assert report.window_complete is True, report.errors
    assert [bytes(p)[14:17] for p in packets] == [b"old", b"new"]
    seen = [b.seen_at for b in report.beacons_seen]
    assert seen == sorted(seen)
    assert seen[-1] - seen[0] < 5  # one clock, though the second file is 7 s ahead


def test_a_swap_that_fails_leaves_the_window_incomplete(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, guest = machine
    m.start_capture()
    guest.refuse_dump = True
    with pytest.raises(vm.MachineError, match="no filter"):
        m.swap_network(0, "user")
    report, _packets = m.stop_capture()
    assert report.window_complete is False
    assert any("swapped under the capture" in error for error in report.errors)


def test_a_new_link_that_never_comes_up_fails_the_swap(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    calls: list[str] = []

    def mark(capture: Any, label: str, timeout: float) -> None:
        calls.append(label)
        raise vm.MachineError("Network is down")

    monkeypatch.setattr(m, "_mark", mark)
    with pytest.raises(vm.MachineError, match="Network is down"):
        m._mark_when_up(vm._Capture(0, None, []), "swap", 0.3)
    assert len(calls) > 1


@pytest.mark.parametrize(
    ("beacon_frames", "boot", "ahead", "problem"),
    [
        (0, BOOT, 0.0, "was not captured"),
        (2, BOOT.replace("0f", "ff"), 0.0, "rebooted"),
        (2, BOOT, 0.5, "not whole seconds"),
    ],
)
def test_links_whose_clocks_cannot_be_joined_are_an_error(
    machine: tuple[vm.Machine, FakeGuest],
    monkeypatch: pytest.MonkeyPatch,
    beacon_frames: int,
    boot: str,
    ahead: float,
    problem: str,
) -> None:
    m, guest = machine
    m.start_capture()
    mark_when_up = m._mark_when_up

    def change(capture: Any, label: str, timeout: float) -> Any:
        guest.beacon_frames, guest.boot = beacon_frames, boot
        write = guest._write
        monkeypatch.setattr(guest, "_write", lambda frame, at: write(frame, at + ahead))
        beacon = mark_when_up(capture, label, timeout)
        guest.beacon_frames = 2
        return beacon

    monkeypatch.setattr(m, "_mark_when_up", change)
    m.swap_network(0, "user")
    report, _packets = m.stop_capture()
    assert report.window_complete is False
    assert any(problem in error for error in report.errors), report.errors


def test_a_snap_length_that_would_cut_a_beacon_is_refused(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, _guest = machine
    with pytest.raises(ValueError, match="at least 84"):
        m.start_capture(maxlen=vm.MIN_MAXLEN - 1)
    m.start_capture(maxlen=vm.MIN_MAXLEN)
    m.mark("nine char")
    with pytest.raises(ValueError, match="does not fit"):
        m.mark("ten chars!")
    frame = clocked_frame("nine char", "0" * 32, BOOT, 1, 1)
    assert len(frame) == vm.MIN_MAXLEN


def test_the_disk_is_never_smaller_than_the_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs: list[list[str]] = []

    def run(argv: list[str]) -> str:
        runs.append(argv)
        if argv[1] == "create":
            raise vm.MachineError("stop here")
        return json.dumps({"format": "qcow2", "virtual-size": 3 << 30})

    monkeypatch.setattr(vm, "_run", run)
    monkeypatch.setattr(vm, "_tool", lambda name: name)
    small = vm.Machine("small", "base.qcow2", tmp_path, disk_size=(3 << 30) - 1)
    with pytest.raises(ValueError, match="below the image"):
        small.start()
    for size, expected in ((8 << 30, 8 << 30), (None, 3 << 30)):
        with vm.Machine("ok", "base.qcow2", tmp_path, disk_size=size) as m:
            with pytest.raises(vm.MachineError, match="stop here"):
                m.start()
            assert runs[-1][-1] == str(expected)


def test_a_power_off_closes_the_window(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    m.start_capture()
    guest.last_words = [(b"\xff" * 12 + b"\x08\x00" + bytes(46), -0.05)]
    report, packets = m.power_off()
    terminal = report.terminal
    assert isinstance(terminal, TerminalEvent)
    assert terminal.problems == []
    assert terminal.event == "SHUTDOWN"
    assert terminal.heartbeats_seen == 3
    assert terminal.blind_interval == pytest.approx(0.1, abs=0.09)
    assert report.window_complete is True
    assert len(packets) == 1
    with pytest.raises(vm.MachineError, match="no capture is running"):
        m.power_off()


@pytest.mark.parametrize(
    ("beats", "last_words", "problem"),
    [
        ([(0, -0.4), (2, -0.1)], [], "1 heartbeat\\(s\\) missing"),
        ([(0, -0.4)], [], "without a heartbeat"),
        ([(0, -0.4), (1, -0.2), (2, -0.1)], [(b"\xff" * 60, 0.2)], "1 frame\\(s\\) read after"),
    ],
)
def test_a_power_off_that_cannot_vouch_is_inconclusive(
    machine: tuple[vm.Machine, FakeGuest],
    beats: list[tuple[int, float]],
    last_words: list[tuple[bytes, float]],
    problem: str,
) -> None:
    m, guest = machine
    guest.beats, guest.last_words = beats, last_words
    m.start_capture()
    report, _packets = m.power_off(heartbeat=0.1, max_gap=0.35)
    assert report.window_complete is None
    assert report.terminal is not None
    assert re.search(problem, " ".join(report.terminal.problems)), report.terminal


def test_a_capture_without_heartbeats_says_so(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    terminal = vm._terminal_event(
        path, ["0" * 32], elapsed=1.0, clock_error=0.1, interval=0.1, max_gap=1.0
    )
    assert terminal.problems == ["no heartbeat was read"]
    assert terminal.blind_interval is None
    assert terminal.largest_gap is None


def test_power_off_needs_a_capture_a_sane_interval_and_heartbeats(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, guest = machine
    with pytest.raises(vm.MachineError, match="no capture is running"):
        m.power_off()
    m.start_capture()
    with pytest.raises(ValueError, match="max_gap"):
        m.power_off(heartbeat=1.0, max_gap=1.0)
    monkeypatch.setattr(m, "_exec", lambda *args: (-1, "", ""))
    clock = iter(range(0, 10_000, 5))
    with monkeypatch.context() as patch:
        patch.setattr(vm.time, "monotonic", lambda: float(next(clock)))
        with pytest.raises(vm.MachineError, match="no heartbeat reached the capture"):
            m._start_heartbeats("eth0", "0" * 32, 0.1, m._running[0].path, survive=True)
    assert guest.process.poll() is None  # not powered off: nothing would have watched it


def test_a_beacon_that_cannot_be_sent_stops_the_capture(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    monkeypatch.setattr(
        beacons, "agent_report", lambda out: (_ for _ in ()).throw(ValueError("no root"))
    )
    with pytest.raises(vm.MachineError, match="beacon 'start' not sent"):
        m.start_capture()
    assert not m._running
    with pytest.raises(vm.MachineError, match="no capture"):
        m.mark("x")


def test_a_beacon_the_guest_chose_is_refused(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    m.start_capture()
    real = beacons.agent_report
    monkeypatch.setattr(
        beacons, "agent_report", lambda out: real(out).model_copy(update={"token": "f" * 32})
    )
    with pytest.raises(vm.MachineError, match="another beacon than 'middle'"):
        m.mark("middle")


def test_no_interface_with_the_mac(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    real = m.succeed
    monkeypatch.setattr(
        m, "succeed", lambda *c, **k: "" if "/sys/class/net" in c[0] else real(*c, **k)
    )
    with pytest.raises(vm.MachineError, match="no interface with MAC"):
        m.start_capture()


# --------------------------------------------------------------------------- run_process (#126)


def test_run_process_reports_how_it_ended(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, _guest = machine
    result = asyncio.run(m.run_process(["/bin/sh", "-c", "echo out; echo err >&2; exit 3"]))
    assert (result.termination, result.returncode) == ("exited", 3)
    assert (result.stdout, result.stderr) == (b"out\n", b"err\n")
    assert result.argv == ["/bin/sh", "-c", "echo out; echo err >&2; exit 3"]
    assert result.identity.uids[0] == os.getuid()  # the process's own report
    assert result.output_complete
    assert result.started_at <= result.ended_at
    assert asyncio.run(m.run_process(["sh", "-c", "echo TRUNCATE"])).output_complete is False
    assert asyncio.run(m.run_process(["sh", "-c", "kill -9 $$"])).returncode == -9


def test_run_process_kills_past_its_timeout(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    result = asyncio.run(m.run_process(["sleep", "30"], timeout=0.3))
    assert (result.termination, result.stdout) == ("timeout", None)
    sleeper = next(p for p in guest.processes.values() if p.pid == result.pid)
    assert sleeper.wait(5) == -9


def test_run_process_never_falls_back_to_root(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, guest = machine
    if os.getuid() == 0:
        pytest.skip("as root, setpriv can apply any identity")
    before = len(guest.processes)
    monkeypatch.setattr(m, "agent_context", lambda: None)
    with pytest.raises(ProcessStartError) as caught:
        asyncio.run(m.run_process(["true"], identity=ProcessIdentity(uid=0, gid=0)))
    assert caught.value.reason == "identity_unsupported"
    assert len(guest.processes) == before + 1  # only the check ran, not the application


def test_an_identity_report_that_does_not_match_is_refused() -> None:
    report = Path("/proc/self/status").read_bytes()
    other = os.getuid() + 1
    with pytest.raises(ProcessStartError) as caught:
        vm._verified(report, ProcessIdentity(uid=other, gid=other), "guest")
    assert caught.value.reason == "identity_mismatch"
    with pytest.raises(ProcessStartError, match="no identity report"):
        vm._verified(b"not a status", ProcessIdentity(), "guest")
    assert vm._verified(report, ProcessIdentity(), "guest").uids[0] == os.getuid()


def test_a_stimulus_runs_in_the_guest(machine: tuple[vm.Machine, FakeGuest]) -> None:
    """The fake guest runs locally: the stimulus reaches a UDP socket on this host."""
    m, _guest = machine
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        stimulus = stimuli.udp("127.0.0.1", server.getsockname()[1])
        result = asyncio.run(stimulus.run(m, python=sys.executable))
        assert result.outcome == "sent", result.describe()
        assert result.probe_id.encode() in server.recv(2048)


def test_the_agents_fit_in_one_argument() -> None:
    """Linux limits one argv element to 128 KiB (MAX_ARG_STRLEN); the agents travel in one."""
    for name in ("stimulus", "shape", "beacon"):
        assert len(_agents.source(name).encode()) < 128 * 1024 // 2


# --------------------------------------------------------------------------- the host's side


def test_a_folder_far_above_the_image_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    top = tmp_path / "top"
    image = top / "a" / "b" / "base.qcow2"
    image.parent.mkdir(parents=True)
    for folder in (top, top / "a", top / "a" / "b"):
        folder.chmod(0o755)
    image.write_bytes(b"image")
    good = f"sha256:{hashlib.sha256(b'image').hexdigest()}"
    assert vm.verify_image(image, digest=good) == good
    top.chmod(0o777)
    with pytest.raises(vm.MachineError, match="another user"):
        vm.verify_image(image, digest=good)
    top.chmod(0o1777)  # as /tmp
    assert vm.verify_image(image, digest=good) == good
    top.chmod(0o775)
    for private in (True, False):  # the owner's own group, as umask 002 gives
        monkeypatch.setattr(vm, "_private_group", lambda status, private=private: private)
        if private:
            assert vm.verify_image(image, digest=good) == good
        else:
            with pytest.raises(vm.MachineError, match="another user"):
                vm.verify_image(image, digest=good)


def test_a_private_group_is_the_owners_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    status = os.stat_result((0o775, 0, 0, 0, 1000, 1000, 0, 0, 0, 0))
    owner = SimpleNamespace(pw_name="ann")
    monkeypatch.setattr(vm.pwd, "getpwuid", lambda uid: owner)
    for name, members, private in (
        ("ann", [], True),
        ("ann", ["bob"], False),
        ("staff", [], False),
    ):
        group = SimpleNamespace(gr_name=name, gr_mem=members)
        monkeypatch.setattr(vm.grp, "getgrgid", lambda gid, group=group: group)
        assert vm._private_group(status) is private
    monkeypatch.setattr(vm.grp, "getgrgid", MagicMock(side_effect=KeyError))
    assert not vm._private_group(status)


def test_tools_are_not_looked_up_in_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "qemu-img").write_text("#!/bin/sh\n")
    (tmp_path / "qemu-img").chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    with contextlib.suppress(FileNotFoundError):  # not installed here
        assert not vm._tool("qemu-img").startswith(str(tmp_path))
    assert vm._tool(str(tmp_path / "qemu-img")) == str(tmp_path / "qemu-img")


def test_a_guest_that_keeps_talking_does_not_hold_a_call_without_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Chatty:
        def __init__(self, path: Path, timeout: float) -> None:
            self.token = 0

        def send(self, data: bytes) -> None:
            self.token = json.loads(data.lstrip(b"\xff"))["arguments" if b"sync" in data else "id"]
            self.token = self.token["id"] if isinstance(self.token, dict) else self.token
            self.synced = b"sync" not in data

        def read(self, timeout: float) -> bytes:
            if timeout <= 0:
                raise TimeoutError
            if not self.synced:
                return b"\xff" + json.dumps({"return": self.token}).encode()
            time.sleep(0.005)
            return b'{"id": "other"}'

        def close(self) -> None:
            pass

    monkeypatch.setattr(vm, "_Lines", Chatty)
    began = time.monotonic()
    assert vm._agent(Path("x"), "guest-shutdown", None, reply=False) is None
    assert time.monotonic() - began < 5


def test_a_copy_has_a_deadline(
    machine: tuple[vm.Machine, FakeGuest], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    answers = {"guest-file-open": 1, "guest-file-read": {"buf-b64": "eA==", "eof": False}}
    monkeypatch.setattr(m, "wait_for_agent", lambda timeout=0: None)
    monkeypatch.setattr(
        m, "_agent", lambda command, arguments=None, reply=True: answers.get(command)
    )
    with pytest.raises(TimeoutError, match="not copied in"):
        m.copy_from_machine("/dev/zero", tmp_path / "out", timeout=0.05)


def test_a_repeated_beacon_at_a_swap_joins_nothing(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, guest = machine
    m.start_capture()
    write = guest._write

    def twice(frame: bytes, at: float) -> None:
        write(frame, at)
        write(frame, at + 7)

    mark_when_up = m._mark_when_up

    def change(capture: Any, label: str, timeout: float) -> Any:
        monkeypatch.setattr(guest, "_write", twice)
        beacon = mark_when_up(capture, label, timeout)
        monkeypatch.setattr(guest, "_write", write)
        return beacon

    monkeypatch.setattr(m, "_mark_when_up", change)
    m.swap_network(0, "user")
    report, _packets = m.stop_capture()
    assert report.window_complete is False
    assert any("repeated or forged" in error for error in report.errors), report.errors


def test_a_token_is_found_across_two_reads(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"..tok")
    search = vm._Search(path, b"token")
    assert search.count() == 0
    with path.open("ab") as file:
        file.write(b"en..token")
    assert search.count() == 2
    assert search.count() == 2


def test_the_size_of_what_the_guest_writes_can_be_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    qemu = tmp_path / "qemu"
    qemu.write_text(
        '#!/bin/sh\nsleep 0.2\nhead -c 100000 /dev/zero > "$OUT"\necho "went on: $?" >&2\n'
    )
    qemu.chmod(0o755)
    monkeypatch.setenv("OUT", str(tmp_path / "grown"))
    info = json.dumps({"format": "raw", "virtual-size": 1 << 20})
    monkeypatch.setattr(vm, "_run", lambda argv: info if argv[1] == "info" else "")
    monkeypatch.setattr(vm, "_tool", lambda name: name)
    m = vm.Machine("box", "base", tmp_path, qemu=str(qemu), max_file_bytes=4096)
    with pytest.raises(vm.MachineError, match="did not start"):
        m.start()
    assert (tmp_path / "grown").stat().st_size == 4096


@pytest.mark.parametrize(
    ("info", "said"),
    [
        ({"format": "qcow2", "backing-filename": "/etc/shadow"}, "backing"),
        ({"format": "qcow2", "full-backing-filename": "/etc/shadow"}, "backing"),
        (
            {
                "format": "qcow2",
                "format-specific": {"type": "qcow2", "data": {"data-file": "/etc/shadow"}},
            },
            "data-file",
        ),
        ({"format": "vmdk"}, "format"),  # its extents are other files, by name
    ],
)
def test_an_image_that_names_other_files_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, info: dict[str, Any], said: str
) -> None:
    reply = json.dumps({"virtual-size": 1 << 20, **info})
    monkeypatch.setattr(vm, "_run", lambda argv: reply if argv[1] == "info" else "")
    monkeypatch.setattr(vm, "_tool", lambda name: name)
    m = vm.Machine("box", tmp_path / "base", tmp_path, qemu="false")
    with pytest.raises(vm.MachineError, match=said):
        m.start()
    assert not m.work.exists()


def test_a_work_folder_others_can_change_is_refused_without_a_digest_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    info = json.dumps({"format": "raw", "virtual-size": 1 << 20})
    monkeypatch.setattr(vm, "_run", lambda argv: info if argv[1] == "info" else "")
    monkeypatch.setattr(vm, "_tool", lambda name: name)
    m = vm.Machine("box", tmp_path / "base", tmp_path, qemu="false")
    m.work.mkdir()
    m.work.chmod(0o777)
    with pytest.raises(vm.MachineError, match="can be changed by another user"):
        m.start()
    assert not (m.work / "qemu.log").exists()


# --------------------------------------------------------------------------- one deadline per call


@pytest.fixture
def unanswered(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> vm.Machine:
    """A guest whose agent answered once and then went silent."""
    m, _guest = machine
    m.wait_for_agent()

    def silent(*_: Any, **__: Any) -> Any:
        time.sleep(0.05)
        raise vm.MachineError("no answer")

    monkeypatch.setattr(m, "_agent", silent)
    return m


@pytest.mark.parametrize(
    "call",
    [
        lambda m, path: m.execute("true", timeout=0.3),
        lambda m, path: asyncio.run(m.run_process(["true"], timeout=0.3)),
        lambda m, path: m.copy_from_machine("/etc/hostname", path / "out", timeout=0.3),
    ],
    ids=["execute", "run_process", "copy_from_machine"],
)
def test_a_silent_agent_does_not_outlast_the_callers_timeout(
    unanswered: vm.Machine, tmp_path: Path, call: Any
) -> None:
    began = time.monotonic()
    with pytest.raises((TimeoutError, vm.MachineError)):
        call(unanswered, tmp_path)
    assert time.monotonic() - began < 5


def test_a_copy_into_the_guest_ends_at_its_timeout(
    machine: tuple[vm.Machine, FakeGuest], tmp_path: Path
) -> None:
    m, _guest = machine
    (tmp_path / "source").write_bytes(b"x" * 100)
    with pytest.raises(TimeoutError):
        m.copy_from_host(tmp_path / "source", str(tmp_path / "target"), timeout=0)


# --------------------------------------------------------------------------- the work folder


def _starting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **options: Any) -> vm.Machine:
    info = json.dumps({"format": "raw", "virtual-size": 1 << 20})
    monkeypatch.setattr(vm, "_run", lambda argv: info if argv[1] == "info" else "")
    monkeypatch.setattr(vm, "_tool", lambda name: name)
    return vm.Machine("box", tmp_path / "base", tmp_path, qemu="false", **options)


@pytest.mark.parametrize("existing", [False, True])
def test_the_work_folder_is_its_users_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: bool
) -> None:
    m = _starting(tmp_path, monkeypatch)
    if existing:
        m.work.mkdir(mode=0o755)
    with pytest.raises(vm.MachineError):  # "false" is no QEMU
        m.start()
    assert m.work.stat().st_mode & 0o777 == 0o700


def test_an_image_nobody_vouches_for_is_warned_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "base").write_bytes(b"image")
    with pytest.raises(vm.MachineError):
        _starting(tmp_path, monkeypatch).start()
    assert "booted unchecked" in caplog.text
    caplog.clear()
    digest = f"sha256:{hashlib.sha256(b'image').hexdigest()}"
    with pytest.raises(vm.MachineError):
        _starting(tmp_path, monkeypatch, digest=digest).start()
    assert "booted unchecked" not in caplog.text


def test_an_image_behind_a_link_in_a_shared_folder_is_refused(tmp_path: Path) -> None:
    """The link's own folder is checked too, not only where the image and the path are."""
    safe, shared = tmp_path / "safe", tmp_path / "shared"
    safe.mkdir()
    shared.mkdir()
    (safe / "base").write_bytes(b"image")
    (shared / "hop").symlink_to(safe)
    (tmp_path / "entry").symlink_to(shared / "hop")
    digest = f"sha256:{hashlib.sha256(b'image').hexdigest()}"
    assert vm.verify_image(tmp_path / "entry" / "base", digest=digest)
    shared.chmod(0o777)
    with pytest.raises(vm.MachineError, match="another user"):
        vm.verify_image(tmp_path / "entry" / "base", digest=digest)


def test_a_report_names_the_nics_that_were_not_captured(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, _guest = machine
    m.start_capture(1)
    report, _packets = m.stop_capture()
    assert report.uncaptured == [f"nic{i}" for i in range(len(m.nics)) if i != 1]
    assert report.uncaptured


# --------------------------------------------------------------------------- several NICs


_FRAME = b"\xff" * 12 + b"\x08\x00"


def _send(guest: FakeGuest, nic: int, text: bytes) -> None:
    guest.pcap = guest.pcaps[nic]
    guest._write(_FRAME + text + bytes(46 - len(text)), time.time())


def test_captures_on_every_nic_open_and_close_together(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, guest = machine
    starts = m.start_captures()
    assert sorted(starts) == [0, 1]
    _send(guest, 0, b"zero")
    _send(guest, 1, b"one")
    marks = m.mark_all("middle")
    assert marks[0].token != marks[1].token
    assert (marks[0].iface, marks[1].iface) == ("eth0", "eth1")
    results = m.stop_captures()
    assert sorted(results) == [0, 1]
    for nic, text in ((0, b"zero"), (1, b"one!")):
        report, packets = results[nic]
        assert report.window_complete is True, report.errors
        assert [b.label for b in report.beacons_seen] == ["start", "middle", "stop"]
        assert report.uncaptured == []
        assert len(packets) == 1
        assert bytes(packets[0])[14:17] == text[:3]
        assert report.between(packets, starts[nic], marks[nic]) == packets
    assert not m._running
    assert guest.pcaps == {}


def test_captures_started_or_stopped_apart_name_each_other(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, _guest = machine
    m.start_capture(0)
    m.start_capture(1)  # nic0's window is older, so nic1 was not covered for all of it
    first, _ = m.stop_capture(0)
    assert first.uncaptured == ["nic1"]
    last, _ = m.stop_capture()  # the only one left: no need to say which
    assert last.uncaptured == ["nic0"]


def test_with_several_captures_the_nic_must_be_named(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, _guest = machine
    for call in (m.mark_all, lambda _: m.stop_captures(), lambda _: m.power_off_captures()):
        with pytest.raises(vm.MachineError, match="no capture is running"):
            call("x")
    m.start_captures([1, 0])
    for ambiguous in (lambda: m.mark("x"), m.stop_capture, m.power_off):
        with pytest.raises(vm.MachineError, match="nic0, nic1 are being captured"):
            ambiguous()
    assert m.mark("x", 1).iface == "eth1"
    m.stop_capture(1)
    with pytest.raises(vm.MachineError, match="no capture is running on nic1"):
        m.mark("x", 1)
    assert m.mark("x").iface == "eth0"


def test_start_captures_refuses_what_it_cannot_do(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    with pytest.raises(ValueError, match="no NIC"):
        m.start_captures([])
    with pytest.raises(ValueError, match="has no nic7"):
        m.start_captures([0, 7])
    m.start_capture(1)
    with pytest.raises(vm.MachineError, match="already running on nic1"):
        m.start_captures()
    assert sorted(guest.pcaps) == [1]  # nic0 was not left recording


def test_a_capture_that_cannot_start_leaves_none_behind(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, guest = machine
    dump = m._dump

    def second_fails(nic: int, path: Path, maxlen: int | None) -> None:
        if nic == 1:
            raise vm.MachineError("no filter")
        dump(nic, path, maxlen)

    monkeypatch.setattr(m, "_dump", second_fails)
    with pytest.raises(vm.MachineError, match="no filter"):
        m.start_captures()
    assert not m._running
    assert guest.pcaps == {}


def test_a_swap_leaves_the_other_capture_alone(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, _guest = machine
    m.start_captures()
    m.swap_network(1, "user,net=10.0.9.0/24")
    results = m.stop_captures()
    assert [b.label for b in results[0][0].beacons_seen] == ["start", "stop"]
    assert [b.label for b in results[1][0].beacons_seen] == ["start", "unplug", "swap", "stop"]
    assert all(report.window_complete is True for report, _ in results.values())


def test_power_off_ends_every_capture(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, _guest = machine
    m.start_captures()
    results = m.power_off_captures()
    assert sorted(results) == [0, 1]
    for report, _packets in results.values():
        assert report.terminal is not None
        assert report.window_complete is True, report.terminal
        assert report.uncaptured == []


def test_a_nic_is_plugged_and_unplugged(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    assert m.plug("user,net=10.0.7.0/24") == 2
    assert m.macs[2].endswith(":02")
    assert guest.hmp == [
        "netdev_add user,net=10.0.7.0/24,id=net2",
        f"device_add virtio-net-pci,netdev=net2,id=nic2,mac={m.macs[2]}",
    ]
    assert m.guest_interface(2) == "eth2"
    m.block(2)
    assert guest.links == {"nic2": False}
    m.start_capture(2)
    with pytest.raises(vm.MachineError, match="nic2 is being captured"):
        m.unplug(2)
    m.stop_capture()
    m.unplug(2)
    assert guest.removed[-2:] == ["nic2", "net2"]
    for gone in (m.block, m.unplug, m.start_capture, m.guest_interface):
        with pytest.raises(ValueError, match="has no nic2"):
            gone(2)
    guest.links.clear()
    m.block()
    assert sorted(guest.links) == ["nic0", "nic1"]
    assert sorted(m.start_captures()) == [0, 1]
    assert m.stop_captures()[0][0].uncaptured == []
    assert m.plug("user") == 3  # an index means one NIC for good


def test_a_plugged_nic_can_be_captured_before_the_guest_sees_it(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, guest = machine
    m.start_captures()
    nic = m.plug("user", capture=True, maxlen=128)
    assert guest.dumps[-1]["netdev"] == "net2"
    assert guest.dumps[-1]["maxlen"] == 128
    m.mark("plugged", nic)
    results = m.stop_captures(required_bytes=64)
    assert [report.uncaptured for report, _ in results.values()] == [[], [], []]
    assert [b.label for b in results[nic][0].beacons_seen] == ["plugged", "stop"]
    assert results[nic][0].window_complete is True


def test_a_nic_plugged_without_a_capture_is_named_by_the_others(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, _guest = machine
    m.start_captures()
    nic = m.plug("user")
    m.unplug(nic)  # it was there for a while, and nobody watched it
    results = m.stop_captures()
    assert [report.uncaptured for report, _ in results.values()] == [["nic2"], ["nic2"]]


def test_a_plug_that_fails_leaves_no_nic(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, guest = machine
    with pytest.raises(vm.MachineError, match="refused"):
        m.plug("bad thing")
    assert len(m.nics) == 2
    with pytest.raises(ValueError, match="maxlen"):
        m.plug("user", capture=True, maxlen=1)

    def unseen(*_args: Any) -> Any:
        raise vm.MachineError("no interface")

    monkeypatch.setattr(m, "guest_interface", unseen)
    with pytest.raises(vm.MachineError, match="no interface"):
        m.plug("user", capture=True, timeout=0.1)
    assert guest.pcaps == {}
    assert "net2" in guest.removed
    assert "nic2" in guest.removed
    assert not m._running
    with pytest.raises(ValueError, match="has no nic2"):
        m.block(2)


def test_copied_files_have_the_mode_asked_for_whatever_the_umask(
    machine: tuple[vm.Machine, FakeGuest], tmp_path: Path
) -> None:
    m, _guest = machine
    (tmp_path / "in").write_bytes(b"x")
    guest = tmp_path / "guest-fs"
    umask = os.umask(0o077)  # Fedora's guest agent has it
    try:
        m.copy_from_host(tmp_path / "in", str(guest / "a" / "b" / "plain"))
        m.copy_from_host(tmp_path / "in", str(guest / "a" / "program"), mode=0o755)
        (guest / "a" / "open").write_bytes(b"longer than before")
        (guest / "a" / "open").chmod(0o666)
        m.copy_from_host(tmp_path / "in", str(guest / "a" / "open"))
        with pytest.raises(ValueError, match="mode"):
            m.copy_from_host(tmp_path / "in", str(guest / "x"), mode=-1)
    finally:
        os.umask(umask)
    assert [stat.S_IMODE(p.stat().st_mode) for p in (guest, guest / "a", guest / "a" / "b")] == [
        0o755
    ] * 3
    modes = {
        p: stat.S_IMODE((guest / "a" / p).stat().st_mode) for p in ("b/plain", "program", "open")
    }
    assert modes == {"b/plain": 0o644, "program": 0o755, "open": 0o644}
    assert (guest / "a" / "open").read_bytes() == b"x"


@pytest.mark.parametrize(
    ("command", "lost"),
    [
        ("guest-exec", TimeoutError("no reply")),
        ("guest-exec-status", TimeoutError("no reply")),
        ("guest-exec-status", vm.MachineError("guest agent guest-exec-status: no such PID")),
        ("guest-exec-status", ConnectionResetError("reset")),
    ],
)
def test_waiting_survives_an_agent_that_restarts_but_execute_does_not(
    machine: tuple[vm.Machine, FakeGuest],
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    lost: Exception,
) -> None:
    m, _guest = machine
    pause = time.sleep  # shorter, not none: every try leaves the fake guest a process
    monkeypatch.setattr(vm.time, "sleep", lambda _s: pause(0.05))
    real, losses = m._agent, [0]

    def agent(name: str, *args: Any, **options: Any) -> Any:
        if name == command and losses[0]:
            losses[0] -= 1
            raise lost
        return real(name, *args, **options)

    monkeypatch.setattr(m, "_agent", agent)
    for call, asked in ((m.wait_until_succeeds, "echo ok"), (m.wait_until_fails, "false")):
        losses[0] = 2
        assert call(asked, 30) in ("ok\n", "")
        assert losses[0] == 0
    losses[0] = 1
    with pytest.raises((TimeoutError, vm.MachineError, OSError)):
        m.execute("true")
    losses[0] = 10**6
    with pytest.raises(TimeoutError):
        m.wait_until_succeeds("true", 0.2)


def test_waiting_does_not_retry_a_command_the_agent_refuses(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    real = m._agent

    def agent(name: str, *args: Any, **options: Any) -> Any:
        if name == "guest-exec":
            raise vm.MachineError("guest-exec has been disabled")
        return real(name, *args, **options)

    monkeypatch.setattr(m, "_agent", agent)
    with pytest.raises(vm.MachineError, match="disabled"):
        m.wait_until_succeeds("true", 30)


CONFINED = "system_u:system_r:virt_qemu_ga_t:s0"


def _selinux(m: vm.Machine, monkeypatch: pytest.MonkeyPatch, context: str) -> None:
    real = m._exec

    def execute(command: str, *args: Any, **options: Any) -> tuple[int, str, str]:
        if command == "id -Z":
            return (0, context + "\n", "") if context else (1, "", "id: no SELinux")
        return real(command, *args, **options)

    monkeypatch.setattr(m, "_exec", execute)


def test_a_denied_command_names_the_domain_that_confines_the_agent(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _guest = machine
    _selinux(m, monkeypatch, CONFINED)
    assert m.agent_context() == CONFINED
    denied = "echo 'mkdir: Permission denied' >&2; exit 1"
    with pytest.raises(vm.MachineError, match=r"(?s)Permission denied.*virt_qemu_ga_t.*UNCONFINED"):
        m.succeed(denied)
    with pytest.raises(TimeoutError, match="virt_qemu_ga_t"):
        m.wait_until_succeeds(denied, 0.1)
    with pytest.raises(vm.MachineError) as other:
        m.succeed("echo 'no such file' >&2; exit 1")
    assert "virt_qemu_ga_t" not in str(other.value)
    monkeypatch.setattr(
        beacons,
        "agent_report",
        lambda out: (_ for _ in ()).throw(ValueError("PermissionError(13, 'Permission denied')")),
    )
    with pytest.raises(vm.MachineError, match=r"beacon 'start' not sent.*virt_qemu_ga_t"):
        m.start_capture()


@pytest.mark.parametrize("context", ["", "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"])
def test_a_denied_command_blames_no_domain_that_confines_nothing(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch, context: str
) -> None:
    m, _guest = machine
    _selinux(m, monkeypatch, context)
    assert m.agent_context() == (context or None)
    with pytest.raises(vm.MachineError) as denied:
        m.succeed("echo 'Permission denied' >&2; exit 1")
    assert "SELinux" not in str(denied.value)


def test_the_selinux_recipe_is_cloud_config_that_restarts_the_agent_once() -> None:
    config = yaml.safe_load("#cloud-config\n" + vm.UNCONFINED_AGENT + "packages: [nftables]\n")
    [script] = config["bootcmd"]
    assert script.splitlines()[0].endswith("&& exit 0")
    assert "setenforce" not in script
    assert subprocess.run(["sh", "-n", "-c", script], check=False).returncode == 0


def test_the_heartbeats_survive_the_final_kill_where_systemd_allows_it(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, guest = machine
    m.start_capture()
    report, _packets = m.power_off()
    terminal = report.terminal
    assert terminal is not None
    assert "SurviveFinalKillSignal=yes" in guest.beating
    assert terminal.survive_final_kill is True
    assert [seen.label for seen in terminal.heartbeats] == ["heartbeat"] * 3
    assert terminal.began_at == terminal.heartbeats[0].seen_at
    assert all(seen.clock and seen.clock.bracketed for seen in terminal.heartbeats)
    assert "heartbeat" not in {seen.label for seen in report.beacons_seen}


def test_a_guest_with_an_older_systemd_powers_off_and_the_report_says_so(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, guest = machine
    guest.systemd, guest.beats = 252, [(0, -0.4)]
    m.start_capture()
    report, _packets = m.power_off(heartbeat=0.1, max_gap=0.35)
    assert report.terminal is not None
    assert "SurviveFinalKillSignal" not in guest.beating
    assert report.terminal.survive_final_kill is False
    assert "could not be told to spare them" in " ".join(report.terminal.problems)


def test_a_repeated_heartbeat_is_kept_twice_and_the_clock_map_uses_neither(tmp_path: Path) -> None:
    tokens, path = [f"{n:032x}" for n in range(3)], tmp_path / "x.pcap"
    frames = [
        (clocked_frame("heartbeat", tokens[n], boot, int(at * 1e9), int(at * 1e9), follow_up=f), at)
        for n, boot, at in (
            (0, BOOT, 10.0),
            (1, BOOT, 10.2),
            (2, BOOT, 10.4),
            (2, BOOT[::-1], 10.5),
        )
        for f in (False, True)
    ]
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    path.write_bytes(header + b"".join(_pcap_record(frame, 5000 + at) for frame, at in frames))
    terminal = vm._terminal_event(
        path, tokens, elapsed=0.6, clock_error=0.0, interval=0.2, max_gap=1.0, survive=True
    )
    assert [seen.token for seen in terminal.heartbeats] == [*tokens, tokens[2]]
    report, _packets = CaptureReport.from_pcap(path)
    clock = ClockMap.from_report(
        report.model_copy(update={"terminal": terminal, "beacons_seen": []})
    )
    [boot] = clock.boots
    assert (boot.boot_id, boot.beacons, boot.last_boottime) == (BOOT, 2, 10.2)
    assert boot.ended_at == terminal.at
    assert any("seen 2 times" in problem for problem in clock.problems)


def test_a_reboot_ends_the_window_and_the_machine_starts_again(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, guest = machine
    m.start_captures()
    results = m.reboot_captures()
    assert sorted(results) == [0, 1]
    for report, _packets in results.values():
        assert report.terminal is not None
        assert report.terminal.event == "SHUTDOWN (guest-reset)"
        assert report.window_complete is True, report.terminal
        assert report.uncaptured == []
    assert guest.ran == ["set-action", "set-action", "system_reset", "cont"]
    assert guest.actions == {"reboot": "reset", "shutdown": "poweroff"}
    assert guest.process.poll() is None
    m.reboot()  # the RESET that NSE asked for is not taken for this one's
    m.start_capture()
    report, _packets = m.stop_capture()
    assert report.terminal is None


def test_a_guest_that_powers_off_instead_says_so(machine: tuple[vm.Machine, FakeGuest]) -> None:
    m, guest = machine
    guest.powers_off_instead = True
    m.start_capture()
    report, _packets = m.reboot_capture()
    assert report.terminal is not None
    assert report.terminal.event == "SHUTDOWN (guest-shutdown)"
    assert report.window_complete is True


def test_a_reboot_that_never_comes_leaves_the_machine_as_it_was(
    machine: tuple[vm.Machine, FakeGuest], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, guest = machine
    monkeypatch.setattr(guest, "_die", lambda reason: None)
    m.start_capture()
    with pytest.raises(TimeoutError, match="SHUTDOWN"):
        m.reboot_capture(timeout=0.3)
    assert guest.ran == ["set-action", "set-action"]
    assert guest.actions == {"reboot": "reset", "shutdown": "poweroff"}


def test_a_reboot_capture_needs_a_capture_and_a_sane_interval(
    machine: tuple[vm.Machine, FakeGuest],
) -> None:
    m, guest = machine
    with pytest.raises(vm.MachineError, match="no capture is running"):
        m.reboot_captures()
    m.start_capture()
    with pytest.raises(ValueError, match="shorter than max_gap"):
        m.reboot_capture(heartbeat=1.0, max_gap=0.5)
    assert guest.ran == []
