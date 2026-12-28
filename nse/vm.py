# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
QEMU machines for network tests: control off the network, capture outside the guest.

A :class:`Machine` boots a disposable guest from a base image (a copy-on-write
overlay, an optional cloud-init seed) and controls it over the QEMU guest agent
on virtio-serial, never over the network under test, so the capture never holds
control traffic. Its method names follow the NixOS test driver's ``Machine``::

    from nse import vm

    with vm.Machine("client", image, workdir, nics=["user"], user_data=CLOUD_CONFIG) as m:
        m.start()
        m.wait_until_succeeds("cloud-init status --wait")
        m.start_capture()
        m.succeed("curl -s http://example.org/ || true")
        report, packets = m.stop_capture()
        assert report.window_complete

A machine is also a sandbox for stimuli: :meth:`Machine.run_process` is what
:meth:`nse.Stimulus.run` asks for, so ``await stimulus.run(m, python="python3")``
sends a stimulus from the guest and returns its ``StimulusResult``.

The capture is QEMU's ``filter-dump`` on the NIC's backend: what the guest sent
and received, below anything that runs inside it. :meth:`Machine.start_capture`
and :meth:`Machine.stop_capture` bracket it with beacons sent from inside the
guest, so an empty capture of a working NIC can be told apart from a capture
that saw nothing; :meth:`Machine.mark` adds more, and their clocks give a
:class:`~nse.models.clock.ClockMap` that stays valid across
:meth:`Machine.suspend`. A guest that powers off cannot send the closing one:
:meth:`Machine.power_off` ends the window at QEMU's ``SHUTDOWN`` event instead.

Needs QEMU with KVM, ``qemu-img``, ``genisoimage`` or ``xorriso`` for a seed,
and in the guest ``qemu-guest-agent`` with ``guest-exec`` allowed, plus
``python3`` for beacons; with SELinux enforcing, also :data:`UNCONFINED_AGENT`. Only the standard library and NSE are imported, and
nothing needs root on the host.
"""

from __future__ import annotations

import base64
import contextlib
import grp
import hashlib
import json
import logging
import os
import pwd
import re
import resource
import secrets
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import Any

from nse import _agents
from nse._agents.beacon import heartbeat_token
from nse.core import beacons
from nse.core.async_work import run_blocking
from nse.core.paths import resolve, resolve_optional, way
from nse.core.process import ProcessStartError, _setpriv_args
from nse.formats import beacon as beacon_format
from nse.formats import pcap
from nse.models.capture_report import (
    Beacon,
    BeaconSighting,
    CaptureReport,
    TerminalEvent,
    record_sighting,
)
from nse.models.process import EffectiveIdentity, ProcessIdentity, ProcessResult

__all__ = ["Machine", "MachineError", "verify_image"]

logger = logging.getLogger(__name__)

#: Runs as the final process (setpriv execs it): reports its own identity, then
#: becomes the application. "$@" is the application's argv.
_PROBE = """while IFS= read -r line; do printf '%s\\n' "$line"; done </proc/$$/status
printf 'nse-identity-end\\n'
exec "$@" </dev/null
"""
_IDENTITY_END = b"nse-identity-end\n"
_BEACON_BYTES = 75  # of a clocked beacon frame, before its label
#: Fewest bytes of a frame a capture may keep: a beacon with NSE's own longest label.
MIN_MAXLEN = _BEACON_BYTES + len("heartbeat")
_CHUNK = 1 << 20  # bytes per guest-file read or write
_MAX_REPLY = 64 << 20


#: cloud-config for a guest with SELinux enforcing, such as Fedora, to put in
#: ``user_data``. The policy confines the guest agent, and with it every command NSE
#: sends: no beacon can leave. This runs the agent in the domain of an administrator's
#: login; SELinux stays enforcing. An executable with the agent's own label cannot
#: enter that domain, hence the ``chcon``. cloud-init runs ``bootcmd`` at every boot,
#: and only the first may restart the agent: use :meth:`Machine.wait_until_succeeds`
#: for the first command after it.
UNCONFINED_AGENT = """\
bootcmd:
  - |
    [ -e /etc/systemd/system/qemu-guest-agent.service.d/unconfined.conf ] && exit 0
    mkdir -p /etc/systemd/system/qemu-guest-agent.service.d
    printf '[Service]\\nSELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\\nUMask=0022\\n' \\
        > /etc/systemd/system/qemu-guest-agent.service.d/unconfined.conf
    chcon -t bin_t /usr/bin/qemu-ga
    systemctl daemon-reload
    systemctl try-restart qemu-guest-agent
"""
_SURVIVE = "-p SurviveFinalKillSignal=yes"
_DENIED = re.compile("permission denied|access denied|operation not permitted", re.IGNORECASE)

_STRONG_DIGESTS = frozenset({"sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"})


class MachineError(RuntimeError):
    """QEMU, its monitor or the guest agent refused, or a guest command failed."""


class _AgentLostError(MachineError):
    """The agent no longer knows a command it started: it restarted."""


def verify_image(
    path: str | os.PathLike[str],
    *,
    digest: str | None = None,
    checksums: str | os.PathLike[str] | None = None,
) -> str:
    """Check an image against *digest* (``"sha512:<hex>"``) or a ``SHA*SUMS`` file.

    Exactly one of the two. The checksums file must list the image's file name
    once; its algorithm is read from the digest's length. Returns
    ``"<algorithm>:<hex>"``; ``MachineError`` on a mismatch, or when the image
    or a folder above it can be changed by another user: QEMU opens the path again
    after the check (an accepted risk, see SECURITY.md).
    """
    image = Path(path)
    if (digest is None) == (checksums is None):
        raise ValueError("give exactly one of digest and checksums")
    if checksums is not None:
        entries = [
            parts[0].lower()
            for line in Path(checksums).read_text().splitlines()
            if len(parts := line.split()) == 2 and parts[1].lstrip("*") == image.name
        ]
        if len(entries) != 1:
            raise MachineError(f"{checksums} lists {image.name} {len(entries)} times, not once")
        algorithm = {64: "sha256", 128: "sha512"}.get(len(entries[0]))
        if algorithm is None:
            raise MachineError(f"{checksums}: unrecognised digest for {image.name}")
        digest = f"{algorithm}:{entries[0]}"
    assert digest is not None
    algorithm, _, expected = digest.partition(":")
    if algorithm not in _STRONG_DIGESTS or not expected:
        raise ValueError(
            f"digest must be '<algorithm>:<hex>' with one of {sorted(_STRONG_DIGESTS)}, "
            f"not {digest!r}"
        )
    _refuse_shared(image)
    hasher = hashlib.new(algorithm)
    with image.open("rb") as source:
        while block := source.read(_CHUNK):
            hasher.update(block)
    actual = hasher.hexdigest()
    if actual != expected.lower():
        raise MachineError(f"{image} has {algorithm} {actual}, expected {expected}")
    return f"{algorithm}:{actual}"


def _refuse_shared(path: Path) -> None:
    """QEMU reopens the image after it is checked: nobody else may be able to swap it,
    or any folder on its way. The user who ran sudo counts as this one."""
    trusted = {0, os.getuid(), int(os.environ.get("SUDO_UID") or 0)}
    for where in way(path):
        status = where.lstat()
        writers = 0 if stat.S_ISLNK(status.st_mode) else status.st_mode & 0o022
        if stat.S_ISDIR(status.st_mode) and status.st_mode & stat.S_ISVTX:
            writers = 0  # sticky, as /tmp: only an entry's owner can replace it
        elif writers == 0o020 and _private_group(status):
            writers = 0
        if writers or status.st_uid not in trusted:
            raise MachineError(
                f"{where} can be changed by another user, so {path} cannot be relied on"
            )


def _refuse_other_files(image: str | os.PathLike[str], info: dict[str, Any]) -> None:
    """Refuse an image that names other files: QEMU would open them, and the guest read them.

    A digest does not help, because it covers the image alone. In formats other
    than these two the names are in places ``qemu-img info`` does not show.
    """
    if info["format"] not in ("raw", "qcow2"):
        raise MachineError(
            f"{image} has format {info['format']}, which can name other files: "
            "only qcow2 and raw are accepted"
        )
    names = {**info, **info.get("format-specific", {}).get("data", {})}
    for key in ("backing-filename", "full-backing-filename", "data-file"):
        if names.get(key):
            raise MachineError(f"{image} names another file ({key} {names[key]!r}): refused")


def _private_group(status: os.stat_result) -> bool:
    """The file's group is its owner's own (umask 002 makes files writable by it)."""
    try:
        group = grp.getgrgid(status.st_gid)
        owner = pwd.getpwuid(status.st_uid).pw_name
    except KeyError:
        return False
    return group.gr_name == owner and set(group.gr_mem) <= {owner}


def _tool(name: str) -> str:
    """*name* as given if it is a path, else from the trusted directories, not $PATH."""
    return name if "/" in name else resolve(name)


class _Lines:
    """Newline-delimited JSON over a UNIX socket, with timeouts that do not break it."""

    def __init__(self, path: Path, timeout: float) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(str(path))
        except OSError:
            self.sock.close()
            raise
        self.buffer = bytearray()

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def read(self, timeout: float | None) -> bytes:
        deadline = None if timeout is None else time.monotonic() + timeout
        while b"\n" not in self.buffer:
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("no reply")
                self.sock.settimeout(left)
            else:
                self.sock.settimeout(None)
            try:
                block = self.sock.recv(65536)
            except TimeoutError:
                continue  # the deadline check above raises
            if not block:
                raise MachineError("the control channel closed")
            self.buffer += block
            if len(self.buffer) > _MAX_REPLY:
                raise MachineError("reply too large")
        line, _, rest = self.buffer.partition(b"\n")
        self.buffer[:] = rest
        return bytes(line)

    def close(self) -> None:
        self.sock.close()


class _QMP:
    """One QMP session; events that arrive meanwhile are kept for wait_event."""

    def __init__(self, path: Path) -> None:
        self.lines = _Lines(path, 10)
        self.events: list[dict[str, Any]] = []
        self.count = 0
        self.lines.read(10)  # greeting
        self.command("qmp_capabilities")

    def command(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        self.count += 1
        request: dict[str, Any] = {"execute": name, "id": self.count}
        if arguments:
            request["arguments"] = arguments
        self.lines.send(json.dumps(request).encode() + b"\n")
        while True:
            reply = json.loads(self.lines.read(60))
            if "event" in reply:
                self.events.append(reply)
            elif reply.get("id") == self.count:
                if "error" in reply:
                    raise MachineError(f"QMP {name}: {reply['error'].get('desc', reply['error'])}")
                return reply.get("return")

    def wait_event(self, match: Callable[[dict[str, Any]], bool], timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            for index, event in enumerate(self.events):
                if match(event):
                    return self.events.pop(index)
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("no matching QMP event")
            with contextlib.suppress(TimeoutError):
                reply = json.loads(self.lines.read(left))
                if "event" in reply:
                    self.events.append(reply)


def _agent(path: Path, command: str, arguments: dict[str, Any] | None, *, reply: bool) -> Any:
    """One guest-agent call, synchronised with guest-sync-delimited first."""
    lines = _Lines(path, 10)
    try:
        token = secrets.randbits(52)
        sync = {"execute": "guest-sync-delimited", "arguments": {"id": token}}
        lines.send(b"\xff" + json.dumps(sync).encode() + b"\n")
        # One deadline per phase, not per line: a guest sending other lines cannot extend it.
        synced_by = time.monotonic() + 10
        while True:  # drop whatever an earlier, abandoned call left in the channel
            line = lines.read(max(synced_by - time.monotonic(), 0.0))
            if b"\xff" in line and json.loads(line.rsplit(b"\xff", 1)[1]).get("return") == token:
                break
        request: dict[str, Any] = {"execute": command, "id": token}
        if arguments is not None:
            request["arguments"] = arguments
        lines.send(json.dumps(request).encode() + b"\n")
        if not reply:  # guest-shutdown and guest-suspend-*: no reply on success, an error at once
            deadline = time.monotonic() + 2
            try:
                while (answer := json.loads(lines.read(max(deadline - time.monotonic(), 0.0)))).get(
                    "id"
                ) != token:
                    pass
            except (TimeoutError, MachineError):
                return None
            problem = str(answer["error"].get("desc", answer)) if "error" in answer else None
            if command == "guest-shutdown" and "terminated abnormally" in (problem or ""):
                # Killed with the agent by the shutdown it began. If it was not, the event the
                # caller waits for does not come.
                return None
            if problem is not None:
                raise MachineError(f"guest agent {command}: {problem}")
            return None
        answered_by = time.monotonic() + 60
        while True:
            answer = json.loads(lines.read(max(answered_by - time.monotonic(), 0.0)))
            if answer.get("id") != token:
                continue
            if "error" in answer:
                raise MachineError(f"guest agent {command}: {answer['error'].get('desc', answer)}")
            return answer["return"]
    finally:
        lines.close()


@dataclass
class _Capture:
    """A running capture: one pcap file per backend its NIC was plugged into."""

    nic: int
    maxlen: int | None
    paths: list[Path]
    expected: list[Beacon] = field(default_factory=list)
    seams: list[tuple[Beacon, Beacon]] = field(default_factory=list)  # around each swap
    problems: list[str] = field(default_factory=list)
    #: The machine's other NICs that no capture covered for all of this one's window.
    uncaptured: set[int] = field(default_factory=set)

    @property
    def path(self) -> Path:
        """The file being written."""
        return self.paths[-1]


class Machine:
    """One disposable QEMU guest, controlled over the guest agent.

    *image* is the base disk; it is never written: the guest runs on an overlay
    in ``workdir/name``, which also holds the console log, QEMU's log and the
    captures. *digest* or *checksums* checks the image first (see
    :func:`verify_image`). Each entry of *nics* is a ``-netdev`` backend
    without its id (``"user"``, ``"socket,listen=127.0.0.1:1234"``, ...); NIC
    *i* is ``nic<i>`` with MAC :attr:`macs` ``[i]``. *user_data* becomes a
    cloud-init seed. *firmware* is ``(code, vars_template)`` for UEFI; the
    template is copied. *disk_size* is the guest disk's size in bytes, at least
    the image's own (the default); cloud-init grows the root filesystem into it.
    *qemu_args* are appended to the command line. *qemu* is a name, looked up in
    the system's own directories and not in ``$PATH``, or a path.

    The guest decides how much QEMU writes on this machine: into the overlay,
    the captures and the console log. *max_file_bytes* bounds each of those
    files; QEMU is killed when one would grow past it, and a capture then
    running is not complete. Without it, keep *workdir* on a file system that
    may fill up.

    The default NIC, ``"user"``, is not isolated from this machine: QEMU's user
    networking gives the guest the network, and ``10.0.2.2`` is this machine's
    own loopback, with every service that listens on 127.0.0.1. For a guest
    that runs code you do not trust pass ``nics=["user,restrict=on"]``, which
    leaves it without either; the guest agent does not need the network. A
    ``socket`` backend is not private either: every user of this machine can
    connect to its port, or join its multicast group (as can the local network,
    without ``localaddr=127.0.0.1``), and then read and send frames on the link.

    *workdir/name* is made readable by this user only: the overlay holds what
    the guest wrote, *user_data* included. Without *digest* or *checksums* a
    warning says that nothing vouches for the image.

    :meth:`close` (or leaving the ``with`` block) kills QEMU and deletes the
    overlay, seed and sockets; logs and captures stay.
    """

    def __init__(
        self,
        name: str,
        image: str | os.PathLike[str],
        workdir: str | os.PathLike[str],
        *,
        nics: Sequence[str] = ("user",),
        memory: int = 1024,
        cpus: int = 2,
        user_data: str | None = None,
        firmware: tuple[str | os.PathLike[str], str | os.PathLike[str]] | None = None,
        digest: str | None = None,
        checksums: str | os.PathLike[str] | None = None,
        disk_size: int | None = None,
        max_file_bytes: int | None = None,
        qemu: str = "qemu-system-x86_64",
        qemu_args: Sequence[str] = (),
    ) -> None:
        self.name = name
        self.image = Path(image).resolve()
        self.work = Path(workdir) / name
        self.nics = list(nics)
        self._unplugged: set[int] = set()  # their indexes are not used again
        unique = secrets.token_bytes(2).hex()
        self._mac_prefix = f"52:54:00:{unique[:2]}:{unique[2:]}"
        self.macs = [f"{self._mac_prefix}:{i:02x}" for i in range(len(nics))]
        self.memory, self.cpus = memory, cpus
        self.user_data, self.firmware = user_data, firmware
        self.digest, self.checksums = digest, checksums
        self.disk_size = disk_size
        self.max_file_bytes = max_file_bytes
        self.qemu, self.qemu_args = qemu, list(qemu_args)
        self.process: subprocess.Popen[bytes] | None = None
        self._control: Path | None = None
        self._qmp: _QMP | None = None
        self._netdevs = [f"net{i}" for i in range(len(nics))]
        self._running: dict[int, _Capture] = {}  # by NIC
        self._captures = 0
        self._answered = False  # the guest agent has, since the guest last booted

    # ------------------------------------------------------------------ lifecycle

    @property
    def booted(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def start(self) -> None:
        """Boot the guest and connect to its monitor; a no-op if it is running.

        Does not wait for the guest: the first command waits for its agent.
        """
        if self.booted:
            return
        if self.digest is not None or self.checksums is not None:
            verify_image(self.image, digest=self.digest, checksums=self.checksums)
        else:
            logger.warning("%s: %s is booted unchecked: pass its digest", self.name, self.image)
        qemu_img = _tool("qemu-img")
        info = json.loads(_run([qemu_img, "info", "--output=json", str(self.image)]))
        _refuse_other_files(self.image, info)
        size = info["virtual-size"] if self.disk_size is None else self.disk_size
        if size < info["virtual-size"]:  # the guest would lose the end of its disk
            raise ValueError(f"disk_size {size} is below the image's {info['virtual-size']} bytes")
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        _refuse_shared(self.work)  # the overlay says which image QEMU opens, and logs are written
        if self.work.stat().st_uid == os.getuid():
            self.work.chmod(0o700)  # it was there, readable by others
        self._control = Path(tempfile.mkdtemp(prefix="nse-vm-"))  # short: AF_UNIX paths
        disk = self.work / "disk.qcow2"
        disk.unlink(missing_ok=True)
        _run(
            [
                qemu_img,
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                info["format"],
                "-b",
                str(self.image),
                str(disk),
                str(size),
            ]
        )
        self._answered = False
        with (self.work / "qemu.log").open("ab") as log:
            self.process = subprocess.Popen(
                self.command(), stdout=log, stderr=log, stdin=subprocess.DEVNULL
            )
        if self.max_file_bytes is not None:
            limits = (self.max_file_bytes, self.max_file_bytes)
            with contextlib.suppress(ProcessLookupError):  # it is gone: reported below
                resource.prlimit(self.process.pid, resource.RLIMIT_FSIZE, limits)
        deadline = time.monotonic() + 30
        while True:
            try:
                self._qmp = _QMP(self._control / "qmp")
                return
            except (OSError, MachineError, TimeoutError):
                if not self.booted or time.monotonic() > deadline:
                    self.close()
                    raise MachineError(
                        f"{self.name}: QEMU did not start: {self._log_tail()}"
                    ) from None
                time.sleep(0.1)

    def command(self) -> list[str]:
        """The QEMU command line :meth:`start` runs (it writes the seed and firmware copy)."""
        assert self._control is not None, "start() builds the command"
        argv = [
            _tool(self.qemu), "-name", self.name, "-nodefaults", "-display", "none",
            # Without a display device Debian's kernel resets before its first line
            # on QEMU 10.2 under nested KVM (GitHub's AMD runners): a boot loop.
            "-device", "VGA",
            "-machine", "pc,accel=kvm", "-cpu", "host", "-m", str(self.memory), "-smp", str(self.cpus),
            "-global", "PIIX4_PM.disable_s3=0",  # suspend()
            "-drive", f"file={self.work / 'disk.qcow2'},if=virtio",
            "-device", "virtio-serial",
            "-chardev", f"socket,path={self._control / 'qga'},server=on,wait=off,id=qga",
            "-device", "virtserialport,chardev=qga,name=org.qemu.guest_agent.0",
            "-qmp", f"unix:{self._control / 'qmp'},server=on,wait=off",
            "-serial", f"file:{self.work / 'console.log'}",
        ]  # fmt: skip
        for i, backend in enumerate(self.nics):
            argv += ["-netdev", f"{backend},id={self._netdevs[i]}"]
            argv += [
                "-device",
                f"virtio-net-pci,netdev={self._netdevs[i]},id=nic{i},mac={self.macs[i]}",
            ]
        if self.user_data is not None:
            argv += ["-drive", f"file={self._seed()},if=virtio,format=raw,readonly=on"]
        if self.firmware is not None:
            code, template = self.firmware
            variables = self.work / "firmware-vars.fd"
            shutil.copyfile(template, variables)
            argv += ["-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}"]
            argv += ["-drive", f"if=pflash,format=raw,unit=1,file={variables}"]
        return argv + self.qemu_args

    def _seed(self) -> Path:
        """The cloud-init seed, among the sockets: only this user reads that folder, and
        close() deletes it. User data often holds a password or a key."""
        assert self.user_data is not None
        assert self._control is not None
        (self._control / "user-data").write_text(self.user_data)
        (self._control / "meta-data").write_text(
            f"instance-id: {self.name}-{secrets.token_hex(4)}\nlocal-hostname: {self.name}\n"
        )
        seed = self._control / "seed.iso"
        tool = resolve_optional("genisoimage") or resolve_optional("xorriso")
        if tool is None:
            raise MachineError("a cloud-init seed needs genisoimage or xorriso")
        prefix = [tool] if tool.endswith("genisoimage") else [tool, "-as", "mkisofs"]
        _run([*prefix, "-quiet", "-output", str(seed), "-volid", "cidata", "-joliet", "-rock",
              str(self._control / "user-data"), str(self._control / "meta-data")])  # fmt: skip
        return seed

    def wait_for_agent(self, timeout: float = 900) -> None:
        """Wait until the guest agent answers; ``MachineError`` if QEMU exits first."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                self._agent("guest-ping")
                self._answered = True
                return
            except (OSError, MachineError, TimeoutError, ValueError):
                if not self.booted:
                    raise MachineError(f"{self.name}: QEMU exited: {self._log_tail()}") from None
                if time.monotonic() > deadline:
                    raise TimeoutError(f"{self.name}: guest agent silent for {timeout}s") from None
                time.sleep(1)

    def _ready(self, timeout: float | None) -> float | None:
        """Wait for the agent; what is left of *timeout*. The first answer after a boot
        has its own time, since the guest may still be starting; later ones do not."""
        if timeout is None or not self._answered:
            self.wait_for_agent()
            return timeout
        deadline = time.monotonic() + timeout
        self.wait_for_agent(timeout)
        return max(deadline - time.monotonic(), 0.0)

    def shutdown(self, timeout: float = 900) -> None:
        """Power the guest off from inside and wait for QEMU to exit."""
        self._agent("guest-shutdown", {"mode": "powerdown"}, reply=False)
        self.wait_for_shutdown(timeout)

    def reboot(self, timeout: float = 120) -> None:
        """Reboot from inside; returns when QEMU has reset, before the guest is up."""
        self._agent("guest-shutdown", {"mode": "reboot"}, reply=False)
        self._answered = False
        self.wait_for_qmp_event("RESET", timeout)

    def crash(self) -> None:
        """Kill QEMU at once, as pulling the plug."""
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait(10)

    def wait_for_shutdown(self, timeout: float = 900) -> None:
        if self.process is not None:
            try:
                self.process.wait(timeout)
            except subprocess.TimeoutExpired:
                raise TimeoutError(f"{self.name}: still running after {timeout}s") from None

    def suspend(self, timeout: float = 60) -> None:
        """Suspend the guest to RAM; it sleeps until :meth:`wakeup`.

        ``CLOCK_BOOTTIME`` keeps counting in the guest, so beacons sent before
        and after still belong to one :class:`~nse.models.clock.ClockMap` boot.
        """
        self._agent("guest-suspend-ram", reply=False)
        self.wait_for_qmp_event("SUSPEND", timeout)

    def wakeup(self, timeout: float = 60) -> None:
        """Wake a suspended guest and wait for its agent."""
        self.qmp("system_wakeup")
        self.wait_for_qmp_event("WAKEUP", timeout)
        self.wait_for_agent(timeout)

    def close(self) -> None:
        """Kill QEMU and delete the overlay, seed and sockets; logs and captures stay."""
        self.crash()
        if self._qmp is not None:
            self._qmp.lines.close()
            self._qmp = None
        if self._control is not None:
            shutil.rmtree(self._control, ignore_errors=True)
            self._control = None
        for name in ("disk.qcow2", "firmware-vars.fd"):
            (self.work / name).unlink(missing_ok=True)
        self._running.clear()

    def __enter__(self) -> Machine:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ commands

    def execute(
        self,
        command: str,
        check_return: bool = True,
        check_output: bool = True,
        timeout: float | None = 900,
    ) -> tuple[int, str]:
        """Run *command* with ``/bin/sh -c`` as root; its status and stdout.

        Root as the guest agent has it: SELinux may confine the agent, see
        :meth:`agent_context` and :data:`UNCONFINED_AGENT`.

        With *check_return* false, returns ``(-1, "")`` without waiting. Past
        *timeout* the command is killed and ``TimeoutError`` raised; it covers
        the wait for a guest agent that answered before, not the guest's boot.
        After a reboot that a command started, call :meth:`wait_for_agent`:
        only :meth:`start` and :meth:`reboot` are known to boot the guest.
        """
        status, out, _err = self._exec(command, check_return, check_output, timeout)
        return status, out

    def _exec(
        self, command: str, wait: bool = True, capture: bool = True, timeout: float | None = 900
    ) -> tuple[int, str, str]:
        left = self._ready(timeout)
        pid = self._agent(
            "guest-exec", {"path": "/bin/sh", "arg": ["-c", command], "capture-output": capture}
        )["pid"]
        if not wait:
            return -1, "", ""
        status = self._wait_exec(pid, left)
        if status is None:
            raise TimeoutError(f"{self.name}: {command!r} still running after {timeout}s")
        if status.get("out-truncated") or status.get("err-truncated"):
            raise MachineError(f"{self.name}: the guest agent truncated the output of {command!r}")
        out, err = (
            base64.b64decode(status.get(key, "")).decode(errors="replace")
            for key in ("out-data", "err-data")
        )
        code = status["exitcode"] if "exitcode" in status else 128 + status.get("signal", 0)
        return code, out, err

    def _wait_exec(self, pid: int, timeout: float | None) -> dict[str, Any] | None:
        """The guest-exec-status of *pid* once it exited; ``None`` when killed past *timeout*."""
        deadline = None if timeout is None else time.monotonic() + timeout
        delay = 0.05
        while True:
            try:
                status: dict[str, Any] = self._agent("guest-exec-status", {"pid": pid})
            except MachineError as exc:
                raise _AgentLostError(str(exc)) from None
            if status.get("exited"):
                return status
            if deadline is not None and time.monotonic() > deadline:
                with contextlib.suppress(MachineError, OSError, TimeoutError):
                    self._agent("guest-exec", {"path": "/bin/kill", "arg": ["-KILL", str(pid)]})
                return None
            time.sleep(delay)
            delay = min(delay * 2, 1.0)

    async def run_process(
        self,
        argv: Sequence[str | os.PathLike[str]],
        *,
        identity: ProcessIdentity | None = None,
        timeout: float | None = None,
        **_options: Any,
    ) -> ProcessResult:
        """Run *argv* in the guest as *identity* (default: root); how it ended.

        What :meth:`nse.Stimulus.run` needs from a sandbox, so
        ``await stimulus.run(machine, python="python3")`` sends a stimulus from
        the guest (pass the guest's interpreter: the default is the host's).
        The identity is applied with ``setpriv``, first checked by a command
        that only reports it, then reported again by the process itself before
        the application starts: when it cannot be applied or does not match,
        ``ProcessStartError`` is raised and nothing runs as root instead.
        Past *timeout* the process is killed (``termination="timeout"``).
        Output the guest agent truncated gives ``output_complete=False``.
        """
        return await run_blocking(
            self._run_process, [os.fspath(a) for a in argv], identity, timeout
        )

    def _run_process(
        self, argv: list[str], identity: ProcessIdentity | None, timeout: float | None
    ) -> ProcessResult:
        requested = identity or ProcessIdentity()
        prefix = ["setpriv", *_setpriv_args(requested), "--"] if requested.requested else []
        left = self._ready(timeout)
        deadline = None if left is None else time.monotonic() + left
        checked = self._identity([*prefix, "cat", "/proc/self/status"], requested, left)
        command = [*prefix, "/bin/sh", "-c", _PROBE, "nse-launch", *argv]
        left = self._ready(None if deadline is None else max(deadline - time.monotonic(), 0.0))
        started = time.time()
        pid = self._agent(
            "guest-exec", {"path": command[0], "arg": command[1:], "capture-output": True}
        )["pid"]
        status = self._wait_exec(pid, left)
        base = {"argv": argv, "command": command, "pid": pid, "started_at": started}
        if status is None:  # killed: no output, and the identity its check reported
            return ProcessResult(
                **base, identity=checked, termination="timeout", returncode=-9, ended_at=time.time()
            )
        report, found, out = base64.b64decode(status.get("out-data", "")).partition(_IDENTITY_END)
        if not found:  # the shell never reached the application
            raise ProcessStartError(
                f"{self.name}: {argv[0]!r} did not start", "launch_failed", _err(status)
            )
        return ProcessResult(
            **base,
            identity=_verified(report, requested, self.name),
            termination="exited",
            returncode=status["exitcode"] if "exitcode" in status else -status.get("signal", 0),
            ended_at=time.time(),
            stdout=out,
            stderr=_err(status),
            output_complete=not (status.get("out-truncated") or status.get("err-truncated")),
        )

    def _identity(
        self, command: list[str], requested: ProcessIdentity, timeout: float | None
    ) -> EffectiveIdentity:
        """What *command* (``setpriv ... cat /proc/self/status``) reports, checked against *requested*."""
        pid = self._agent(
            "guest-exec", {"path": command[0], "arg": command[1:], "capture-output": True}
        )["pid"]
        status = self._wait_exec(pid, 60 if timeout is None else min(timeout, 60))
        if status is None or status.get("exitcode") != 0:
            detail = "" if status is None else _err(status).decode(errors="replace").strip()
            raise ProcessStartError(
                f"{self.name}: identity {requested} cannot be applied: {detail[-2000:]}"
                + self._confined(detail),
                "identity_unsupported",
            )
        return _verified(base64.b64decode(status.get("out-data", "")), requested, self.name)

    def agent_context(self) -> str | None:
        """The SELinux context the guest's commands run in (``id -Z``); None without SELinux."""
        status, out, _err = self._exec("id -Z", timeout=60)
        return out.strip() if status == 0 else None

    def _confined(self, error: str) -> str:
        """What to add to *error*, when SELinux may be why the guest refused."""
        if not _DENIED.search(error):
            return ""
        try:
            context = self.agent_context() or ""
        except (MachineError, OSError):
            return ""
        domain = context.split(":")[2] if context.count(":") >= 2 else ""
        if not domain or "unconfined" in domain:
            return ""
        return (
            f" (SELinux runs the guest agent, and its commands, in the domain {domain}, "
            "which may be why: see nse.vm.UNCONFINED_AGENT)"
        )

    def succeed(self, *commands: str, timeout: float | None = None) -> str:
        """Run each command; their stdout, or ``MachineError`` at the first that fails."""
        output = ""
        for command in commands:
            status, out, err = self._exec(command, timeout=timeout)
            if status != 0:
                raise MachineError(
                    f"{self.name}: {command!r} exited {status}: {err[-2000:]}{self._confined(err)}"
                )
            output += out
        return output

    def fail(self, *commands: str, timeout: float | None = None) -> str:
        """Run each command; their stdout, or ``MachineError`` at the first that succeeds."""
        output = ""
        for command in commands:
            status, out, _err = self._exec(command, timeout=timeout)
            if status == 0:
                raise MachineError(f"{self.name}: {command!r} succeeded but should have failed")
            output += out
        return output

    def wait_until_succeeds(self, command: str, timeout: float = 900) -> str:
        """Run *command* until it exits 0; its stdout, or ``TimeoutError`` past *timeout*.

        It may run again after it did succeed: a try whose reply is lost, because
        the guest agent restarted, counts as failed. :meth:`execute` raises instead.
        """
        return self._retry(command, True, timeout)

    def wait_until_fails(self, command: str, timeout: float = 900) -> str:
        """Run *command* until it does not exit 0, as :meth:`wait_until_succeeds` does."""
        return self._retry(command, False, timeout)

    def _retry(self, command: str, success: bool, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        while True:
            left = max(deadline - time.monotonic(), 1)
            try:
                status, out, err = self._exec(command, timeout=left)
            except (OSError, _AgentLostError) as exc:  # TimeoutError is an OSError
                if time.monotonic() > deadline:
                    raise TimeoutError(
                        f"{self.name}: {command!r}: no status after {timeout}s: {exc}"
                    ) from exc
            else:
                if (status == 0) == success:
                    return out
                if time.monotonic() > deadline:
                    raise TimeoutError(
                        f"{self.name}: {command!r} still exits {status} after {timeout}s: "
                        f"{err[-2000:]}{self._confined(err)}"
                    )
            time.sleep(1)

    def wait_for_unit(self, unit: str, timeout: float = 900) -> None:
        """Wait until a systemd unit is active; ``MachineError`` if it fails."""
        command = f"systemctl show --property=ActiveState --value {shlex.quote(unit)}"
        deadline = time.monotonic() + timeout
        while (
            state := self.succeed(command, timeout=max(deadline - time.monotonic(), 1)).strip()
        ) != "active":
            if state == "failed":
                raise MachineError(f"{self.name}: unit {unit} failed")
            if time.monotonic() > deadline:
                raise TimeoutError(f"{self.name}: unit {unit} is {state} after {timeout}s")
            time.sleep(1)

    def wait_for_file(self, path: str, timeout: float = 900) -> None:
        self.wait_until_succeeds(f"test -e {shlex.quote(path)}", timeout)

    def wait_for_open_port(self, port: int, timeout: float = 900) -> None:
        """Wait until something listens on TCP *port* in the guest (``ss``)."""
        self.wait_until_succeeds(f"ss -Htln 'sport = :{int(port)}' | grep -q .", timeout)

    def copy_from_host(
        self,
        source: str | os.PathLike[str],
        target: str,
        *,
        mode: int = 0o644,
        timeout: float = 900,
    ) -> None:
        """Copy one host file to *target* in the guest; ``TimeoutError`` past *timeout*.

        The file gets *mode*, before its content; directories that are missing are
        created with mode 0755.
        """
        if not 0 <= mode <= 0o7777:
            raise ValueError(f"mode must be in 0-0o7777, got {mode}")
        self._ready(None)
        deadline = time.monotonic() + timeout
        directory, file = shlex.quote(os.path.dirname(target) or "."), shlex.quote(target)
        # The agent makes new files writable by everyone, and leaves the mode of others.
        self.succeed(
            f"umask 022 && mkdir -p -- {directory} && : > {file} && chmod {mode:o} -- {file}",
            timeout=min(timeout, 60),
        )
        handle = self._agent("guest-file-open", {"path": target, "mode": "wb"})
        try:
            with open(source, "rb") as data:
                while block := data.read(_CHUNK):
                    if time.monotonic() > deadline:
                        raise TimeoutError(f"{self.name}: {target} not copied in {timeout}s")
                    self._agent(
                        "guest-file-write",
                        {"handle": handle, "buf-b64": base64.b64encode(block).decode()},
                    )
        finally:
            self._agent("guest-file-close", {"handle": handle})

    def copy_from_machine(
        self,
        source: str,
        target: str | os.PathLike[str],
        *,
        max_bytes: int = 1 << 30,
        timeout: float = 900,
    ) -> None:
        """Copy one guest file to *target* on the host; ``MachineError`` past
        *max_bytes*, ``TimeoutError`` past *timeout*."""
        deadline = time.monotonic() + (self._ready(timeout) or 0.0)
        handle = self._agent("guest-file-open", {"path": source, "mode": "rb"})
        try:
            with open(target, "wb") as data:
                copied = 0
                while True:
                    block = self._agent("guest-file-read", {"handle": handle, "count": _CHUNK})
                    chunk = base64.b64decode(block.get("buf-b64", ""))
                    copied += len(chunk)
                    if copied > max_bytes:
                        raise MachineError(
                            f"{self.name}: {source} is larger than {max_bytes} bytes"
                        )
                    data.write(chunk)
                    if block.get("eof") or not chunk:
                        break
                    if time.monotonic() > deadline:
                        raise TimeoutError(f"{self.name}: {source} not copied in {timeout}s")
        finally:
            self._agent("guest-file-close", {"handle": handle})

    # ------------------------------------------------------------------ monitor

    def qmp(self, command: str, arguments: dict[str, Any] | None = None) -> Any:
        """One QMP command; its ``return``, or ``MachineError``."""
        if self._qmp is None:
            raise MachineError(f"{self.name}: not started")
        return self._qmp.command(command, arguments)

    def send_monitor_command(self, command: str) -> str:
        """One human-monitor (HMP) command, over QMP; its output."""
        return str(self.qmp("human-monitor-command", {"command-line": command}))

    def wait_for_qmp_event(
        self, match: str | Callable[[dict[str, Any]], bool], timeout: float = 600
    ) -> dict[str, Any]:
        """The first QMP event since start() not yet returned that *match* accepts.

        *match* is an event name or a predicate on the event.
        """
        if self._qmp is None:
            raise MachineError(f"{self.name}: not started")
        accept = (lambda event: event.get("event") == match) if isinstance(match, str) else match
        try:
            return self._qmp.wait_event(accept, timeout)
        except TimeoutError:
            raise TimeoutError(f"{self.name}: no {match} QMP event in {timeout}s") from None

    def block(self, nic: int | None = None) -> None:
        """Take a NIC's link down (all NICs if None), as unplugging its cable."""
        for i in self._nic_indexes(nic):
            self.qmp("set_link", {"name": f"nic{i}", "up": False})

    def unblock(self, nic: int | None = None) -> None:
        for i in self._nic_indexes(nic):
            self.qmp("set_link", {"name": f"nic{i}", "up": True})

    def swap_network(self, nic: int, backend: str, timeout: float = 30) -> None:
        """Unplug NIC *nic* and plug a new one, same MAC, into *backend*.

        The guest sees the link go and a new one come, as a laptop moving
        between networks. A capture on that NIC goes on: it records the new
        link from before the new NIC is plugged, and beacons (``unplug``,
        ``swap``) close the old link and open the new one, each within
        *timeout*. If any step fails, that capture's window is not complete.
        Captures on other NICs are not touched.
        """
        self._nic_indexes(nic)
        capture = self._running.get(nic)
        if capture is None:
            self._swap(nic, backend, timeout, None)
            return
        capture.problems.append(
            f"nic{nic} was swapped under the capture, and not all of it was seen"
        )
        unplugged = self._mark(capture, "unplug", timeout)
        self._swap(nic, backend, timeout, capture)
        capture.seams.append((unplugged, self._mark_when_up(capture, "swap", timeout)))
        capture.problems.pop()

    def plug(
        self, backend: str, *, capture: bool = False, maxlen: int | None = None, timeout: float = 30
    ) -> int:
        """Plug one more NIC, into *backend*, while the guest runs; its index.

        Returns once the guest has the interface (:meth:`guest_interface`),
        within *timeout*. Nothing here brings it up or gives it an address: the
        guest does, or the test. The index works wherever one is asked for, and
        ``macs[index]`` is its MAC.

        With *capture* a capture starts on it before the guest sees it (*maxlen*
        as in :meth:`start_capture`), so its first frames are recorded. No
        beacon is sent, since an interface that is down sends nothing: call
        :meth:`mark` once it is up. The capture needs it up to be stopped too.

        Without *capture*, the captures running on other NICs name this one in
        :attr:`CaptureReport.uncaptured`. If a step fails the NIC is removed.
        """
        nic = len(self.nics)
        if nic > 0xFF:
            raise MachineError(f"{self.name}: no NIC index is left")
        self._check_maxlen(maxlen)
        self._hmp(f"netdev_add {backend},id=net{nic}")
        self.nics.append(backend)
        self.macs.append(f"{self._mac_prefix}:{nic:02x}")
        self._netdevs.append(f"net{nic}")
        added = False
        try:
            if capture:
                self._arm([nic], maxlen)
            self._hmp(f"device_add virtio-net-pci,netdev=net{nic},id=nic{nic},mac={self.macs[nic]}")
            added = True
            self._wait_for_interface(nic, timeout)
        except BaseException:
            with contextlib.suppress(MachineError, OSError, TimeoutError):
                self._disarm([nic])
            self._running.pop(nic, None)
            self._unplugged.add(nic)
            with contextlib.suppress(MachineError, OSError, TimeoutError):
                self._remove(nic, timeout, device=added)
            raise
        if not capture:
            for other in self._running.values():
                other.uncaptured.add(nic)
        return nic

    def _wait_for_interface(self, nic: int, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.guest_interface(nic, max(deadline - time.monotonic(), 1))
                return
            except MachineError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)

    def unplug(self, nic: int, timeout: float = 30) -> None:
        """Remove NIC *nic*; return once the guest has let it go.

        Its index is not used again. ``MachineError`` while it is captured: the
        window could not be closed. Stop its capture first; what the NIC sends
        between the two is not recorded.
        """
        self._nic_indexes(nic)
        if nic in self._running:
            raise MachineError(f"{self.name}: nic{nic} is being captured: stop its capture first")
        self._remove(nic, timeout)
        self._unplugged.add(nic)

    def _remove(self, nic: int, timeout: float, *, device: bool = True) -> None:
        """Take NIC *nic*'s device, then its backend, from the machine."""
        if device:
            self.qmp("device_del", {"id": f"nic{nic}"})
            self.wait_for_qmp_event(
                lambda e: (
                    e.get("event") == "DEVICE_DELETED"
                    and e.get("data", {}).get("device") == f"nic{nic}"
                ),
                timeout,
            )
        if nic in self._running:
            self._disarm([nic])
        self.qmp("netdev_del", {"id": self._netdevs[nic]})

    def _mark_when_up(self, capture: _Capture, label: str, timeout: float) -> Beacon:
        """:meth:`mark`, retried until the guest has brought the new link up."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                return self._mark(capture, label, max(deadline - time.monotonic(), 1))
            except MachineError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)

    def _swap(self, nic: int, backend: str, timeout: float, capture: _Capture | None) -> None:
        self._remove(nic, timeout)
        self._netdevs[nic] = f"net{nic}x{secrets.token_hex(2)}"
        self.nics[nic] = backend
        self._hmp(f"netdev_add {backend},id={self._netdevs[nic]}")
        if capture is not None:
            first = capture.paths[0]
            path = first.with_name(f"{first.stem}.{len(capture.paths)}.pcap")
            self._dump(nic, path, capture.maxlen)
            capture.paths.append(path)
        self._hmp(
            f"device_add virtio-net-pci,netdev={self._netdevs[nic]},id=nic{nic},mac={self.macs[nic]}"
        )

    def _hmp(self, command: str) -> None:
        output = self.send_monitor_command(command).strip()
        if output:  # HMP reports errors as text, with a successful QMP reply
            raise MachineError(f"{self.name}: {command}: {output}")

    def _nic_indexes(self, nic: int | None) -> list[int]:
        if nic is None:
            return [i for i in range(len(self.nics)) if i not in self._unplugged]
        if not 0 <= nic < len(self.nics) or nic in self._unplugged:
            raise ValueError(f"{self.name} has no nic{nic}")
        return [nic]

    # ------------------------------------------------------------------ capture

    def start_capture(self, nic: int = 0, *, maxlen: int | None = None) -> Beacon:
        """Start QEMU's ``filter-dump`` on NIC *nic*, then send a beacon from the guest.

        Returns that beacon. Each NIC has a capture of its own, and several may
        run; to watch all of a machine's ways out use :meth:`start_captures`.
        *maxlen* keeps that many bytes of each frame (whole frames by default);
        the report has it as ``snaplen``, and needs *required_bytes* of
        :meth:`stop_capture` to call a window with cut frames complete. It is at
        least ``MIN_MAXLEN``, or the beacons would be cut too; a :meth:`mark`
        label must fit in what is left.
        """
        return self.start_captures([nic], maxlen=maxlen)[nic]

    def start_captures(
        self, nics: Iterable[int] | None = None, *, maxlen: int | None = None
    ) -> dict[int, Beacon]:
        """Start a capture on each of *nics* (every NIC if None), and only then send the
        ``start`` beacon on each; the beacons, by NIC.

        Every window opens with all the captures running. Captures started one
        by one do not: the first one's window is older than the second's, and
        its report names the second NIC in :attr:`CaptureReport.uncaptured`.
        """
        chosen = self._nic_indexes(None) if nics is None else list(dict.fromkeys(nics))
        if not chosen:
            raise ValueError("no NIC to capture")
        for nic in chosen:
            self._nic_indexes(nic)
            if nic in self._running:
                raise MachineError(f"{self.name}: a capture is already running on nic{nic}")
        self._check_maxlen(maxlen)
        captures = self._arm(chosen, maxlen)
        try:
            return {capture.nic: self._mark(capture, "start", 60) for capture in captures}
        except BaseException:
            with contextlib.suppress(MachineError, OSError, TimeoutError):
                self._disarm(chosen)
            for nic in chosen:
                self._running.pop(nic, None)
            raise

    def _check_maxlen(self, maxlen: int | None) -> None:
        if maxlen is not None and maxlen < MIN_MAXLEN:
            raise ValueError(f"maxlen {maxlen} would cut the beacons: at least {MIN_MAXLEN}")

    def _arm(self, nics: list[int], maxlen: int | None) -> list[_Capture]:
        """Have QEMU record *nics*; all of them, or none and ``MachineError``."""
        others = set(self._nic_indexes(None)) - set(self._running) - set(nics)
        captures = []
        try:
            for nic in nics:
                self._captures += 1
                path = self.work / f"capture-{self._captures}.pcap"
                self._dump(nic, path, maxlen)
                captures.append(_Capture(nic, maxlen, [path], uncaptured=set(others)))
        except BaseException:
            with contextlib.suppress(MachineError, OSError, TimeoutError):
                self._disarm([capture.nic for capture in captures])
            raise
        self._running.update({capture.nic: capture for capture in captures})
        return captures

    def _disarm(self, nics: Iterable[int]) -> None:
        for nic in nics:
            self.qmp("object-del", {"id": f"nse-capture-{nic}"})

    def _dump(self, nic: int, path: Path, maxlen: int | None) -> None:
        options: dict[str, Any] = {
            "qom-type": "filter-dump",
            "id": f"nse-capture-{nic}",
            "netdev": self._netdevs[nic],
            "file": str(path),
        }
        if maxlen is not None:
            options["maxlen"] = maxlen
        self.qmp("object-add", options)

    def guest_interface(self, nic: int = 0, timeout: float = 60) -> str:
        """The name NIC *nic* has in the guest, found by its MAC; ``MachineError`` if none has it."""
        self._nic_indexes(nic)
        mac = self.macs[nic]
        iface = self.succeed(
            f'for d in /sys/class/net/*; do [ "$(cat $d/address)" = {mac} ] && basename $d; done; true',
            timeout=timeout,
        ).strip()
        if not iface:
            raise MachineError(f"{self.name}: no interface with MAC {mac} in the guest")
        return iface

    def mark(self, label: str, nic: int | None = None) -> Beacon:
        """Send a beacon from the guest on captured NIC *nic*; its capture must see it.

        *nic* may be left out while one capture runs. With several,
        :meth:`mark_all` sends one on each.
        """
        return self._mark(self._captured(nic), label, 60)

    def mark_all(self, label: str) -> dict[int, Beacon]:
        """:meth:`mark` on every captured NIC, in turn: the beacons, by NIC.

        They bound the same phase in each capture. Each has a token of its own,
        since two NICs on one network see each other's beacons.
        """
        if not self._running:
            raise MachineError(f"{self.name}: no capture is running")
        return {nic: self._mark(c, label, 60) for nic, c in sorted(self._running.items())}

    def _captured(self, nic: int | None) -> _Capture:
        """The capture running on *nic*, or the only one running."""
        if nic is None and len(self._running) > 1:
            names = ", ".join(f"nic{i}" for i in sorted(self._running))
            raise MachineError(f"{self.name}: {names} are being captured: say which one, or all")
        found = next(iter(self._running.values()), None) if nic is None else self._running.get(nic)
        if found is None:
            where = "" if nic is None else f" on nic{nic}"
            raise MachineError(f"{self.name}: no capture is running{where}")
        return found

    def _mark(self, capture: _Capture, label: str, timeout: float) -> Beacon:
        if capture.maxlen is not None and _BEACON_BYTES + len(label.encode()) > capture.maxlen:
            raise ValueError(f"beacon {label!r} does not fit in maxlen {capture.maxlen}")
        deadline = time.monotonic() + timeout
        iface = self.guest_interface(capture.nic, timeout)
        argv, token = beacons.agent_command(iface, label)
        status, out, err = self._exec(shlex.join(argv), timeout=max(deadline - time.monotonic(), 1))
        try:
            beacon = beacons.agent_report(out)
        except ValueError as exc:
            raise MachineError(
                f"{self.name}: beacon {label!r} not sent ({status}): {exc} {err[-500:]}"
                + self._confined(f"{exc} {err}")
            ) from None
        if (beacon.token, beacon.label, beacon.iface) != (token, label, iface):
            # The guest chose the beacon: it would place the window where it likes.
            raise MachineError(f"{self.name}: the guest reported another beacon than {label!r}")
        capture.expected.append(beacon)
        return beacon

    def stop_capture(
        self,
        nic: int | None = None,
        *,
        required_bytes: int | None = None,
        keep: Callable[[Any], bool] | None = None,
    ) -> tuple[CaptureReport, list[Any]]:
        """Send the closing beacon, stop the capture on *nic*, and read it with
        :meth:`CaptureReport.from_pcap` (same *required_bytes* and *keep*).

        *nic* may be left out while one capture runs. Captures on other NICs go
        on, and name this one in :attr:`CaptureReport.uncaptured`; to end them
        together use :meth:`stop_captures`.

        QEMU writes frames as it forwards them; the closing beacon is awaited
        in the file for up to 10 s before the filter is removed. If it is
        still missing, the report says so and the window is not complete.
        """
        capture = self._captured(nic)
        self._close([capture])
        return _read_capture(capture, required_bytes=required_bytes, keep=keep)

    def stop_captures(
        self, *, required_bytes: int | None = None, keep: Callable[[Any], bool] | None = None
    ) -> dict[int, tuple[CaptureReport, list[Any]]]:
        """:meth:`stop_capture` for every running capture; each result, by NIC.

        No capture stops before the ``stop`` beacon was sent on every NIC.
        """
        if not self._running:
            raise MachineError(f"{self.name}: no capture is running")
        captures = [capture for _, capture in sorted(self._running.items())]
        self._close(captures)
        return {c.nic: _read_capture(c, required_bytes=required_bytes, keep=keep) for c in captures}

    def _close(self, captures: list[_Capture]) -> None:
        """End *captures*, each with a beacon awaited in its file; they stop even if one fails."""
        try:
            searches = []
            for capture in captures:
                end = self._mark(capture, "stop", 60)
                searches.append(_Search(capture.path, bytes.fromhex(end.token)))
            deadline = time.monotonic() + 10
            for search in searches:
                while search.count() < 2 and time.monotonic() < deadline:  # frame + follow-up
                    time.sleep(0.05)
        finally:
            for capture in captures:
                del self._running[capture.nic]
            for other in self._running.values():
                other.uncaptured.update(capture.nic for capture in captures)
            for capture in captures:
                # A swap that failed half-way may have left no filter to remove.
                with contextlib.suppress(*([MachineError] if capture.problems else [])):
                    self._disarm([capture.nic])

    def power_off(
        self,
        *,
        heartbeat: float = 0.2,
        max_gap: float = 1.0,
        timeout: float = 900,
        required_bytes: int | None = None,
        keep: Callable[[Any], bool] | None = None,
    ) -> tuple[CaptureReport, list[Any]]:
        """Power the guest off under the one running capture, and read it up to its death.

        With several captures use :meth:`power_off_captures`.

        A guest that powers off cannot send a closing beacon. It sends a
        heartbeat every *heartbeat* seconds instead, until it dies, and QEMU's
        ``SHUTDOWN`` event ends the window. The report's ``terminal`` holds
        that event and the blind interval left before it; ``window_complete``
        is ``None`` when a heartbeat is missing, a gap (the last one runs to
        the event) exceeds *max_gap*, or a frame follows the event.

        The guest needs systemd for the heartbeats to outlive its services;
        elsewhere they may stop early, and the gap then says so.
        """
        nic = self._captured(None).nic
        return self.power_off_captures(
            heartbeat=heartbeat,
            max_gap=max_gap,
            timeout=timeout,
            required_bytes=required_bytes,
            keep=keep,
        )[nic]

    def power_off_captures(
        self,
        *,
        heartbeat: float = 0.2,
        max_gap: float = 1.0,
        timeout: float = 900,
        required_bytes: int | None = None,
        keep: Callable[[Any], bool] | None = None,
    ) -> dict[int, tuple[CaptureReport, list[Any]]]:
        """:meth:`power_off` under every running capture; each result, by NIC.

        The guest sends heartbeats on each captured NIC, and the one
        ``SHUTDOWN`` event ends every window. Each report judges its own.
        """
        window = self._start_ending(heartbeat, max_gap)
        self._agent("guest-shutdown", {"mode": "powerdown"}, reply=False)
        event = self.wait_for_qmp_event("SHUTDOWN", timeout)
        self.wait_for_shutdown(timeout)  # QEMU closes the capture files as it exits
        self._running.clear()
        return window.read(event, "SHUTDOWN", required_bytes=required_bytes, keep=keep)

    def reboot_capture(
        self,
        *,
        heartbeat: float = 0.2,
        max_gap: float = 1.0,
        timeout: float = 900,
        required_bytes: int | None = None,
        keep: Callable[[Any], bool] | None = None,
    ) -> tuple[CaptureReport, list[Any]]:
        """Reboot the guest under the one running capture, and read it up to the reset.

        As :meth:`power_off`, but the machine starts again. QEMU pauses it when the
        guest asks for the reset, at the end of its shutdown: that ends the window.
        NSE then closes the capture and resets the machine. Like :meth:`reboot`,
        this returns before the guest is up. **The new boot is not in the
        window**: to see it, start another capture once the agent answers, and
        what leaves before that is not seen.

        ``terminal.event`` is ``SHUTDOWN (guest-reset)``, or gives another reason
        if the guest did something else, such as powering off: it starts again
        all the same. If the guest does not ask for the reset within *timeout*,
        ``TimeoutError``: the captures are still running.
        """
        nic = self._captured(None).nic
        return self.reboot_captures(
            heartbeat=heartbeat,
            max_gap=max_gap,
            timeout=timeout,
            required_bytes=required_bytes,
            keep=keep,
        )[nic]

    def reboot_captures(
        self,
        *,
        heartbeat: float = 0.2,
        max_gap: float = 1.0,
        timeout: float = 900,
        required_bytes: int | None = None,
        keep: Callable[[Any], bool] | None = None,
    ) -> dict[int, tuple[CaptureReport, list[Any]]]:
        """:meth:`reboot_capture` under every running capture; each result, by NIC."""
        window = self._start_ending(heartbeat, max_gap)
        self.qmp("set-action", {"reboot": "shutdown", "shutdown": "pause"})
        try:
            self._agent("guest-shutdown", {"mode": "reboot"}, reply=False)
            event = self.wait_for_qmp_event("SHUTDOWN", timeout)
            self._disarm(self._running)  # at once: a peer may still send to the paused guest
            self._running.clear()
        finally:
            self.qmp("set-action", {"reboot": "reset", "shutdown": "poweroff"})
        self._answered = False
        self.qmp("system_reset")
        # Taken here, or the next reboot() would take it for its own.
        self.wait_for_qmp_event("RESET", 60)
        self.qmp("cont")
        name = f"SHUTDOWN ({event.get('data', {}).get('reason')})"
        return window.read(event, name, required_bytes=required_bytes, keep=keep)

    def _start_ending(self, heartbeat: float, max_gap: float) -> _Ending:
        """Heartbeats on every captured NIC, for a window that the machine's end closes."""
        if not self._running:
            raise MachineError(f"{self.name}: no capture is running")
        if not 0 < heartbeat < max_gap:
            raise ValueError("a heartbeat is shorter than max_gap, and longer than 0")
        ending = _Ending(heartbeat, max_gap, self._can_survive_final_kill())
        for nic, capture in sorted(self._running.items()):
            seed, iface = secrets.token_hex(16), self.guest_interface(nic)
            began, launched = time.monotonic(), time.time()
            self._start_heartbeats(iface, seed, heartbeat, capture.path, survive=ending.survive)
            ending.beating.append((capture, seed, began, launched, time.time() - launched))
        return ending

    def _can_survive_final_kill(self) -> bool:
        """The guest's systemd has ``SurviveFinalKillSignal`` (255 and later)."""
        probe = f"systemd-run --quiet --wait --collect {_SURVIVE} true"
        return self._exec(probe, timeout=60)[0] == 0

    def _start_heartbeats(
        self, iface: str, seed: str, interval: float, path: Path, *, survive: bool
    ) -> None:
        plan = {"iface": iface, "label": "heartbeat", "seed": seed, "interval": interval}
        beat = shlex.join(["python3", "-I", "-S", "-c", _agents.source("beacon"), json.dumps(plan)])
        # Without default dependencies systemd does not stop the unit at shutdown: it
        # lives until the final SIGTERM, after every service and its rules are gone.
        # systemd then waits for all it signalled before it goes on: _SURVIVE spans that.
        spared = f" {_SURVIVE}" if survive else ""
        unit = f"systemd-run --quiet --collect -p DefaultDependencies=no{spared} {beat}"
        self._exec(f"if [ -d /run/systemd/system ]; then {unit}; else {beat}; fi", False, False)
        search = _Search(path, bytes.fromhex(heartbeat_token(seed, 0)))
        deadline = time.monotonic() + 10
        while not search.count():
            if time.monotonic() > deadline:
                raise MachineError(f"{self.name}: no heartbeat reached the capture")
            time.sleep(0.05)

    # ------------------------------------------------------------------ internals

    def _agent(
        self, command: str, arguments: dict[str, Any] | None = None, *, reply: bool = True
    ) -> Any:
        if self._control is None:
            raise MachineError(f"{self.name}: not started")
        return _agent(self._control / "qga", command, arguments, reply=reply)

    def _log_tail(self) -> str:
        with contextlib.suppress(OSError):
            return (self.work / "qemu.log").read_text(errors="replace")[-2000:]
        return ""


class _Search:
    """Counts *token* in a file that is still being written, reading each byte once."""

    def __init__(self, path: Path, token: bytes) -> None:
        self.path, self.token = path, token
        self.offset, self.found, self.tail = 0, 0, b""

    def count(self) -> int:
        with self.path.open("rb") as file:
            file.seek(self.offset)
            while block := file.read(_CHUNK):
                self.offset += len(block)
                data = self.tail + block
                self.found += data.count(self.token)
                # Too short to hold the token again, long enough for one cut in two.
                self.tail = data[-(len(self.token) - 1) :]
        return self.found


@dataclass
class _Ending:
    """Captures whose window the end of the machine closes, and the heartbeats under them."""

    heartbeat: float
    max_gap: float
    survive: bool
    #: The capture, its seed, when its heartbeats were launched (monotonic, wall), and how
    #: long until the first was in the capture.
    beating: list[tuple[_Capture, str, float, float, float]] = field(default_factory=list)

    def read(
        self,
        event: dict[str, Any],
        name: str,
        *,
        required_bytes: int | None,
        keep: Callable[[Any], bool] | None,
    ) -> dict[int, tuple[CaptureReport, list[Any]]]:
        """Each report, by NIC, with QEMU's *event* as its end."""
        ended, stamp = time.monotonic(), event["timestamp"]
        results = {}
        for capture, seed, began, launched, clock_error in self.beating:
            report, packets = _read_capture(capture, required_bytes=required_bytes, keep=keep)
            beats = int((ended - began) / self.heartbeat) + 2
            terminal = _terminal_event(
                Path(report.iface),
                [heartbeat_token(seed, n) for n in range(beats)],
                elapsed=stamp["seconds"] + stamp["microseconds"] / 1e6 - launched,
                clock_error=clock_error,
                interval=self.heartbeat,
                max_gap=self.max_gap,
                survive=self.survive,
                event=name,
            )
            results[capture.nic] = report.model_copy(update={"terminal": terminal}), packets
        return results


def _read_capture(
    capture: _Capture, *, required_bytes: int | None, keep: Callable[[Any], bool] | None
) -> tuple[CaptureReport, list[Any]]:
    """The report on *capture*, over every link its NIC was plugged into."""
    path, errors = capture.path, list(capture.problems)
    if len(capture.paths) > 1:
        path = capture.paths[0].with_name(f"{capture.paths[0].stem}-joined.pcap")
        errors += _join(capture, path)
    report, packets = CaptureReport.from_pcap(
        path, required_bytes=required_bytes, expected_beacons=capture.expected, keep=keep
    )
    report = report.model_copy(
        update={"uncaptured": [f"nic{i}" for i in sorted(capture.uncaptured)]}
    )
    if errors:
        report = report.model_copy(
            update={"errors": [*report.errors, *errors], "artifact_complete": False}
        )
    return report, packets


def _sighting(path: Path, token: str) -> tuple[float, beacon_format.BeaconFrame] | None:
    """The beacon *token* in *path*; ``ValueError`` when more than one frame claims to be it.

    Its token is no secret once it is sent, and the frame places every packet
    after the seam.
    """
    found: list[tuple[float, beacon_format.BeaconFrame]] = []
    with pcap.PcapScan(path) as scan:
        for record in scan:
            frame = beacon_format.decode(record.data)
            if frame is None or frame.token != token:
                continue
            if frame.follow_up != bool(found) or len(found) > 1:
                raise ValueError("a beacon around the swap was repeated or forged")
            found.append((record.timestamp, frame))
    return found[0] if found else None


def _shift(before: Path, after: Path, seam: tuple[Beacon, Beacon]) -> int:
    """Seconds to take from *after*'s stamps to put them on *before*'s clock.

    Each filter-dump stamps frames with the guest's run time plus the whole
    second it was created in, so two files differ by whole seconds; the
    guest's own clock, in the beacons around the swap, says how many.
    """
    old, new = _sighting(before, seam[0].token), _sighting(after, seam[1].token)
    if old is None or new is None:
        raise ValueError("a beacon around the swap was not captured")
    if old[1].boot_id != new[1].boot_id or old[1].boottime is None or new[1].boottime is None:
        raise ValueError("the guest rebooted during the swap")
    apart = (new[0] - new[1].boottime) - (old[0] - old[1].boottime)
    if abs(apart - round(apart)) > 0.25:
        raise ValueError(f"the clocks of two links are {apart:.3f}s apart, not whole seconds")
    return round(apart)


def _join(capture: _Capture, target: Path) -> list[str]:
    """Write the links' files into *target*, in order and on the first one's clock; what failed."""
    errors, shift = [], 0
    with target.open("wb") as out:
        for n, path in enumerate(capture.paths):
            if 0 < n <= len(capture.seams):
                try:
                    shift += _shift(capture.paths[n - 1], path, capture.seams[n - 1])
                except ValueError as exc:
                    errors.append(f"{path}: {exc}")
            with pcap.PcapScan(path) as scan:
                contents = scan.contents
                if n == 0:
                    header = (
                        0xA1B2C3D4,
                        2,
                        4,
                        0,
                        0,
                        contents.snaplen or 0,
                        contents.link_type or 0,
                    )
                    out.write(struct.pack("<IHHiIII", *header))
                for record in scan:
                    second, micro = divmod(round((record.timestamp - shift) * 1e6), 1_000_000)
                    sizes = (len(record.data), record.original_length)
                    out.write(struct.pack("<IIII", second, micro, *sizes) + record.data)
            if contents.error:
                errors.append(contents.error)
    return errors


def _terminal_event(
    path: Path,
    tokens: list[str],
    *,
    elapsed: float,
    clock_error: float,
    interval: float,
    max_gap: float,
    survive: bool = False,
    event: str = "SHUTDOWN",
) -> TerminalEvent:
    """Judge the window *path* holds, which QEMU's SHUTDOWN ended.

    filter-dump stamps frames with its own clock, not the host's: the event is
    placed on it from the first heartbeat, sent at most *clock_error* seconds
    after the host launched them, *elapsed* seconds before the event. Counting
    from the heartbeat itself puts the event as late as it can be, so the
    blind interval is never understated.
    """
    order = {token: n for n, token in enumerate(tokens)}
    heartbeats: list[BeaconSighting] = []
    latest = 0.0
    with pcap.PcapScan(path) as scan:
        for index, record in enumerate(scan):
            latest = max(latest, record.timestamp)
            frame = beacon_format.decode(record.data)
            if frame is not None and frame.token in order:
                record_sighting(heartbeats, frame, record.timestamp, index)
    beats: dict[int, float] = {}
    for seen in heartbeats:
        beats.setdefault(order[seen.token], seen.seen_at)
    times = [beats[n] for n in sorted(beats)]
    at = (times[0] if times else latest) + elapsed
    with pcap.PcapScan(path) as scan:  # again, rather than keep every frame's time
        after = sum(record.timestamp > at for record in scan)
    gaps = [later - sooner for sooner, later in pairwise([*times, at])]
    problems = []
    if not beats:
        problems.append("no heartbeat was read")
    elif len(beats) != max(beats) + 1:
        problems.append(f"{max(beats) + 1 - len(beats)} heartbeat(s) missing among those read")
    if gaps and max(gaps) > max_gap:
        problems.append(
            f"{max(gaps):.3f}s without a heartbeat; at most {max_gap}s allowed"
            + ("" if survive else " (the guest's systemd could not be told to spare them)")
        )
    if after:
        problems.append(f"{after} frame(s) read after the event")
    return TerminalEvent(
        event=event,
        at=at,
        clock_error=clock_error,
        heartbeat_interval=interval,
        max_gap=max_gap,
        heartbeats_seen=len(beats),
        last_heartbeat_at=times[-1] if times else None,
        largest_gap=max(gaps, default=None),
        frames_after=after,
        heartbeats=tuple(heartbeats),
        survive_final_kill=survive,
        problems=problems,
    )


def _err(status: dict[str, Any]) -> bytes:
    return base64.b64decode(status.get("err-data", ""))


def _verified(report: bytes, requested: ProcessIdentity, name: str) -> EffectiveIdentity:
    """The identity in a ``/proc/<pid>/status`` *report*; ``ProcessStartError`` unless it matches."""
    try:
        seen = EffectiveIdentity.from_status(report.decode(errors="replace"))
    except ValueError as exc:
        raise ProcessStartError(f"{name}: no identity report: {exc}", "launch_failed") from None
    problems = seen.mismatches(requested)
    if problems:
        raise ProcessStartError(
            f"{name}: identity mismatch: {'; '.join(problems)}", "identity_mismatch"
        )
    return seen


def _run(argv: list[str]) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
    if result.returncode:
        raise MachineError(f"{argv[0]} exited {result.returncode}: {result.stderr.strip()[-2000:]}")
    return result.stdout
