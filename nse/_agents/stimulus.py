# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""Send one stimulus from inside a namespace and say exactly what happened.

Run as ``python -I -c <this source> <json plan>``. The plan (built by
:mod:`nse.stimuli`) names the socket, the destination and the exact bytes to
send; this program performs the socket calls and prints **one** JSON line:

``outcome``
    ``sent``      the send call succeeded and no reply was asked for;
    ``answered``  a reply was asked for and arrived (for TCP: the handshake
                  completed, and the echo arrived if one was asked for);
    ``no_reply``  the send succeeded, and nothing came back in time;
    ``refused``   a connect, send or receive call failed with an errno. EPERM
                  from a firewall's drop or reject is reported here: it is the
                  firewall working, not the instrument failing;
    ``could_not_run``  the socket could not even be created or bound (for
                  example a raw socket without CAP_NET_RAW), or the destination's
                  scope is no interface here (stage ``connect``). No packet can
                  have been produced, and no firewall was involved.

Anything else (a bad plan, a bug) raises and exits non-zero, which NSE reports
as ``could_not_run`` too: a broken probe is never mistaken for a blocked one.

With a ``stream`` section in the plan it sends the same stimulus at a fixed
rate instead, one attempt per period, each in its own thread so a slow attempt
does not delay the next. It prints ``{"event": "started"}`` (with the
machine's ``boot_id`` and both clocks), then one ``attempt`` line per attempt
(the report above plus ``seq``, ``probe_id``, ``started_monotonic`` and
``started_boottime``), and on SIGTERM, or when ``count`` or ``duration`` is
reached, waits for the attempts in flight and prints ``{"event": "end"}`` with
the number of attempts started and when it was told to stop
(``stopped_monotonic``). Attempt *n* carries probe ID
``prefix + "%08x" % n``, substituted for the template's ID in the payload.

Standard library only: this runs as the identity under test, which may not be
able to read NSE's installation.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import select
import signal
import socket
import sys
import threading
import time
from typing import Any

_MAX_REPLY = 65535


def _error(exc: OSError) -> tuple[int | None, str]:
    code = exc.errno
    name = errno.errorcode.get(code, str(code)) if code is not None else type(exc).__name__
    return code, f"{name}: {exc.strerror or exc}"


def _sockaddr(family: int, host: str, port: int) -> Any:
    """*host*, *port* as connect() needs them: a scope (``fe80::1%eth0``) becomes its index."""
    return socket.getaddrinfo(host, port, family, 0, 0, socket.AI_NUMERICHOST)[0][4]


def _endpoint(address: Any) -> list[Any] | None:
    if not address:
        return None
    return [address[0], address[1]]


class Probe:
    """One stimulus. :meth:`run` returns the report printed as JSON."""

    def __init__(self, plan: dict[str, Any]) -> None:
        self.plan = plan
        self.family = socket.AF_INET6 if plan["family"] == 6 else socket.AF_INET
        self.payload = bytes.fromhex(plan["payload"])
        self.report: dict[str, Any] = {
            "outcome": None,
            "stage": None,
            "errno": None,
            "error": None,
            "source": None,
            "reply": None,
            "reply_source": None,
            "connected": None,
            "sent_at": None,
            "sent_monotonic": None,
            "ended_monotonic": None,
        }

    # ----------------------------------------------------------------- results

    def _finish(self, outcome: str, stage: str | None = None, exc: OSError | None = None) -> None:
        self.report["outcome"] = outcome
        self.report["stage"] = stage
        if exc is not None:
            self.report["errno"], self.report["error"] = _error(exc)
        self.report["ended_monotonic"] = time.monotonic()

    def _mark_sent(self) -> None:
        self.report["sent_at"] = time.time()
        self.report["sent_monotonic"] = time.monotonic()

    def _source(self, sock: socket.socket) -> None:
        with contextlib.suppress(OSError):  # getsockname on a live socket
            self.report["source"] = _endpoint(sock.getsockname())

    # ----------------------------------------------------------------- sockets

    def _socket(self, kind: int, proto: int = 0) -> socket.socket | None:
        try:
            return socket.socket(self.family, kind, proto)
        except OSError as exc:
            self._finish("could_not_run", "socket", exc)
            return None

    def _bind(self, sock: socket.socket) -> bool:
        """Bind the planned port, or one the kernel picks: left to connect(), a host
        out of ports would look like a refusal."""
        start = self.plan.get("source_port")
        attempts = int(self.plan.get("port_attempts", 1))
        step = int(self.plan.get("port_step", 1))
        wildcard = "::" if self.family == socket.AF_INET6 else "0.0.0.0"
        last: OSError | None = None
        for offset in range(0, attempts * step, step):
            port = 0 if start is None else _wrap(int(start) + offset)
            try:
                sock.bind((wildcard, port))
                return True
            except OSError as exc:
                last = exc
                if exc.errno != errno.EADDRINUSE:
                    break
        assert last is not None
        self._finish("could_not_run", "bind", last)
        return False

    # ----------------------------------------------------------------- kinds

    def run(self) -> dict[str, Any]:
        transport = self.plan["transport"]
        kinds = {"udp": self._udp, "tcp": self._tcp, "icmp": self._icmp}
        if transport not in kinds:
            raise ValueError(f"unknown transport {transport!r}")
        port = 0 if transport == "icmp" else self.plan["port"]
        try:
            target = _sockaddr(self.family, self.plan["host"], port)
        except socket.gaierror as exc:  # no socket call was made: not a refusal
            self._finish("could_not_run", "connect", exc)
        else:
            kinds[transport](target)
        return self.report

    def _udp(self, target: Any) -> None:
        sock = self._socket(socket.SOCK_DGRAM)
        if sock is None:
            return
        with sock:
            if not self._bind(sock):
                return
            try:
                # Connecting fixes the source address (recorded below) and lets
                # an ICMP port unreachable surface as ECONNREFUSED on receive.
                sock.connect(target)
            except OSError as exc:
                self._finish("refused", "connect", exc)
                return
            self._source(sock)
            self._mark_sent()
            try:
                sock.send(self.payload)
            except OSError as exc:
                self._finish("refused", "send", exc)
                return
            self._receive(sock, lambda: sock.recv(_MAX_REPLY), target)

    def _tcp(self, target: Any) -> None:
        sock = self._socket(socket.SOCK_STREAM)
        if sock is None:
            return
        with sock:
            if not self._bind(sock):
                return
            self._source(sock)
            sock.settimeout(float(self.plan["connect_timeout"]))
            self._mark_sent()
            try:
                sock.connect(target)
            except OSError as exc:
                # The kernel chose the address before the SYN left. The wildcard
                # recorded so far would fit any program's packet from this port.
                self._source(sock)
                self.report["connected"] = False
                if isinstance(exc, TimeoutError):
                    self._finish("no_reply", "connect")
                else:
                    self._finish("refused", "connect", exc)
                return
            self.report["connected"] = True
            self._source(sock)
            if self.payload:
                try:
                    sock.sendall(self.payload)
                except OSError as exc:
                    self._finish("refused", "send", exc)
                    return
            if self.plan.get("reply_timeout") is None:
                self._finish("answered")  # the handshake is the answer
                return
            if self.plan.get("framing") == "dns-tcp":
                self._receive(sock, lambda: _read_framed(sock), target)
            else:
                self._receive(sock, lambda: sock.recv(_MAX_REPLY), target)

    def _receive(self, sock: socket.socket, read: Any, peer: Any) -> None:
        timeout = self.plan.get("reply_timeout")
        if timeout is None:
            self._finish("sent")
            return
        sock.settimeout(float(timeout))
        try:
            data = read()
        except TimeoutError:
            self._finish("no_reply", "receive")
            return
        except OSError as exc:
            self._finish("refused", "receive", exc)
            return
        if not data:
            self.report["error"] = "the peer closed the connection without answering"
            self._finish("no_reply", "receive")
            return
        self.report["reply"] = data.hex()
        self.report["reply_source"] = _endpoint(peer)
        self._finish("answered")

    def _icmp(self, target: Any) -> None:
        raw = self.plan.get("socket", "raw") == "raw"
        if self.family == socket.AF_INET6:
            proto, reply_type = socket.IPPROTO_ICMPV6, 129
        else:
            proto, reply_type = socket.IPPROTO_ICMP, 0
        sock = self._socket(socket.SOCK_RAW if raw else socket.SOCK_DGRAM, proto)
        if sock is None:
            return
        with sock:
            self._mark_sent()
            try:
                sock.sendto(self.payload, target)
            except OSError as exc:
                self._finish("refused", "send", exc)
                return
            self._source(sock)
            timeout = self.plan.get("reply_timeout")
            if timeout is None:
                self._finish("sent")
                return
            # A raw socket sees every ICMP message: wait for *our* echo reply.
            strip_ip = raw and self.family == socket.AF_INET
            deadline = time.monotonic() + float(timeout)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._finish("no_reply", "receive")
                    return
                sock.settimeout(remaining)
                try:
                    data, peer = sock.recvfrom(_MAX_REPLY)
                except TimeoutError:
                    self._finish("no_reply", "receive")
                    return
                except OSError as exc:
                    self._finish("refused", "receive", exc)
                    return
                message = data[(data[0] & 0x0F) * 4 :] if strip_ip and data else data
                if (
                    len(message) >= 8
                    and message[0] == reply_type
                    and message[8:] == self.payload[8:]
                    and peer[0] == target[0]
                ):
                    self.report["reply"] = message.hex()
                    self.report["reply_source"] = [peer[0], 0]
                    self._finish("answered")
                    return


def _read_framed(sock: socket.socket) -> bytes:
    """One DNS-over-TCP message: a two-byte length, then that many bytes."""
    header = _read_exactly(sock, 2)
    if len(header) < 2:
        return b""
    return _read_exactly(sock, int.from_bytes(header, "big"))


def _read_exactly(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


_PORTS = 65536 - 1024


def _wrap(port: int) -> int:
    """*port*, or past 65535 the one as far from 1024."""
    return 1024 + (port - 1024) % _PORTS


class Stream:
    """The plan's stimulus, once per period, until stopped or a bound is reached."""

    def __init__(self, plan: dict[str, Any]) -> None:
        self.plan = plan
        self.stream = plan["stream"]
        self.template = bytes.fromhex(plan["payload"])
        self.template_id = self.stream["template_id"]
        # Not a threading.Event: its lock is not reentrant, and the signal handler
        # runs in the thread that waits. set() there could wait for itself forever.
        self.stopping = False
        self.stopped_at: float | None = None
        self.wake, self._waker = os.pipe()
        self.lock = threading.Lock()
        self.threads: list[threading.Thread] = []
        # A bare SYN is identified only by its source port, so no two attempts
        # of a stream may share one. Ports come from one counter: an attempt
        # whose port is busy takes an unclaimed one further on, never a port
        # another attempt was given.
        source = plan.get("source_port")
        self.next_port: int | None = None if source is None else int(source)
        self.claimed: set[int] = set()

    def on_sigterm(self, *_: object) -> None:
        if not self.stopping:
            self.stopping = True
            self.stopped_at = time.monotonic()
            os.write(self._waker, b"x")  # never read: the pipe stays readable

    def claim_port(self, skip: int = 0) -> int | None:
        """The next port no attempt was given, *skip* ports further on."""
        with self.lock:
            if self.next_port is None:
                return None
            if len(self.claimed) == _PORTS:  # every port was used once: start over
                self.claimed.clear()
            port = _wrap(self.next_port + skip)
            while port in self.claimed:
                port = _wrap(port + 1)
            self.claimed.add(port)
            self.next_port = _wrap(port + 1)
            return port

    def probe_id(self, seq: int) -> str:
        return f"{self.stream['prefix']}{seq:08x}"

    def payload(self, probe_id: str) -> bytes:
        old, new = self.template_id, probe_id
        data = self.template.replace(old.encode(), new.encode())
        data = data.replace(bytes.fromhex(old), bytes.fromhex(new))
        if self.plan["transport"] == "icmp" and self.plan["family"] == 4 and len(data) >= 4:
            data = data[:2] + b"\x00\x00" + data[4:]
            data = data[:2] + _checksum(data).to_bytes(2, "big") + data[4:]
        return data

    def attempt_plan(self, probe_id: str, source_port: int | None) -> dict[str, Any]:
        plan = dict(self.plan)
        plan.pop("stream")
        plan["payload"] = self.payload(probe_id).hex()
        if source_port is not None:
            plan["source_port"] = source_port
            plan["port_attempts"] = 1  # a busy port is retried with a newly claimed one
        return plan

    def probe(self, probe_id: str) -> dict[str, Any]:
        tries = max(1, int(self.plan.get("port_attempts", 1)))
        step = int(self.plan.get("port_step", 1))
        for attempt in range(tries):
            port = self.claim_port(step - 1 if attempt else 0)
            report = Probe(self.attempt_plan(probe_id, port)).run()
            busy = report["stage"] == "bind" and report["errno"] == errno.EADDRINUSE
            if self.next_port is None or not busy:
                break
        return report

    def attempt(self, seq: int, started: float, started_boottime: float | None = None) -> None:
        probe_id = self.probe_id(seq)
        try:
            report = self.probe(probe_id)
        except Exception as exc:  # a bug in one attempt must not end the stream silently
            report = {"outcome": "could_not_run", "stage": None, "error": repr(exc)}
        report.update(
            event="attempt",
            seq=seq,
            probe_id=probe_id,
            started_monotonic=started,
            started_boottime=started_boottime,
        )
        with self.lock:
            print(json.dumps(report), flush=True)

    def run(self) -> int:
        period = float(self.stream["period"])
        count = self.stream.get("count")
        duration = self.stream.get("duration")
        limit = int(self.stream.get("max_in_flight", 256))
        signal.signal(signal.SIGTERM, self.on_sigterm)
        start = time.monotonic()
        started = {"event": "started", "monotonic": start, "boottime": _boottime()}
        started["boot_id"] = _boot_id()
        with self.lock:
            print(json.dumps(started), flush=True)
        # Slots are the schedule; seq numbers the attempts actually started. A
        # slot that cannot be used (too many attempts in flight, or the process
        # was not scheduled in time) is skipped, never made up for later: it
        # shows as a gap between started_monotonic values, not as a burst.
        seq, slot, reason = 0, 0, "stopped"
        while not self.stopping:
            if count is not None and seq >= int(count):
                reason = "count"
                break
            due = start + slot * period
            if duration is not None and slot * period >= float(duration):
                reason = "duration"
                break
            delay = due - time.monotonic()
            if delay > 0 and select.select([self.wake], [], [], delay)[0]:
                break
            if delay < -period:  # late by more than a period: resume on schedule
                slot = int((time.monotonic() - start) / period)
                continue
            slot += 1
            self.threads = [t for t in self.threads if t.is_alive()]
            if len(self.threads) >= limit:
                continue
            seq += 1
            thread = threading.Thread(
                target=self.attempt, args=(seq, time.monotonic(), _boottime())
            )
            thread.start()
            self.threads.append(thread)
        for thread in self.threads:
            thread.join()
        end = {"event": "end", "attempts": seq, "reason": reason}
        end["stopped_monotonic"] = self.stopped_at
        with self.lock:
            print(json.dumps(end), flush=True)
        return 0


def _boottime() -> float | None:
    """CLOCK_BOOTTIME: like CLOCK_MONOTONIC, but it keeps counting while suspended."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return None if clock is None else time.clock_gettime(clock)


def _boot_id() -> str | None:
    """This boot's random ID: it changes on every reboot."""
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip() or None
    except OSError:
        return None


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
    plan = json.loads(argv[1])
    try:
        _undumpable()
    except OSError as exc:  # a probe that could be tampered with is not run
        report = {"outcome": "could_not_run", "stage": None, "errno": exc.errno}
        print(json.dumps({**report, "error": repr(exc)}), flush=True)
        return 0
    if plan.get("stream"):
        return Stream(plan).run()
    print(json.dumps(Probe(plan).run()), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
