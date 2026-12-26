# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""A controlled receiver: answer known traffic and log every arrival.

Run as ``python -I -c <this source> <json plan>``. It binds what the plan
asks for, prints a ``ready`` line once every socket is bound, then serves
until it is stopped, printing one JSON ``receipt`` line per arrival *before*
answering it. Lines carry a sequence number, so a reader can tell a complete
log from one that lost lines. On SIGUSR1 it logs what had already arrived and
prints a ``sync`` line; on SIGTERM it does the same, prints ``end`` instead and
exits. ``unread`` in either says whether anything was left in a socket.

One thread serves every socket, so no send may block: a peer that does not
read its answers must not keep another's arrivals out of the log.

Kinds:

``udp_echo``  echo each datagram back unchanged;
``tcp_echo``  accept, then echo what arrives on each connection;
``dns``       answer A and AAAA queries with fixed addresses, or answer every
              query with SERVFAIL or REFUSED, or log and drop it (``mode``);
``stun``      answer a Binding Request with XOR-MAPPED-ADDRESS set to the
              source address and port the request arrived from.

Standard library only: this runs as the identity under test.
"""

from __future__ import annotations

import contextlib
import errno
import ipaddress
import json
import selectors
import signal
import socket
import sys
import time
from typing import Any

_MAX_DATAGRAM = 65535
_SO_RXQ_OVFL = 40  # Linux: each datagram carries the socket's drop count
_SO_MEMINFO, _SK_MEMINFO_DROPS = 55, 8  # Linux >= 4.13: the drop count, read at any time
_MAX_UNSENT = 1024 * 1024  # per connection: past it the peer gets no more answers
_DRAIN_SECONDS = 1.0
_MAX_REST = 64  # reads of what a connection still holds when it is closed
_MAX_CONNECTIONS = 256  # open at once: past it the one idle for longest is closed
_STUN_COOKIE = 0x2112A442
_RCODES = {"answer": 0, "servfail": 2, "refused": 5}


def _emit(record: dict[str, Any]) -> None:
    print(json.dumps(record), flush=True)


# --------------------------------------------------------------------------- DNS


def _parse_question(query: bytes) -> tuple[int, int, int] | None:
    """(end of question, qtype, flags) for a one-question query, else None."""
    if len(query) < 12 or int.from_bytes(query[4:6], "big") != 1:
        return None
    if query[2] & 0x80:  # a response, not a query
        return None
    offset = 12
    while True:
        if offset >= len(query):
            return None
        length = query[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:  # compression has no place in a question we sent
            return None
        offset += 1 + length
    if offset + 4 > len(query):
        return None
    qtype = int.from_bytes(query[offset : offset + 2], "big")
    return offset + 4, qtype, int.from_bytes(query[2:4], "big")


def dns_response(query: bytes, config: dict[str, Any]) -> tuple[bytes | None, str]:
    """The answer to *query* under *config*, and what was done with it."""
    mode = config.get("mode", "answer")
    parsed = _parse_question(query)
    if parsed is None:
        return None, "malformed"
    if mode == "drop":
        return None, "drop"
    end, qtype, flags = parsed
    answers = b""
    count = 0
    if mode == "answer":
        ttl = int(config.get("ttl", 60))
        family = {1: "a", 28: "aaaa"}.get(qtype)
        for address in config.get(family, []) if family else []:
            rdata = ipaddress.ip_address(address).packed
            answers += (
                b"\xc0\x0c"
                + qtype.to_bytes(2, "big")
                + b"\x00\x01"
                + ttl.to_bytes(4, "big")
                + len(rdata).to_bytes(2, "big")
                + rdata
            )
            count += 1
    # QR, the query's opcode and RD, RA, and the mode's RCODE.
    reply_flags = 0x8000 | (flags & 0x7900) | 0x0080 | _RCODES[mode]
    header = (
        query[0:2]
        + reply_flags.to_bytes(2, "big")
        + b"\x00\x01"
        + count.to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
    )
    return header + query[12:end] + answers, mode


# --------------------------------------------------------------------------- STUN


def stun_response(request: bytes, source: tuple[Any, ...]) -> tuple[bytes | None, str]:
    """A Binding Success Response reporting *source*, or None if not a request."""
    if (
        len(request) < 20
        or int.from_bytes(request[0:2], "big") != 0x0001
        or int.from_bytes(request[4:8], "big") != _STUN_COOKIE
    ):
        return None, "none"
    transaction = request[8:20]
    address = ipaddress.ip_address(source[0])
    port = int(source[1]) ^ (_STUN_COOKIE >> 16)
    mask = _STUN_COOKIE.to_bytes(4, "big") + (transaction if address.version == 6 else b"")
    xored = bytes(a ^ b for a, b in zip(address.packed, mask, strict=True))
    value = b"\x00" + (b"\x02" if address.version == 6 else b"\x01") + port.to_bytes(2, "big")
    value += xored
    attribute = b"\x00\x20" + len(value).to_bytes(2, "big") + value
    header = b"\x01\x01" + len(attribute).to_bytes(2, "big") + request[4:8] + transaction
    return header + attribute, "binding"


# --------------------------------------------------------------------------- serving


_ANY_PORT_TRIES = 20  # port 0 with two transports: picks before giving up


class Receiver:
    """Serve the plan's sockets until killed."""

    def __init__(self, plan: dict[str, Any]) -> None:
        self.plan = plan
        self.kind = plan["kind"]
        self.family = socket.AF_INET6 if plan["family"] == 6 else socket.AF_INET
        self.record_bytes = int(plan.get("record_bytes", 512))
        self.idle_timeout = float(plan.get("idle_timeout", 5.0))
        self.selector = selectors.DefaultSelector()
        self.sequence = 0
        self.connections: dict[socket.socket, dict[str, Any]] = {}
        self.problems: set[str] = set()
        self.dropped = 0  # datagrams the kernel dropped at a full socket queue
        self.stopping = self.syncing = False
        self.overflows = _listen_overflows()

    def _socket(self, kind: int) -> socket.socket:
        sock = socket.socket(self.family, kind)
        if self.family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if kind == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, _SO_RXQ_OVFL, 1)
        return sock

    def bind(self) -> list[dict[str, Any]]:
        # With port 0 the first transport picks a free port and the second takes the
        # same number, which another socket may already hold: then pick again.
        tries = _ANY_PORT_TRIES if int(self.plan["port"]) == 0 else 1
        for attempt in range(tries):
            try:
                return self._bind_all()
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE or attempt == tries - 1:
                    raise
        raise AssertionError("unreachable")

    def _bind_all(self) -> list[dict[str, Any]]:
        bound: list[dict[str, Any]] = []
        port = int(self.plan["port"])
        try:
            for transport in self.plan["transports"]:
                kind = socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM
                sock = self._socket(kind)
                try:
                    sock.bind((self.plan["address"], port))
                except OSError:
                    sock.close()
                    raise
                if transport == "tcp":
                    sock.listen(64)
                sock.setblocking(False)
                port = sock.getsockname()[1]  # a second transport shares the first's port
                self.selector.register(sock, selectors.EVENT_READ, transport)
                bound.append(
                    {"transport": transport, "address": self.plan["address"], "port": port}
                )
        except OSError:
            for key in list(self.selector.get_map().values()):  # undo this try's sockets
                self.selector.unregister(key.fileobj)
                key.fileobj.close()  # type: ignore[union-attr]
            raise
        return bound

    def _receipt(
        self, transport: str, kind: str, source: Any, destination: Any, data: bytes, response: str
    ) -> None:
        self.sequence += 1
        _emit(
            {
                "event": "receipt",
                "seq": self.sequence,
                "transport": transport,
                "kind": kind,
                "family": self.plan["family"],
                "source": [source[0], source[1]],
                "destination": [destination[0], destination[1]],
                "monotonic": time.monotonic(),
                "wall": time.time(),
                "size": len(data),
                "data": data[: self.record_bytes].hex(),
                "response": response,
                "dropped": self.dropped,
            }
        )

    def _check_drops(self) -> None:
        """Log a drop even when no datagram follows it to carry the count."""
        dropped = self.dropped
        for key in self.selector.get_map().values():
            if key.data != "udp":
                continue
            with contextlib.suppress(OSError):
                info = key.fileobj.getsockopt(  # type: ignore[union-attr]
                    socket.SOL_SOCKET, _SO_MEMINFO, 4 * (_SK_MEMINFO_DROPS + 1)
                )
                if len(info) >= 4 * (_SK_MEMINFO_DROPS + 1):
                    at = 4 * _SK_MEMINFO_DROPS
                    dropped = max(dropped, int.from_bytes(info[at : at + 4], sys.byteorder))
        if dropped > self.dropped:
            self.dropped = dropped
            _emit({"event": "drops", "dropped": dropped})
        if _listen_overflows() > self.overflows:
            self._problem("a queue of connections overflowed here: one may be missing")

    def _answer(self, data: bytes, source: Any) -> tuple[bytes | None, str]:
        if self.kind in ("udp_echo", "tcp_echo"):
            return data, "echo"
        if self.kind == "dns":
            return dns_response(data, self.plan.get("dns", {}))
        if self.kind == "stun":
            return stun_response(data, source)
        raise ValueError(f"unknown receiver kind {self.kind!r}")

    def _datagram(self, sock: socket.socket) -> None:
        try:
            data, ancillary, _flags, source = sock.recvmsg(_MAX_DATAGRAM, socket.CMSG_SPACE(4))
        except (BlockingIOError, InterruptedError):  # pragma: no cover - spurious wakeup
            return
        except OSError:  # an ICMP error queued on the socket: nothing arrived
            return
        for level, kind, value in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, _SO_RXQ_OVFL) and len(value) == 4:
                self.dropped = max(self.dropped, int.from_bytes(value, sys.byteorder))
        reply, response = self._answer(data, source)
        self._receipt("udp", "datagram", source, sock.getsockname(), data, response)
        if reply is not None:
            with contextlib.suppress(OSError):  # best effort: the receipt is the record
                sock.sendto(reply, source)

    def _problem(self, text: str) -> None:
        """Say once that something may be missing from the log."""
        if text not in self.problems:
            self.problems.add(text)
            _emit({"event": "problem", "problem": text})

    def _accept(self, listener: socket.socket) -> None:
        if len(self.connections) >= _MAX_CONNECTIONS:
            self._problem(f"more than {_MAX_CONNECTIONS} connections were open: some were closed")
            self._close(min(self.connections, key=lambda c: self.connections[c]["last"]))
        try:
            conn, source = listener.accept()
        except (BlockingIOError, InterruptedError):  # pragma: no cover - spurious wakeup
            return
        except OSError as exc:  # out of descriptors, or the peer already gave up
            self._problem(f"a connection could not be accepted: {exc}")
            time.sleep(0.01)  # it stays in the queue: do not spin on it
            return
        conn.setblocking(False)
        state = {"source": source, "local": conn.getsockname(), "buffer": b""}
        state.update(last=time.monotonic(), unsent=b"")
        self.connections[conn] = state
        self.selector.register(conn, selectors.EVENT_READ, "conn")
        self._receipt("tcp", "connection", source, conn.getsockname(), b"", "accepted")

    def _close(self, conn: socket.socket) -> None:
        self._rest(conn)
        self._partial(conn)
        self.selector.unregister(conn)
        self.connections.pop(conn, None)
        conn.close()

    def _rest(self, conn: socket.socket) -> None:
        """Log what arrived and was not read yet: closing the socket would lose it."""
        for _ in range(_MAX_REST):
            try:
                data = conn.recv(_MAX_DATAGRAM)
            except OSError:  # nothing more, or the connection is gone
                return
            if not data:
                return
            for message in self._messages(conn, data):
                self._data(conn, message, "none")
        self._problem("a connection was closed while its peer was still sending")

    def _partial(self, conn: socket.socket) -> None:
        """Log the DNS frame that never got complete: its bytes arrived."""
        state = self.connections[conn]
        if state["buffer"]:
            data, state["buffer"] = state["buffer"], b""
            self._data(conn, data, "malformed")

    def _data(self, conn: socket.socket, data: bytes, response: str) -> None:
        state = self.connections[conn]
        self._receipt("tcp", "data", state["source"], state["local"], data, response)

    def _messages(self, conn: socket.socket, data: bytes) -> list[bytes]:
        """What *data* completes: itself, or the DNS messages in it (two-byte length framing)."""
        if self.kind != "dns":
            return [data]
        state = self.connections[conn]
        buffer = state["buffer"] + data
        messages = []
        while len(buffer) >= 2 and len(buffer) >= 2 + int.from_bytes(buffer[:2], "big"):
            size = int.from_bytes(buffer[:2], "big")
            messages.append(buffer[2 : 2 + size])
            buffer = buffer[2 + size :]
        state["buffer"] = buffer
        return messages

    def _stream(self, conn: socket.socket) -> None:
        state = self.connections[conn]
        try:
            data = conn.recv(_MAX_DATAGRAM)
        except (BlockingIOError, InterruptedError):  # pragma: no cover - spurious wakeup
            return
        except OSError:
            data = b""
        if not data:
            self._close(conn)
            return
        state["last"] = time.monotonic()
        for message in self._messages(conn, data):
            reply, response = self._answer(message, state["source"])
            self._data(conn, message, response)
            if reply is None:
                continue
            if self.kind == "dns":
                reply = len(reply).to_bytes(2, "big") + reply
            if len(state["unsent"]) + len(reply) <= _MAX_UNSENT:  # the receipt is the record
                state["unsent"] += reply
        self._flush(conn)

    def _flush(self, conn: socket.socket) -> None:
        """Send what the peer will take now; the rest waits until it reads."""
        state = self.connections[conn]
        try:
            while state["unsent"]:
                state["unsent"] = state["unsent"][conn.send(state["unsent"]) :]
        except (BlockingIOError, InterruptedError):
            pass  # the peer takes no more now: EVENT_WRITE below says when it does
        except OSError:
            self._close(conn)
            return
        events = selectors.EVENT_READ | (selectors.EVENT_WRITE if state["unsent"] else 0)
        self.selector.modify(conn, events, "conn")

    def _expire(self) -> None:
        now = time.monotonic()
        for conn, state in list(self.connections.items()):
            if now - state["last"] > self.idle_timeout:
                self._close(conn)

    def handle_signals(self) -> None:
        """Answer SIGTERM and SIGUSR1 at once: a signal alone does not end a select()."""
        wake, woken = socket.socketpair()
        wake.setblocking(False)
        woken.setblocking(False)
        self.selector.register(woken, selectors.EVENT_READ, "wake")
        signal.set_wakeup_fd(wake.fileno(), warn_on_full_buffer=False)
        self._wake = wake  # keep it open
        signal.signal(signal.SIGTERM, self._on_signal)
        signal.signal(signal.SIGUSR1, self._on_signal)

    def _on_signal(self, number: int, _frame: Any) -> None:
        if number == signal.SIGTERM:
            self.stopping = True
        else:
            self.syncing = True

    def serve(self, rounds: int | None = None) -> None:
        """Serve forever, or for *rounds* selector wakeups (for tests)."""
        while not self.stopping and (rounds is None or rounds > 0):
            self._pass(0.5)
            if self.syncing and not self.stopping:
                self.syncing = False
                self.drain("sync")
            self._expire()
            self._check_drops()
            if rounds is not None:
                rounds -= 1

    def _pass(self, timeout: float) -> bool:
        """Serve every socket that is ready once; whether any had something to read."""
        read = False
        for key, events in self.selector.select(timeout=timeout):
            sock = key.fileobj
            assert isinstance(sock, socket.socket)
            if key.data == "wake":
                sock.recv(4096)
            elif events & selectors.EVENT_READ:
                read = True
                if key.data == "udp":
                    self._datagram(sock)
                elif key.data == "tcp":
                    self._accept(sock)
                else:
                    self._stream(sock)
            elif sock in self.connections:
                self._flush(sock)
        return read

    def drain(self, event: str) -> None:
        """Log what has already arrived, then print *event* to say that this is all."""
        began = time.monotonic()
        deadline = began + _DRAIN_SECONDS
        while (unread := self._pass(0)) and time.monotonic() < deadline:
            pass
        self._check_drops()
        for conn, state in self.connections.items():
            if event == "end":
                self._partial(conn)
            unread = unread or bool(state["buffer"])
        _emit({"event": event, "monotonic": began, "unread": unread})


def _listen_overflows() -> int:
    """Connections this namespace's kernel dropped because a listener's queue was full."""
    try:
        with open("/proc/self/net/netstat") as counters:
            rows = [line.split() for line in counters if line.startswith("TcpExt:")]
        return int(dict(zip(*rows, strict=False))["ListenOverflows"])
    except (OSError, LookupError, TypeError, ValueError):
        return 0  # not to be had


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
    receiver = Receiver(json.loads(argv[1]))
    try:
        _undumpable()
        bound = receiver.bind()
    except OSError as exc:
        _emit({"event": "error", "stage": "bind", "errno": exc.errno, "error": str(exc)})
        return 1
    receiver.handle_signals()
    _emit({"event": "ready", "bound": bound})
    receiver.serve()
    receiver.drain("end")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
