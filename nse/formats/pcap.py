# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
Reading a classic pcap file, refusing any structural damage.

:func:`read` (all records at once) and :class:`PcapScan` (one at a time) never
trust a file they cannot account for byte by byte. The records before the
first damage are kept, and the damage is described in
:attr:`PcapContents.error`. It covers an empty or cut file header, an unknown
magic (pcapng included), a version other than 2.4, a record header or frame
cut short, and a record that claims more bytes than the packet had
(``incl > orig``) or than the snap length allows (``incl > snaplen``).
"""

from __future__ import annotations

import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

#: Size of the global header and of each record header.
FILE_HEADER = 24
RECORD_HEADER = 16
MAX_SNAPLEN = 1 << 20  # above any snap length a capture tool uses (tcpdump: 262144)

#: magic -> (byte order, timestamp fraction units per second)
_MAGIC = {
    0xA1B2C3D4: ("<", 1_000_000),
    0xD4C3B2A1: (">", 1_000_000),
    0xA1B23C4D: ("<", 1_000_000_000),
    0x4D3CB2A1: (">", 1_000_000_000),
}
_PCAPNG = 0x0A0D0D0A


@dataclass(frozen=True)
class PcapRecord:
    """One packet record: its capture time, the bytes kept and the packet's length."""

    index: int  # from 1, in file order
    timestamp: float  # seconds since the epoch, on the capturing machine's clock
    data: bytes
    original_length: int

    @property
    def truncated(self) -> bool:
        """The record holds fewer bytes than the packet had."""
        return len(self.data) < self.original_length


@dataclass
class PcapContents:
    """What a pcap file holds, up to the first damage."""

    path: str
    link_type: int | None = None
    snaplen: int | None = None
    nanosecond: bool = False
    records: list[PcapRecord] = field(default_factory=list)
    error: str | None = None  # None: the file was read to its end without damage


def read(path: str | os.PathLike[str]) -> PcapContents:
    """Every record of *path*; never raises for a damaged or unreadable file."""
    with PcapScan(path) as scan:
        scan.contents.records = list(scan)
    return scan.contents


class PcapScan:
    """The records of a pcap file, read one at a time.

    The file header is read on creation: :attr:`contents` then has the link
    type and snap length (or the error). Iterating yields each record and
    keeps none, so memory does not grow with the file; once the iteration
    ends, :attr:`contents` ``.error`` says whether it reached the end
    undamaged. Never raises for a damaged or unreadable file. Use it as a
    context manager, or iterate it to the end, to close the file.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.contents = PcapContents(path=os.fspath(path))
        self._file: BinaryIO | None = None
        self._order = "<"
        self._units = 1_000_000
        try:
            self._file = open(self.contents.path, "rb")  # noqa: SIM115 - closed by close()
            self._read_header(self._file)
        except OSError as exc:
            self.contents.error = f"{self.contents.path}: cannot be read ({exc.strerror or exc})"
            self.close()

    def __enter__(self) -> PcapScan:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def _read_header(self, f: BinaryIO) -> None:
        name, contents = self.contents.path, self.contents
        data = f.read(FILE_HEADER)
        if len(data) < FILE_HEADER:
            state = "empty" if not data else "truncated"
            contents.error = f"{name}: {state} file header ({len(data)} of {FILE_HEADER} bytes)"
        else:
            magic = struct.unpack("<I", data[:4])[0]
            if magic == _PCAPNG:
                contents.error = f"{name}: a pcapng file, not a classic pcap file"
            elif magic not in _MAGIC:
                contents.error = f"{name}: not a pcap file (magic {magic:#010x})"
            else:
                self._order, self._units = _MAGIC[magic]
                major, minor, _zone, _sigfigs, snaplen, link_type = struct.unpack(
                    self._order + "HHiIII", data[4:FILE_HEADER]
                )
                if (major, minor) != (2, 4):
                    contents.error = f"{name}: unsupported pcap version {major}.{minor}"
                else:
                    contents.link_type = link_type & 0x0FFFFFFF  # the top bits carry FCS flags
                    contents.snaplen = snaplen
                    contents.nanosecond = self._units == 1_000_000_000
        if contents.error:
            self.close()

    def __iter__(self) -> Iterator[PcapRecord]:
        if self._file is None:
            return
        try:
            yield from self._records(self._file)
        finally:
            self.close()

    def _records(self, f: BinaryIO) -> Iterator[PcapRecord]:
        name, contents = self.contents.path, self.contents
        order, units, snaplen = self._order, self._units, contents.snaplen
        index = 0
        while True:
            header = f.read(RECORD_HEADER)
            if not header:
                return
            index += 1
            if len(header) < RECORD_HEADER:
                contents.error = (
                    f"{name}: record {index} header cut short "
                    f"({len(header)} of {RECORD_HEADER} bytes)"
                )
                return
            sec, frac, incl, orig = struct.unpack(order + "IIII", header)
            # A frame larger than the largest snap length is a damaged header, not a frame.
            if incl > orig or incl > MAX_SNAPLEN or (snaplen and incl > snaplen):
                contents.error = (
                    f"{name}: record {index} claims {incl} bytes of {orig} (snap length {snaplen})"
                )
                return
            if frac >= units:
                contents.error = f"{name}: record {index} has an invalid timestamp fraction {frac}"
                return
            frame = f.read(incl)
            if len(frame) < incl:
                contents.error = (
                    f"{name}: record {index} frame cut short ({len(frame)} of {incl} bytes)"
                )
                return
            yield PcapRecord(
                index=index, timestamp=sec + frac / units, data=frame, original_length=orig
            )


def write(
    path: str | os.PathLike[str],
    records: list[tuple[float, bytes]],
    *,
    link_type: int = 1,
    snaplen: int = 262144,
) -> None:
    """Write *records* (timestamp, frame) as a microsecond pcap file; for tests and fixtures."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, link_type)]
    for timestamp, frame in records:
        sec = int(timestamp)
        usec = round((timestamp - sec) * 1_000_000)
        if usec == 1_000_000:
            sec, usec = sec + 1, 0
        kept = frame[:snaplen]
        out.append(struct.pack("<IIII", sec, usec, len(kept), len(frame)) + kept)
    with open(path, "wb") as f:
        f.write(b"".join(out))
