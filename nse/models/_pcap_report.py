# Copyright (c) 2026 onyks
# Licensed under the MIT License.

"""
A :class:`~nse.models.capture_report.CaptureReport` for a pcap file NSE did not capture.

Used by :meth:`CaptureReport.from_pcap`. The file is read one record at a
time and checked structurally by :class:`nse.formats.pcap.PcapScan`. Every
record is decoded with Scapy according to the file's link type, and beacon
frames (and their follow-ups) become sightings instead of packets, as in a
live capture. Each packet gets ``nse_index``, its record's place in the file
(from 0, as ``BeaconSighting.index``). Only the packets *keep* accepts are held: memory grows with
them, not with the file, and the report still counts every record.
"""

from __future__ import annotations

import gc
import os
from collections.abc import Callable, Iterable
from typing import Any

from nse.formats import beacon as beacon_format
from nse.formats import pcap
from nse.formats.ip import Frame, classify
from nse.models.capture_report import (
    MAX_SIGHTINGS,
    Beacon,
    BeaconSighting,
    CaptureLimits,
    CaptureReport,
    expected_sightings,
    record_sighting,
)

_LINKTYPE_ETHERNET = 1
_NO_COUNTERS = (
    "read from a pcap file NSE did not capture: the capturing side's drop counters are unknown"
)


def _decoder(link_type: int | None) -> Callable[[bytes], Any] | None:
    """The Scapy layer for *link_type*, or None if Scapy does not know it."""
    if link_type is None:
        return None
    import scapy.layers.inet6
    import scapy.layers.l2  # noqa: F401 - registering the link types
    from scapy.config import conf

    layer = conf.l2types.get(link_type)
    return layer if isinstance(layer, type) else None


def _mtime(path: str) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


_COLLECT_EVERY = 256
_DECODE_ERRORS = 10  # listed one by one; the rest are counted


def report_from_pcap(
    path: str | os.PathLike[str],
    *,
    required_bytes: int | None = None,
    expected_beacons: Iterable[Beacon] = (),
    keep: Callable[[Any], bool] | None = None,
    dissect: bool = True,
) -> tuple[CaptureReport, list[Any]]:
    scan = pcap.PcapScan(path)
    contents = scan.contents
    decode = _decoder(contents.link_type) if dissect else None
    decode_errors: list[str] = []
    ethernet = contents.link_type == _LINKTYPE_ETHERNET

    packets: list[Any] = []
    sightings: list[BeaconSighting] = []
    beacons_over = beacons_stray = refused = refused_unread = undecodable = 0
    refused_other_mac = 0
    other_mac = getattr(keep, "other_mac", None)
    early = getattr(keep, "nse_frames", False)  # it reads frames: no need to dissect first
    first = last = None
    observed = stored_bytes = observed_bytes = truncated = short = 0
    with scan:
        for position, record in enumerate(scan):
            observed += 1
            observed_bytes += len(record.data)
            truncated += record.truncated
            short += record.truncated and len(record.data) < (required_bytes or 0)
            first = record.timestamp if first is None else first
            last = record.timestamp
            frame = beacon_format.decode(record.data) if ethernet else None
            if frame is not None:
                outcome = record_sighting(sightings, frame, record.timestamp, position)
                beacons_over += outcome == "over"
                beacons_stray += outcome == "stray"
                continue
            packet: Any = Frame(
                record.data, time=record.timestamp, index=position, link_type=contents.link_type
            )
            if early and keep is not None and not keep(packet):
                refused += 1
                refused_other_mac += other_mac is not None and other_mac(packet)
                refused_unread += classify(packet).unparsed
                continue
            if not dissect:
                pass
            elif decode is None:
                continue
            else:
                try:
                    packet = decode(record.data)
                except Exception as exc:
                    undecodable += 1
                    if undecodable <= _DECODE_ERRORS:
                        decode_errors.append(
                            f"{contents.path}: record {record.index} cannot be decoded ({exc!r})"
                        )
                    continue
                packet.time = record.timestamp
                packet.nse_index = position
            if not early and keep is not None and not keep(packet):
                refused += 1
                refused_unread += classify(record.data, link_type=contents.link_type).unparsed
                if dissect and refused % _COLLECT_EVERY == 0:
                    # A Scapy packet is a cycle, and Python 3.14 may collect them late.
                    del packet
                    gc.collect(0)
                continue
            packets.append(packet)
            stored_bytes += len(record.data)

    # The structural error is known only once the scan has ended.
    errors = [contents.error] if contents.error else []
    if dissect and contents.link_type is not None and decode is None:
        errors.append(f"{contents.path}: link type {contents.link_type} cannot be decoded")
    errors += decode_errors
    if undecodable > _DECODE_ERRORS:
        errors.append(
            f"{contents.path}: {undecodable - _DECODE_ERRORS} more record(s) cannot be decoded"
        )
    if beacons_over:
        errors.append(
            f"{contents.path}: {beacons_over} beacon frame(s) past {MAX_SIGHTINGS} not recorded"
        )
    expected_beacons = list(expected_beacons)
    seen, unexpected = expected_sightings(sightings, expected_beacons)
    readable = contents.link_type is not None
    if first is None or last is None:
        first = last = _mtime(contents.path)
    report = CaptureReport(
        source="pcap_file",
        iface=contents.path,
        netns=None,
        requested_filter=None,
        effective_filter="",
        default_filter_replaced=False,
        backend="pcap-file",
        backend_version="2.4",
        output_mode="file",
        limits=CaptureLimits(),
        termination="stopped",
        errors=errors,
        start_requested_at=first,
        started_at=first if readable else None,
        stop_requested_at=last,
        stopped_at=last,
        packets_observed=observed,
        bytes_observed=observed_bytes,
        packets_stored=len(packets),
        bytes_stored=stored_bytes,
        packets_written=observed,
        bytes_written=observed_bytes,
        artifacts=[contents.path],
        artifact_complete=not errors,
        kernel_packets=None,
        kernel_drops=None,
        stats_unavailable_reason=_NO_COUNTERS,
        link_type=contents.link_type,
        snaplen=contents.snaplen or None,
        required_bytes=required_bytes,
        packets_truncated=truncated,
        packets_short=short,
        beacons_expected=expected_beacons,
        beacons_seen=seen,
        keep_filter=str(getattr(keep, "nse_name", "caller")) if refused else None,
        keep_refused_unread=refused_unread,
        keep_refused_other_mac=refused_other_mac,
        beacons_unexpected=unexpected + beacons_over + beacons_stray,
    )
    return report, packets
