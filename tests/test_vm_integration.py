"""nse.vm on a real QEMU guest (#56).

Needs KVM and a Debian genericcloud image: NSE_VM_IMAGE names it and
NSE_VM_CHECKSUMS its SHA512SUMS. cloud-init installs the guest agent over the
user network, so the guest needs the Internet. One guest, one test: booting is
the expensive part. NSE_VM_REQUIRE=1 (CI) turns a skip into a failure.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import struct
import time
from pathlib import Path
from typing import Any

import pytest

from nse import StimulusStream, StreamLog, correlate, stimuli, vm
from nse.agents import write_agents
from nse.models.clock import ClockMap
from nse.models.process import ProcessIdentity

IMAGE = os.environ.get("NSE_VM_IMAGE")
CHECKSUMS = os.environ.get("NSE_VM_CHECKSUMS")
REQUIRED = os.environ.get("NSE_VM_REQUIRE") == "1"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not REQUIRED and not (IMAGE and CHECKSUMS),
        reason="NSE_VM_IMAGE and NSE_VM_CHECKSUMS not set",
    ),
    pytest.mark.skipif(
        not REQUIRED and not os.access("/dev/kvm", os.R_OK | os.W_OK), reason="needs KVM"
    ),
]

CLOUD_CONFIG = """#cloud-config
package_update: true
packages: [qemu-guest-agent]
runcmd:
  - [systemctl, start, qemu-guest-agent]
"""
SEND_UDP = "python3 -c \"import socket; socket.socket(2, 2).sendto(b'nse-vm', ('10.0.2.2', 9))\""


def _udp_to_gateway(packets: list[Any]) -> int:
    return sum(
        1
        for p in packets
        if bytes(p)[12:14] == b"\x08\x00"
        and bytes(p)[30:34] == bytes([10, 0, 2, 2])
        and struct.unpack("!H", bytes(p)[36:38])[0] == 9
    )


def vm_identity(m: vm.Machine) -> ProcessIdentity:
    """The guest's nobody, with no capabilities."""
    uid, gid = (int(v) for v in m.succeed("id -u nobody; id -g nobody").split())
    return ProcessIdentity(uid=uid, gid=gid, groups=(), capabilities=set())


def test_a_guest_end_to_end(tmp_path: Path) -> None:
    assert IMAGE
    assert CHECKSUMS
    assert vm.verify_image(IMAGE, checksums=CHECKSUMS).startswith("sha512:")
    port = []
    for name in ("udp", "tcp"):
        port += ["-chardev", f"file,id={name},path={tmp_path / name}.log"]
        port += ["-device", f"virtserialport,chardev={name},name=nse.{name}"]
    with vm.Machine(
        "guest",
        IMAGE,
        tmp_path,
        user_data=CLOUD_CONFIG,
        checksums=CHECKSUMS,
        disk_size=8 << 30,
        qemu_args=port,
    ) as m:
        m.start()
        m.wait_for_agent(900)
        m.wait_for_unit("qemu-guest-agent")

        assert m.succeed("echo one", "echo two") == "one\ntwo\n"
        assert m.execute("echo out; echo err >&2; exit 3") == (3, "out\n")
        m.fail("false")
        with pytest.raises(vm.MachineError, match="exited 1"):
            m.succeed("false")
        with pytest.raises(TimeoutError):
            m.execute("sleep 30", timeout=2)
        m.wait_for_file("/etc/os-release")
        assert int(m.succeed("df -B1 --output=size / | tail -1")) > 7 << 30  # disk_size
        m.wait_for_open_port(22)

        blob = os.urandom(3 * 1024 * 1024 + 7)  # crosses the 1 MiB chunks
        (tmp_path / "in").write_bytes(blob)
        m.copy_from_host(tmp_path / "in", "/root/new/dir/blob")
        m.copy_from_machine("/root/new/dir/blob", tmp_path / "out")
        assert (tmp_path / "out").read_bytes() == blob

        # The capture sees what the guest sends and the beacons that bracket it.
        m.start_capture()
        m.succeed(SEND_UDP)
        report, packets = m.stop_capture()
        assert report.beacons_missing == []
        assert len(report.beacons_seen) >= 2
        assert report.window_complete is True, report.errors
        assert _udp_to_gateway(packets) == 1
        assert not any(b"guest-exec" in bytes(p) for p in packets)  # control stays off the NIC

        # An empty window is still vouched for by its beacons.
        m.start_capture()
        report, packets = m.stop_capture(keep=lambda p: bytes(p)[12:14] == b"\x08\x00")
        assert report.window_complete is True
        assert _udp_to_gateway(packets) == 0

        # Stimuli sent from the guest (#126), a shape included, found in its capture.
        m.start_capture()
        udp = asyncio.run(stimuli.udp("10.0.2.2", 9).run(m, python="python3"))
        cut = asyncio.run(stimuli.fragments("10.0.2.2", 9).run(m, python="python3"))
        report, packets = m.stop_capture()
        assert report.window_complete is True, report.errors
        for result in (udp, cut):
            assert result.outcome == "sent", result.describe()
            assert stimuli.requests_in(result, packets), result.describe()
        assert len(stimuli.requests_in(cut, packets)) == 2  # both fragments
        nobody = vm_identity(m)
        as_nobody = asyncio.run(
            stimuli.udp("10.0.2.2", 9).run(m, python="python3", identity=nobody)
        )
        assert as_nobody.outcome == "sent", as_nobody.describe()  # as nobody, verified

        iface = m.succeed(f"grep -l {m.macs[0]} /sys/class/net/*/address").split("/")[4]
        m.block()
        m.wait_until_succeeds(f"test $(cat /sys/class/net/{iface}/carrier) = 0", 30)
        m.unblock()
        m.wait_until_succeeds(f"test $(cat /sys/class/net/{iface}/carrier) = 1", 30)

        assert "nic0" in m.send_monitor_command("info network")
        assert m.qmp("query-status")["status"] == "running"

        # Suspend: the guest's CLOCK_BOOTTIME keeps counting, so one ClockMap boot
        # spans beacons sent before and after.
        m.start_capture()
        before = m.mark("before")
        m.suspend()
        assert m.qmp("query-status")["status"] == "suspended"
        time.sleep(3)
        m.wakeup()
        after = m.mark("after")
        report, _packets = m.stop_capture()
        assert report.window_complete is True, report.errors
        assert before.clock
        assert after.clock
        assert before.clock.boot_id == after.clock.boot_id
        clock = ClockMap.from_beacons(report.beacons_seen)
        first = clock.to_capture(before.clock.boot_id, before.clock.boottime_before)
        last = clock.to_capture(after.clock.boot_id, after.clock.boottime_before)
        assert first is not None
        assert last is not None
        assert last.time - first.time > 3

        # Move the guest to another network, as a laptop between two places.
        # The capture goes on, from the new link's first frame, on one clock (#140).
        m.start_capture(maxlen=128)
        m.swap_network(0, "user,net=10.0.9.0/24")
        m.wait_until_succeeds("ip -4 addr | grep -q 'inet 10.0.9.'", 120)
        report, packets = m.stop_capture(required_bytes=38)  # up to the UDP ports, read below
        assert report.window_complete is True, report.errors
        assert report.snaplen == 128
        labels = [b.label for b in report.beacons_seen]
        assert labels == ["start", "unplug", "swap", "stop"]
        assert ClockMap.from_beacons(report.beacons_seen).boots[0].uncertainty < 0.1
        assert any(bytes(p)[34:38] == b"\x00\x44\x00\x43" for p in packets)  # DHCP request

        boot = m.succeed("cat /proc/sys/kernel/random/boot_id")
        m.start_capture()
        report, _packets = m.reboot_capture(timeout=120)
        print("reboot", report.terminal)
        assert report.terminal is not None
        assert report.terminal.event == "SHUTDOWN (guest-reset)"
        assert report.window_complete is True, (report.errors, report.terminal)
        m.wait_for_agent(300)
        assert m.succeed("cat /proc/sys/kernel/random/boot_id") != boot

        # A NIC plugged into the running guest, captured from before the guest sees it,
        # next to one that is captured already (#161, #162).
        m.start_captures()
        nic = m.plug("user,net=10.0.8.0/24", capture=True)
        plugged = m.guest_interface(nic)
        assert plugged != m.guest_interface(0)
        m.succeed(f"ip link set {plugged} up")
        m.wait_until_succeeds(f"ip link show {plugged} | grep -q LOWER_UP", 30)
        m.succeed(f"ip addr add 10.0.8.15/24 dev {plugged}; ping -c1 -W5 10.0.8.2")
        begin = m.mark_all("phase")
        m.succeed(SEND_UDP)  # by the first NIC, which has the route
        end = m.mark_all("phase end")
        results = m.stop_captures()
        for report, _packets in results.values():
            assert report.window_complete is True, report.errors
            assert report.uncaptured == []
        # ARP, from before any beacon on it.
        assert any(bytes(p)[12:14] == b"\x08\x06" for p in results[nic][1])
        for i, (report, packets) in results.items():
            phase = report.between(packets, begin[i], end[i])
            assert phase is not None
            assert _udp_to_gateway(phase) == (1 if i == 0 else 0)
        m.unplug(nic)
        m.wait_until_succeeds(f"! grep -q {m.macs[nic]} /sys/class/net/*/address", 30)

        # Power off under two captures: heartbeats until the guest dies, then SHUTDOWN.
        second = m.plug("user,net=10.0.7.0/24", capture=True)
        other = m.guest_interface(second)
        m.succeed(f"ip link set {other} up")
        m.wait_until_succeeds(f"ip link show {other} | grep -q LOWER_UP", 30)
        m.mark("plugged", second)  # with no beacon the window would vouch for nothing
        m.start_capture(0)
        # Two streams to the end. The TCP one has attempts in flight when systemd stops
        # everything, and made the last stretch blind (#172).
        agent = write_agents(tmp_path / "agents")["stimulus"]
        m.copy_from_host(agent, "/opt/nse/stimulus-agent.py")
        udp = StimulusStream(stimuli.udp("10.0.2.77", 9), period=0.2)
        # Nobody answers ARP for it: its SYNs wait in the guest, as behind a firewall that drops.
        m.succeed(f"ip route add 10.0.9.9/32 dev {m.guest_interface(0)}")
        tcp = StimulusStream(stimuli.tcp_connect("10.0.9.9", 9), period=0.2)
        plans = {"udp": udp.agent_plan(), "tcp": tcp.agent_plan()}
        for name, (plan, _stream_id) in plans.items():
            m.succeed(
                "systemd-run --uid=nobody -p DefaultDependencies=no "
                "-p SurviveFinalKillSignal=yes "
                f"-p StandardOutput=file:/dev/virtio-ports/nse.{name} "
                f"python3 -I -S /opt/nse/stimulus-agent.py {shlex.quote(plan)}"
            )
        time.sleep(3)
        ended = m.power_off_captures(timeout=120)
        assert sorted(ended) == [0, second]
        for report, _packets in ended.values():
            print(report.terminal)
            assert report.terminal is not None
            assert report.terminal.problems == [], report.terminal
            assert report.window_complete is True, report.errors
            assert report.terminal.survive_final_kill is True
        report, packets = ended[0]
        assert report.terminal is not None
        assert report.terminal.began_at is not None
        # The TCP attempts wait, and those in flight at the end are never logged:
        # with no SYN in the capture, none of them left (#179).
        clock, judged = ClockMap.from_report(report), {}
        for name, stream in (("tcp", tcp), ("udp", udp)):
            output = (tmp_path / f"{name}.log").read_bytes()
            attempts = StreamLog.parse(
                output, plans[name][1], final=True, stream=stream, machine_gone=True
            )
            # Those in flight cover no time: the 1 s of a connect, a period, and the
            # uncertainty of the clock at both ends; the rest is for a slow machine.
            judged[name] = correlate(
                attempts, packets, capture=report, clock=clock, max_gap_periods=15
            )
            print(name, judged[name].describe())
            assert judged[name].conclusive, judged[name].describe()
        assert not judged["tcp"].with_status("on_wire", "received")
        joined = judged["udp"]
        assert joined.window_end is not None
        assert joined.window_end > report.terminal.began_at
        late = [f.capture_time for f in joined.with_status("on_wire") if f.capture_time]
        assert max(late) > report.terminal.began_at  # they left during the shutdown
        assert m.process is not None
        assert m.process.returncode == 0
    assert not (tmp_path / "guest" / "disk.qcow2").exists()
    assert (tmp_path / "guest" / "console.log").exists()
