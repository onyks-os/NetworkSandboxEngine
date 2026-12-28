# How-To: Observing Outside the Sandbox (VMs, ssh, External Captures)

Some phases happen on a machine NSE does not run on. A reload, a reboot, a
suspend or a teardown inside a VM is one example. The stream then runs in the
guest, started over ssh. The capture is a pcap file the hypervisor wrote, for
instance with QEMU's `filter-dump`. NSE can still say what happened to each
attempt, and whether the instruments can vouch for it. That takes three
pieces, all opt-in:

1. a [stream](streams.md) whose agent runs anywhere, with a log that says which
   boot and which clocks it is on;
2. a report for a pcap file NSE did not capture;
3. [beacons](beacons.md) that carry the sender's clocks, and a map from those
   clocks to the capture's clock.

---

## A worked example: a phase inside a VM

```python
import shlex
import subprocess

from nse import CaptureReport, ClockMap, StimulusStream, StreamLog, beacons, correlate, stimuli

GUEST = ["ssh", "guest", "--"]

def beacon(label: str):
    argv, token = beacons.agent_command("eth0", label)
    out = subprocess.run([*GUEST, "sudo", *map(shlex.quote, argv)], capture_output=True, check=True)
    return beacons.agent_report(out.stdout, token=token)  # no other beacon will do

stream = StimulusStream(stimuli.udp("10.0.2.2", 9999), period=0.02)
argv, stream_id = stream.command()

start = beacon("start")
running = subprocess.Popen([*GUEST, *map(shlex.quote, argv)], stdout=subprocess.PIPE)
# ... the phase under test: reload, suspend, teardown ...
phase_started, phase_done = ...   # when the phase began and ended, on the capture's clock
running.terminate()
output, _ = running.communicate()
end = beacon("end")

log = StreamLog.parse(output, stream_id, final=True, stream=stream)
report, packets = CaptureReport.from_pcap(
    "guest.pcap", required_bytes=128, expected_beacons=[start, end]
)
clock = ClockMap.from_beacons(report.beacons_seen)

joined = correlate(log, packets, capture=report, clock=clock)
assert joined.conclusive, joined.describe()
during = joined.between(phase_started, phase_done)
assert during.conclusive, during.describe()
assert not during.with_status("on_wire", "received")
```

Arguments sent over ssh go through the remote shell, so quote each one. The
agent's source is a single argument.

---

## 1. A stream that runs anywhere

`StimulusStream.command(python="python3")` returns `(argv, stream_id)`: the
command line of the stream's agent, and the ID its probes carry. The agent is
standard-library Python run with `-I -S`, so the guest needs only a Python 3
interpreter. It prints the log to standard output, and it stops on SIGTERM or
by itself with `count` or `duration`.

`StreamLog.parse(output, stream_id, *, final, stream)` reads that output.
*stream* is the `StimulusStream` that gave the command. Pass `final=True` once
no more output will come.

The log records the clocks it was written on:

- `StreamLog.boot_id`: `/proc/sys/kernel/random/boot_id` when the stream
  started. It changes on every reboot.
- `StreamAttempt.started_monotonic` and `StreamAttempt.started_boottime`:
  `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` when each attempt started.
  `CLOCK_MONOTONIC` stops while the machine is suspended, and
  `CLOCK_BOOTTIME` does not.

A log is never `complete` when:

- **it spans boots.** A log that holds more than one run of the stream, as a
  file appended to across a reboot does, says how many boots it saw;
- **it ends early.** A log that ends without the stream's end event, because
  the stream was killed or its machine shut down or rebooted, says so. So does
  a log whose last line was cut.

### A stream its machine ended

A guest that powers off or reboots never lets its stream report its end. Say
so when you parse the log, with what you saw of the machine after the stream
died:

```python
log = StreamLog.parse(output, stream_id, final=True, stream=stream,
                      boot_id_after=guest_boot_id())   # the guest rebooted
log = StreamLog.parse(output, stream_id, final=True, stream=stream,
                      machine_gone=True)               # the guest is off
```

The log is then judged up to its last logged attempt, and `log.cut` says why
it ends there. It can be `complete`, and `correlate()` can be conclusive over
it. Its window ends at the last logged attempt: `between()` past it reports a
gap.

A cut excuses only what a machine going down explains:

- **attempts in flight.** An attempt missing from the log is excused only if
  it may still have been running when the machine went down. Attempts start
  in sequence order, so it started no later than the next logged one, and that
  one must have started within an attempt's longest duration (its timeouts
  plus a margin) of the last logged attempt. Any older hole is a lost line,
  and stays a problem. The cut names the excused attempts.
- **a last line cut off** while the machine went down.

A boot ID that did not change means the machine did not end the stream: it was
killed, and the log stays incomplete. So does a log without a `boot_id`,
since a reboot cannot be told from a killed stream. Everything else (more than
one run, repeated or unreadable lines) stays a problem as before.

**The attempts it never logged are still reported.** An attempt in flight at
the cut, or any attempt whose line was lost, may have sent a packet. If the
capture or the receiver has its probe ID, `correlate()` gives it a fate of its
own, `on_wire` or `received`, with no `attempt`: see `Correlation.orphans`.
On the capture's clock it sits at its packet's own time.

**A suspend is a gap.** Between two attempts, the elapsed time is measured on
`CLOCK_BOOTTIME`. A suspend therefore shows up as a `Gap`, with the time
spent suspended in `Gap.suspended`, even though `CLOCK_MONOTONIC` shows almost
nothing.

---

## 2. A pcap file NSE did not capture

```python
report, packets = CaptureReport.from_pcap(
    path, *, required_bytes=None, expected_beacons=(), keep=None
)
```

`from_pcap` returns the report and the decoded packets, decoded according to
the file's link type. Beacon frames go to `report.beacons_seen` (only those
of `expected_beacons`, when given) and never into the packets.

**Memory stays bounded with `keep`.** The file is read one record at a time.
`keep`, given each decoded packet (with its `time`), says which ones to
return, so a capture of a whole VM run costs the memory of the packets kept,
not of the file:

```python
report, packets = CaptureReport.from_pcap(
    path, expected_beacons=[start, end],
    keep=stream.keep_filter(),  # every frame that may be one of the stream's attempts
)
```

`StimulusStream.keep_filter()` keeps the frames of the stimulus's transport on
their way to its destination, and any frame that cannot be read. With
`nat=True` it keeps them wherever they go: pass the same `nat` to
`correlate()`. Do not filter by the probe ID's text. A DNS or STUN probe
carries its ID in another form and a bare SYN carries none, so such a filter
drops the very packets it is meant to keep.

One reading serves several streams. `correlate()` accepts the result for each of
them:

```python
from nse import streams

report, packets = CaptureReport.from_pcap(
    path, expected_beacons=[start, end], keep=streams.keep_filter([dns, udp, tcp])
)
```

`source_mac=start.mac` keeps only the frames that one machine sent, and those
whose address cannot be read. Use it when others send to the same destination.
It narrows what an absence says: a leak sent from another address is refused.
Such frames are counted in `report.keep_refused_other_mac`, and the result of
`correlate()` names the address (`source_mac`) and the count.

A `keep` of your own is recorded in `report.keep_filter` as `"caller"` once it
refuses a frame, and `correlate()` then makes no claim that rests on an
absence: it cannot tell whether an attempt was among what was refused. To
narrow further, read with `keep_filter()` and select from the list it returns.
What NSE's own filter refuses is never dissected by Scapy, so it is also the
faster one.

The report is still computed over every record: its counts, times, beacons
and errors, including a record that cannot be decoded. Only `packets_stored`
and `bytes_stored` count the packets returned.

**Damage is refused.** The file is checked record by record. It is refused if
the file header is empty or cut, the magic is not a classic pcap's (pcapng
included) or the version is not 2.4. It is also refused if a record header or
frame is cut short, or a record claims more bytes than the packet had
(`incl > orig`) or than the snap length allows (`incl > snaplen`). The records
before the damage are still returned, and the damage is listed in
`report.errors`. Such a report is not healthy, so an absence it shows never
counts.

**What it fills in:**

- `source="pcap_file"`, `link_type`, `snaplen` and `required_bytes`;
- `packets_truncated`: records that hold fewer bytes than the packet had;
- `snaplen_sufficient`, and `beacons_expected`, `beacons_seen` and
  `beacons_missing`.

`kernel_drops` and `kernel_packets` are `None`, because the capturing side's
counters are unknown.

**When the window is complete.** For a live capture, `window_complete` rests
on the kernel's drop counters. A pcap file has none, so its beacons stand in
for them, and `completeness_basis` is `"beacons"`. `window_complete` is `True` only when all of these hold:

- the file is intact;
- the snap length covers `required_bytes`, when it is given;
- at least one beacon was expected, and every expected beacon is in the file.

It is `False` when one of them fails. Without expected beacons it is `None`:
nothing shows that the file covers the window. `correlate()` accepts an
absence on the wire only when `window_complete` is `True`.

**When the machine changes network.** A capture run by `nse.vm` follows its NIC
across `swap_network()`: it records the new link from the guest's first frame,
and `stop_capture()` returns one report over both links. For a long run,
`start_capture(maxlen=128)` keeps only the first 128 bytes of each frame. Then
tell `stop_capture(required_bytes=...)` how many your check reads: without it,
`window_complete` is `None` as soon as one frame was cut.

**When the machine has several NICs.** Each has a capture of its own.
`start_captures()` starts all of them before the first beacon, `mark_all()`
sends one beacon on each, so a phase has bounds in every capture, and
`stop_captures()` returns the results by NIC:

```python
machine.start_captures()
begin = machine.mark_all("rules loaded")
...
for nic, (report, packets) in machine.stop_captures().items():
    assert report.window_complete, f"nic{nic}: {report.errors}"
    assert not report.uncaptured
    after = report.between(packets, begin[nic], report.beacons_expected[-1])
```

`report.uncaptured` names the NICs of the machine that no capture covered for
the whole of this window. `start_capture(nic)` and `stop_capture(nic)` work on
one, and captures started or stopped apart name each other there. While several
run, `mark()` and `stop_capture()` need the NIC. A swap touches only its own
NIC's capture.

**When a NIC comes or goes.** `plug(backend)` adds one to the running guest and
returns its index; `unplug(nic)` removes it. With `capture=True` the capture
starts before the guest sees the NIC, so its first frames are recorded:

```python
tap = machine.plug("user,net=10.0.8.0/24", capture=True)
name = machine.guest_interface(tap)  # what the guest calls it
machine.succeed(f"ip link set {name} up")
machine.mark("plugged", tap)
```

Many guests leave a new interface down until something configures it, and a
beacon needs it up: `plug()` sends none, so mark the capture yourself. A NIC
plugged without a capture is in `uncaptured` of the others. Stop a NIC's capture
before you unplug it: a window needs its closing beacon.

**When the machine powers off.** It cannot send a closing beacon. For a guest
run by `nse.vm`, `power_off()` ends the window at QEMU's `SHUTDOWN` event, and
the guest sends heartbeats until it dies:

```python
machine.start_capture()
report, packets = machine.power_off(heartbeat=0.2, max_gap=1.0)
assert report.window_complete, report.terminal
print(f"blind for the last {report.terminal.blind_interval:.3f} s")
```

`window_complete` is `None`, with the reasons in `report.terminal.problems`,
when a heartbeat is missing, a gap exceeds `max_gap` (the last gap runs up to
the event), or a frame follows the event. Even a complete window claims only
"nothing left, apart from at most `blind_interval` seconds before power-off".
With several captures, `power_off_captures()` ends them all and returns the
results by NIC.

At the end of a shutdown systemd sends SIGTERM to every process left and waits
for them before it goes on. NSE asks it to spare the heartbeats
(`SurviveFinalKillSignal=yes`, systemd 255 and later), and
`report.terminal.survive_final_kill` says whether it could. On an older guest
the heartbeats die at that SIGTERM. If something is slow to end, such as a
stream with a TCP attempt in flight, the default `max_gap` of 1 s can then be
exceeded on a healthy guest: raise it, and accept the longer blind interval.

**When the machine reboots.** `reboot_capture()` takes the same arguments and gives
the same kind of report, and the machine starts again. QEMU pauses the guest at the
moment it asks for the reset, at the end of its shutdown. That ends the window, and
only then is the machine reset:

```python
machine.start_capture()
report, packets = machine.reboot_capture()
assert report.window_complete, report.terminal
machine.wait_for_agent()      # it returned before the guest was up
machine.start_capture()       # another window, for the new boot
```

What the guest sends between the reset and the next `start_capture()` is in neither
window. A stream does not outlive the reboot: parse its log with `machine_gone=True`,
or with the new boot ID as `boot_id_after`. With several captures use
`reboot_captures()`.

**A stream that runs until the machine is off.** Give it the same setting as the
heartbeats. With the heartbeats alone, the window looks covered while nothing
is tried any more. Its log must leave the guest as it is written, and not go to
the guest's disk, which is being unmounted: use a virtio serial port that QEMU
writes to a file of the host.

```python
machine = vm.Machine(
    "client", image, workdir, digest=digest, user_data=user_data,
    qemu_args=["-chardev", f"file,id=stream,path={log_path}",
               "-device", "virtserialport,chardev=stream,name=nse.stream"],
)
machine.start()
machine.copy_from_host(write_agents(directory)["stimulus"], "/opt/nse/stimulus-agent.py")
stream = StimulusStream(stimuli.udp("192.0.2.1", 9999), period=0.2)
plan, stream_id = stream.agent_plan()

machine.start_capture()
machine.succeed(
    "systemd-run --uid=nobody -p DefaultDependencies=no -p SurviveFinalKillSignal=yes "
    "-p StandardOutput=file:/dev/virtio-ports/nse.stream "
    f"python3 -I -S /opt/nse/stimulus-agent.py {shlex.quote(plan)}"
)
report, packets = machine.power_off()

log = StreamLog.parse(log_path.read_bytes(), stream_id, final=True, stream=stream,
                      machine_gone=True)
joined = correlate(log, packets, capture=report, clock=ClockMap.from_report(report))
assert joined.conclusive, joined.describe()
assert not joined.with_status("on_wire", "received")
assert report.terminal.at - joined.window_end < 1.0   # your own limit
```

`ClockMap.from_report()` also uses the heartbeats, and reaches to the power-off
when `terminal.problems` is empty. **What started after the last heartbeat, or
may have, is `unknown` unless the capture has it.** Such attempts are in
`joined.blind`. They cover no time, so `window_end` is before them, and they do
not make the rest inconclusive. One that was seen is `on_wire`: a leak. One that
the guest refused stays `refused`. `report.terminal.began_at` is when the
shutdown began; a control without the protection needs attempts on the wire after
it, to show that this phase could see a leak.

**A TCP attempt in flight at the end may be missing from the log.** It is logged
when it ends, and the machine may be off first. This happens where connections are
dropped and wait for their timeout. A SYN carries no probe ID, so a missing attempt
is judged by the SYNs to the stream's destination that the log does not explain. If
a complete capture has none, it did not leave, and the result can be conclusive. It
is inconclusive when:

- a SYN comes from a source port that no logged attempt had;
- a port opened more connections than the log has attempts from it;
- an attempt is missing before the last logged one, and the log has a source port
  twice;
- a frame could not be read, or the capture is not complete.

A missing attempt covers no time, so several in a row can be a gap. Set
`max_gap_periods` to cover the attempts' timeout (1 s by default for
`tcp_connect()`), one period, and the uncertainty of `capture_time` at both ends:
about 2 s in all, or 10 periods of 0.2 s. A shorter timeout needs less.

If the attempt may have started after the last heartbeat, it is `unknown` and in
`joined.blind`. With a NAT that rewrites the destination, pass `nat=True`: a SYN to
any destination then counts. UDP attempts are logged as they are sent, and carry
their ID.

**A guest with SELinux enforcing.** `nse.vm` sends its commands through the QEMU
guest agent. On Fedora the policy confines the agent, and every command with it,
in the domain `virt_qemu_ga_t`. Commands do run as root there, but no beacon can
be sent, so no capture can start. Creating files under `/usr/local`,
`systemd-run` and changing user are refused too. The error then names the domain,
and `machine.agent_context()` returns the whole context. `vm.UNCONFINED_AGENT`
is the cloud-config that lifts it, for the agent only:

```python
machine = vm.Machine(
    "client", image, workdir, digest=digest,
    user_data="#cloud-config\n" + vm.UNCONFINED_AGENT + "packages: [nftables]\n",
)
machine.start()
machine.wait_until_succeeds("cloud-init status --wait")
```

SELinux stays enforcing, and commands run as they do from an administrator's
login. The recipe acts at the first boot only, where it restarts the agent. A
command that is running then loses its reply: `execute()` and `succeed()` raise,
because it may have run. `wait_until_succeeds()` tries again. If your
configuration has a `bootcmd` of its own, add the recipe's entry to it: YAML
keeps only one. `cloud-init status --wait` exits 2, not 0, after an error that
cloud-init recovered from, so the example would then wait until its timeout: run
`cloud-init status --long` to read the error. Do not make SELinux permissive instead: the result would not
describe the system people use.

**Which packets lie between two beacons.** Every packet `from_pcap` or a live
capture returns carries `nse_index`, its frame's place in the capture (from
0), the same count as a sighting's `index`.
`report.between(packets, start, end)` returns the packets read after beacon
*start* and before beacon *end*, given as beacons or tokens:

```python
phase = report.between(packets, opening, closing)
if phase is None:
    ...  # a beacon was not seen, was seen twice, or closing came first
```

The order is the capture's, not the timestamps': a packet stamped with the
same microsecond as a beacon is placed by where it was read. `between()`
returns `None`, never `[]`, when a landmark is missing, so a missing beacon is
never mistaken for an empty phase. It says where a packet that was read lies;
whether any were missed is what `window_complete` says. A packet without
`nse_index` (built by hand, or copied) is a `ValueError`.

**Only one machine's frames.** A beacon's `mac` (from `agent_report()`, or
NSE's own `beacons.send()`) is the address it was sent from, and each
sighting's `mac` is the source address of the frame as read. To keep only the
frames that machine sent:

```python
from scapy.layers.l2 import Ether

report, packets = CaptureReport.from_pcap(
    path, expected_beacons=[start, end],
    keep=lambda p: Ether in p and p[Ether].src == start.mac,
)
```

A report from an agent older than NSE 2.8.0 has no `mac`; it is `None`.

---

## 3. Clocked beacons and the clock map

A version 2 beacon carries the sender's `boot_id`, and its `CLOCK_MONOTONIC`
and `CLOCK_BOOTTIME` read just before the frame was sent. The values read just
after cannot be in the frame they time, so a *follow-up* frame with the same
token carries them. The capture records the pair as one sighting, whose
`clock` (a `SenderClock`) is `bracketed` once the follow-up is seen.

`beacons.agent_command(iface, label, python="python3")` returns
`(argv, token)`. It is the command line of a standard-library agent that sends
the beacon and its follow-up on *iface* and prints what it sent. It needs root,
or `CAP_NET_RAW`. `beacons.agent_report(output, token=token)` turns that output
into the `Beacon` to pass as `expected_beacons`, and refuses a report of any
other beacon. Without `token`, the machine under test chooses which beacon the
capture is judged by.

A beacon whose token was seen more than once is not used by the clock map, and
`clock.problems` says so: anything on the link can send a copy with other
clocks, and which one is real cannot be told.

### Agents as files

Where a command line cannot carry an agent's source (a `systemd-run` unit, an
image built ahead of time), write the agents to files and copy them over:

```python
from nse.agents import write_agents

paths = write_agents(directory)  # {"stimulus": .../stimulus-agent.py, "beacon": .../beacon-agent.py}
```

Each runs with its plan as its one argument, `python3 -I -S FILE PLAN`.
`StimulusStream.agent_plan()` returns `(plan, stream_id)` for a new stream,
and `beacons.agent_plan(iface, label)` returns `(plan, token)`; `command()`
and `agent_command()` are built on them. A stream's plan is NSE's own and may
change between versions: take it from `agent_plan()` each time, and run the
agent file of the same NSE version.

The beacon agent's plan is a stable contract, for senders without NSE:

| Key | Value |
| --- | --- |
| `iface` | the interface to send on (required) |
| `label` | at most 64 bytes of UTF-8 (required) |
| `token` | 32 hex digits (optional: the agent draws one when it is absent) |

Any other key is an error: the agent prints `{"event": "error", ...}` and
exits 1. Its report names the token it used, so only `iface` and `label` need
to be known:

```sh
systemd-run --wait --pipe --unit=nse-beacon \
    python3 -I -S /usr/local/lib/nse/beacon-agent.py '{"iface": "eth0", "label": "phase-1"}'
```

Hand the line it prints to `beacons.agent_report()`. Give a `token` where you
can, and pass it there too: without it, the machine under test chooses the
beacon.

`ClockMap.from_beacons(report.beacons_seen)` works one boot at a time. Each
bracketed beacon gives the offset from the sender's `CLOCK_BOOTTIME` to the
capture's clock, to within its before/after bracket. The boot's offset is the
middle of the range the beacons give. Its uncertainty is the widest bracket
plus the spread between the beacons' offsets.

The map never guesses:

- **Only for its own boot.** A reboot starts the clocks again, so beacons of
  one boot never map another.
- **Only between its beacons.** A time before the first or after the last
  beacon of its boot is not extrapolated. With a single beacon, the map covers
  only that beacon's instant. The one exception is a power-off that closes the
  window: `ClockMap.from_report()` then reaches from the last heartbeat to it,
  with twice the uncertainty.
- **Not mappable is `None`.** `clock.to_capture(boot_id, boottime)` returns a
  `MappedTime` (time and uncertainty), or `None`, never an estimate.
- **Unusable beacons are listed.** Beacons without a clock, without a
  follow-up, or with a clock that ran backwards are in `clock.problems`.

`CLOCK_BOOTTIME` is used because the host's clock keeps running while the
guest is suspended, and so does `CLOCK_BOOTTIME`.

### Correlating on the capture's clock

`correlate(..., clock=clock_map)` puts each attempt on the capture's clock,
with `Fate.capture_time` and `Fate.capture_uncertainty`. The correlation's
`clock` is then `"capture"`, and its window and gaps are in capture time.

`between(start, end)` takes capture times, such as the host's record of when a
phase began and ended. An attempt is inside only if its whole uncertainty is.
**An attempt whose uncertainty crosses `start` or `end` cannot be placed on
either side, and makes the slice inconclusive.** Gaps are computed with every
attempt's uncertainty added, so an uncertainty never hides a gap.

**A packet captured before the beacon that precedes an attempt is not matched
to it by its source port.** The attempt started after that beacon was sent, so
an earlier packet from the same port is another probe's.
`ClockMap.not_before(boot_id, boottime)` gives that capture time. A packet that
carries the attempt's own probe ID is the attempt's all the same: it was on the
wire, and `correlate()` reports a contradiction, since the log's times or the
clock map must be wrong.

The window is inconclusive when:

- the stream's log has no `boot_id`;
- the map has no mapping for that boot;
- any attempt falls outside the beacons of its boot.

---

## The broken instruments, and what they give

NSE's own tests check that each of these comes out inconclusive, never clean:

| Broken instrument | What says so |
| --- | --- |
| A pcap file cut short | `report.errors`, `window_complete is False`, `correlate()` not conclusive |
| The closing beacon missing from the file | `beacons_missing`, `window_complete is False` |
| A reboot in the middle of the stream | `log.complete is False`; `problems` names the boots |
| A cut claimed while the guest kept its boot ID | `log.complete is False`; `problems` says the machine did not end the stream |
| A line lost long before the cut | `log.complete is False`: only attempts that may have been in flight are excused |
| A complete log, and a packet of an attempt it lacks | a contradiction in `correlate()` |
| A suspend: `CLOCK_MONOTONIC` stopped, `CLOCK_BOOTTIME` ran on | a `Gap` with `suspended` set |
| A clock map from a single beacon | no attempt can be placed; the window is inconclusive |
| An attempt whose uncertainty crosses a phase edge | `between()` is inconclusive and names the attempt |
