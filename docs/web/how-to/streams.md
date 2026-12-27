# How-To: Traffic Through a Window of Time (Streams)

A single probe says what happened at one instant. A rule reload, a service
restart or a teardown takes a window of time, and the question is what
happened to the traffic *throughout* it: did anything slip through while the
old rules were gone and the new ones not yet in place?

A `StimulusStream` sends the same [stimulus](stimuli.md) once per period from a
process inside the sandbox, numbering every attempt. `correlate()` joins the
stream's log with a capture and a [receiver](receivers.md)'s log and says, for
each sequence number, how far it got. It also says whether the stream covered
the whole window: a stream that paused says nothing about the pause.

---

## A worked example: a rule loaded mid-stream

The stream runs as UID 65534 toward a UDP echo receiver. Half-way through, a
rule that drops that user's traffic is loaded. Every attempt before the load
must be received, every attempt after it refused, and the window must be
conclusive on both sides.

```python
import asyncio
import time

from nse import NetnsController, PCAPAsserter, ProcessIdentity, RuleEngine, receivers, stimuli
from nse.streams import StimulusStream, correlate

DROP_NOBODY = """
table inet egress {
    chain out {
        type filter hook output priority 0; policy accept;
        meta skuid 65534 udp dport 9999 drop
    }
}
"""

async def test_the_drop_takes_effect_without_a_leak() -> None:
    controller = NetnsController()
    async with controller.create_namespace("nse_reload", isolated_host=True) as ns:
        async with await receivers.udp_echo("10.0.1.1", 9999).start(ns.host) as echo:
            capture = PCAPAsserter(iface=ns.ext_iface, netns=ns.ext_netns)
            await capture.start()
            await capture.mark("start")

            stream = StimulusStream(stimuli.udp("10.0.1.1", 9999), period=0.02)
            async with await stream.start(ns, identity=ProcessIdentity(uid=65534, gid=65534)) as running:
                await asyncio.sleep(0.3)
                load_started = time.monotonic()
                await asyncio.to_thread(RuleEngine().load, DROP_NOBODY, ns.name)
                load_done = time.monotonic()
                await asyncio.sleep(0.3)

            await capture.mark("end")
            packets = await capture.stop()
            report = await capture.stop_report()
            receipts = await echo.stop()

    joined = correlate(running.log(), packets, receipts, capture=report)
    assert joined.conclusive, joined.describe()

    before = joined.between(joined.window_start, load_started)
    after = joined.between(load_done, joined.window_end)
    assert set(before.counts()) == {"received"}, before.describe()
    assert set(after.counts()) == {"refused"}, after.describe()
```

Leaving the `async with` block stops the stream and waits for the attempts in
flight. The `start` and `end` [beacons](beacons.md) make the capture prove it
was reading across the whole window.

Attempts that start while the rule is being loaded can go either way. They are
in `joined` but in neither slice, which is why the slices are taken at
`load_started` and `load_done`.

---

## What became of each attempt

| Status | Meaning |
| --- | --- |
| `not_sent` | The attempt `could_not_run` (no packet can exist), or its record is missing from the log |
| `refused` | A socket call failed (`refused`, with its errno) and the capture did not see the packet |
| `sent_not_seen` | It left the socket, and the capture does not have it |
| `unknown` | It left the socket after the last heartbeat of a machine that powered off, and the capture does not have it: nothing says whether it left the machine |
| `on_wire` | The capture has it; the receiver does not (or there is no receiver) |
| `received` | The receiver logged it |

The strongest evidence wins: a packet the capture saw is `on_wire` whatever the
process reported. That holds even for an attempt missing from the log, such as
one sent just before its machine shut down: a request packet or a receipt
carrying its probe ID gives it a fate with `attempt=None`, listed in
`joined.orphans`. If the log was complete, that is a contradiction. With no
attempt logged at all, nothing says where the stream's packets went, so a
packet carrying its ID counts whichever way it travelled, and `problems` says
so. An orphan has no start time: `between()` keeps one that may have started
in the slice, and is then inconclusive. Each `Fate` also keeps the attempt's `StimulusResult` and the
two facts it rests on, `on_wire` and `received`. As in
[`observe()`](observing-a-stimulus.md), each is `True`, `False` (a complete
instrument did not see it) or `UNKNOWN` (it cannot say; it raises if read as
a bool). `fate.conclusive` is
`True` only when the status rests on facts the instruments can vouch for.

`joined.counts()`, `joined.with_status("on_wire", "received")` and
`joined.describe()` are there for assertions and their messages.

---

## When the window is inconclusive

`joined.conclusive` is `False`, and `joined.problems` or `joined.gaps` say why,
whenever an instrument cannot vouch for the window:

- **The stream paused.** No attempt that could run started for longer than
  `max_gap_periods` periods (default 3). The process was not scheduled, the
  machine stalled, or too many attempts were in flight. Each pause is a `Gap`
  with its start, end and the sequence numbers around it.
- **Attempts could not run.** An attempt that `could_not_run` produced no
  packet, so it covers no time. A stream of them is one long gap, and a stream
  with no attempt that could run tested nothing.
- **The stream's log is incomplete.** Sequence numbers are missing, a line was
  cut or unreadable, the output limit was hit, the stream did not report its
  end, or another process stopped it. A log read while the stream is still running is not final either. A
  stream its machine ended (rebooted, or powered off) can still be judged up
  to its last attempt: see
  [Observing Outside the Sandbox](observing-outside-the-sandbox.md#a-stream-its-machine-ended).
- **The capture cannot vouch for an absence.** There was no capture, no
  report, or the report is not healthy and complete, for instance with a
  missing beacon or kernel drops. The same holds when the packets given are
  only a part of it: a file capture's in-memory sample, a list narrowed by a
  `keep` other than the stream's own
  ([`keep_filter()`](observing-outside-the-sandbox.md#2-a-pcap-file-nse-did-not-capture)),
  or frames that cannot be read. Packets that *were* seen still count.
- **A missing attempt may be in the capture unseen.** A later fragment, or a
  frame cut before the place of the probe ID, may be its packet; the attempt may
  be in the capture on its way to another destination (pass `nat=True`); or it
  was sent before this machine's live capture started or after it was stopped.
- **Bare SYNs are missing from the log.** A `tcp_connect` probe carries no
  probe ID, so the capture cannot say whether an attempt the log lost left.
- **The receiver's log is incomplete.**
- **A SYN in the capture left from a port the log does not name**, and an
  attempt was not found: a source NAT may have rewritten its port.
- **The instruments contradict each other.** The receiver logged, or something
  answered, what the capture missed, or the capture saw what the process says it
  never sent. An answer from a proxy on the same machine counts, unless you
  [declare it](#a-stream-that-a-local-proxy-answers).

`between(start, end)` keeps these problems and adds gaps at the edges: a
slice the stream did not cover from end to end is not conclusive either.

### A stream that a local proxy answers

A transparent proxy completes the TCP handshake on the machine itself, and
nothing may appear on the outside link. That is the working case, and it looks
like a capture on the wrong link. Declare it:

```python
joined = correlate(log, packets, capture=report, answered_locally=True)
```

An answer the capture did not see is then no contradiction. A packet on the wire
still counts, the log and the capture must still be complete, and a receiver that
logged what the capture missed is still a contradiction. The declaration is for
TCP only, and `answered_locally` and `describe()` of the result carry it.

It turns off the one check that finds a capture on the wrong link, so give the
test two others:

- **Capture every way out.** A report from `nse.vm.Machine` names the NICs that
  were not captured (`report.uncaptured`), and with one of them the declared
  absences stay unknown. For other captures nothing can tell: check it yourself.
- **Plant a leak on every link you capture**, or send a control that the rules
  let through there, and require it to be seen. One on another link proves
  nothing about this one. `nse.seeded_faults` runs such
  leaks and counts what the test finds.

---

## The schedule

```python
StimulusStream(stimulus, period=0.02, count=None, duration=None, max_in_flight=256)
```

- **Timing.** Attempts are scheduled from the stream's start on a fixed grid.
  Each one runs in its own thread with its own socket, so an attempt that waits
  (a reply timeout, a SYN to a dropped port) does not delay the next.
- **Slots that cannot be used.** A slot is skipped when `max_in_flight`
  attempts are already running, or when the process was not scheduled in time.
  Skipped slots are never made up with a burst: they show as a gap.
- **Ending.** `count` or `duration` end the stream by itself; wait for it with
  `await running.wait()`. Without them it runs until `await running.stop()`, or
  until the `async with` block ends.
- **Probe IDs.** Every attempt carries its own probe ID: a 16-digit stream ID
  followed by the sequence number in 8 hex digits. A bare-SYN stream binds
  a distinct source port per attempt instead, so no two attempts share one
  until all 64,512 are used.
- **Source ports of a TCP stream.** One per attempt, counting up from the
  stream's start: 300 attempts use 300 ports. An answered connection keeps its
  port busy for a minute after it closes, so NSE starts each stream far from the
  ones before it, and an attempt that finds its port busy tries others further
  on, 64 in all. `source_port=` on the stimulus sets the start. An attempt whose
  port is busy is then `could_not_run`: keep the ranges of your streams apart.
- **Times.** `StreamAttempt.started_monotonic` is `CLOCK_MONOTONIC`, the clock
  `time.monotonic()` reads, so it compares directly with times the test takes.

`stream.start()` raises `StreamStartError` if the program does not say it
started within `ready_timeout` seconds. A stream whose attempts all fail has
started; each failure is in its log.

### Elsewhere: a VM, over ssh

`stream.command()` gives the agent's command line, to run on a machine NSE
does not manage. `StreamLog.parse()` reads what it printed. Each log records
its `boot_id` and both `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`, so a reboot
makes it incomplete, and a suspend shows as a `Gap` with `suspended` set. See
[Observing Outside the Sandbox](observing-outside-the-sandbox.md).

### NAT

When a DNAT or redirect rewrites the stream's destination, pass
`correlate(..., nat=True)` to recognise each attempt by its probe ID wherever it
went. See [Observing a Stimulus](observing-a-stimulus.md#after-a-nat).
