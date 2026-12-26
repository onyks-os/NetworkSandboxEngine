# Prove Nothing Escaped Before X

A killswitch, a failover, a VPN dropping, a firewall reload: each is a moment X
inside the machine under test. The question is whether any of a stream's
traffic was on the wire on the wrong side of X. `nse.ordering()` answers it
from a capture, the stream's log and an **event mark** that the machine
records at X.

It fails closed. If it cannot vouch for the answer, the verdict is
`inconclusive`, never `pass`.

## 1. Record the moment in the machine

The mark is one JSON line, on the same clocks the
[clocked beacons](observing-outside-the-sandbox.md#3-clocked-beacons-and-the-clock-map)
carry: the machine's `boot_id` and its `CLOCK_BOOTTIME`, plus
`CLOCK_MONOTONIC` if you want it.

```json
{"event": "mark", "label": "release", "boot_id": "6f1c...", "boottime": 1234.567, "monotonic": 1230.1}
```

From a shell, the beacon agent prints it. This works where NSE is not
installed (see [agents as files](observing-outside-the-sandbox.md#agents-as-files)):

```sh
python3 -I -S beacon-agent.py '{"mark": "release"}'
```

From inside a program, print the line yourself at the exact point. This uses
only the standard library, so it runs under the program's own interpreter. The
example wraps the function whose start is X:

```python
import json, sys, time

def mark(label: str) -> None:
    with open("/proc/sys/kernel/random/boot_id") as f:
        boot_id = f.read().strip()
    print("[mark]", json.dumps({
        "event": "mark", "label": label, "boot_id": boot_id,
        "boottime": time.clock_gettime(time.CLOCK_BOOTTIME),
        "monotonic": time.clock_gettime(time.CLOCK_MONOTONIC),
    }), file=sys.stderr, flush=True)

original = firewall.destroy_rules
def destroy_rules(*args, **kwargs):
    mark("release")              # X: the rules start to go
    return original(*args, **kwargs)
firewall.destroy_rules = destroy_rules
```

`EventMark.parse(output, label="release")` reads the last mark with that label
and ignores any text before the JSON object on its line. With no such mark it
raises `ValueError`, because a missing mark is never a default.

Take the mark right before X when nothing may go out before X
(`side="before"`). Take it right after X when nothing may go out after X
(`side="after"`). That way the few microseconds between the mark and X fall
on the side being tested.

## 2. Run the streams across it, between two beacons

Run the streams across X in the same machine, with the phase between two
clocked beacons. This is the setup of
[observing outside the sandbox](observing-outside-the-sandbox.md#a-worked-example-a-phase-inside-a-vm).

```python
from nse import CaptureReport, ClockMap, EventMark, StreamLog, ordering

report, packets = CaptureReport.from_pcap(
    "guest.pcap", required_bytes=128, expected_beacons=[opened, closed], keep=keep
)
clock = ClockMap.from_beacons(report.beacons_seen)
mark = EventMark.parse(guest_stderr, label="release")
logs = [StreamLog.parse(out, sid, final=True, stream=s) for out, sid, s in runs]

verdict = ordering(report, packets, mark, logs, clock=clock, window=(opened, closed))
assert verdict.status == "pass", verdict.describe()
```

`keep` selects the stream's frames, for example by MAC, address and port. The
report counts the frames it refused that nobody could read
(`keep_refused_unread`), and any makes the verdict inconclusive: one of them may
be the frame you look for.
`window` keeps only the frames read between the two beacons. The event must lie
between them too, and only attempts made between them count as tests.

## What the verdict says

The clock map places the mark on the capture's clock to within an
uncertainty. Each frame then falls certainly **before** the event, certainly
**after** it, or **near** it (within the uncertainty).

| Status | When |
| --- | --- |
| `fail` | A frame is certainly on the forbidden side. A frame that was seen counts even when the capture cannot vouch for anything else. |
| `fail` | No frame is on the other side, so the stream did not get through even when it was allowed and the capture is not measuring. Pass `require_allowed=False` to skip this positive control. |
| `inconclusive` | The mark is missing, or the clock cannot place it (no beacon of its boot, or outside the beacons). |
| `inconclusive` | The capture cannot vouch for an absence: it is unhealthy, a beacon is missing, or the window is not complete. |
| `inconclusive` | A stream log is incomplete, has problems, or comes from another boot. |
| `inconclusive` | A stream made no attempt on the forbidden side, or paused there longer than `max_gap_periods` periods, so that stretch was not tested. An attempt that `could_not_run` tests nothing. |
| `inconclusive` | A frame lies within the uncertainty of the event. |
| `pass` | None of the above. |

`verdict.reasons` lists every doubt, not only the first one.
`verdict.before`, `verdict.after` and `verdict.near` hold the frames, and
`verdict.attempts` counts the attempts that tested the forbidden side.

`side="after"` is the mirror: nothing after X (a killswitch that must hold),
with traffic before it as the positive control.
