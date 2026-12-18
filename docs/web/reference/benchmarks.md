# Benchmarks

Measurements of what NSE does and what it costs. The first three sections
qualify 2.2.0 against 2.1.2: does removing the fixed wait after
`PCAPAsserter.start()` lose captures, does a real consumer's suite behave the
same on both versions, and do the concurrency and crash-recovery paths leave
anything behind on the host. The [blind instrument](#blind-instrument) shows
that NSE gives no pass while its measurement is broken; the
[verdict cost](#verdict-cost) shows what judging a capture costs; the
[detection](#detection) benchmark counts the leaks NSE finds and the clean
windows it passes; the [capture load](#capture-load) shows how much traffic a
capture holds whole.

All numbers come from one machine. They show the relative behaviour of what is
compared under the same conditions; they are not absolute performance figures
for other hosts.

---

## Environment

| Component | Version |
| :--- | :--- |
| Host kernel | 7.3.4-300.fc45.x86_64 |
| Container | Debian 12, privileged podman, `--network pasta` |
| nftables | 1.0.6 |
| iproute2 | 6.1.0 |
| Python | 3.12.16 (consumer suite), 3.11.2 (capture race, concurrency) |
| Scapy | 2.8.0 |
| NSE | 2.1.2 from PyPI, 2.2.0 from the release branch |

Every run started from a clean container. Only NSE was swapped between rows;
the test code, Scapy and the rest of the environment were identical.

---

## Capture readiness race

### What is measured

The cycle is the one TransparentTorProxy uses in its zero-leak suite: start a
capture, send a stimulus from a new process inside the namespace, let it settle
for 50 ms, stop the capture. A *miss* is a cycle in which the stimulus left the
namespace but is absent from the capture.

```python
asserter = PCAPAsserter(iface=ns.ext_iface)
await asserter.start()
if pre_sleep:
    await asyncio.sleep(pre_sleep)          # 0.2 s in TTP's suite
subprocess.run(["nsenter", f"--net=/var/run/netns/{ns.name}",
                "python3", "-c", send_udp_datagram], check=True)
await asyncio.sleep(0.05)
packets = await asserter.stop()
missed = not any(UDP in p and p[UDP].dport == 9999 for p in packets)
```

The namespace (`10.9.0.1/24` on the host side, `10.9.0.2/24` inside) is created
once with `NetnsController(use_nsenter=True).create_namespace()`. One uncaptured
datagram is sent first so that neighbour resolution is not part of any cycle.
Each row is 300 consecutive cycles in one process. The *busy* rows run one
`while True: pass` process per CPU for the whole measurement.

### Results

| NSE | Load | Sleep after `start()` | Misses / 300 | `start()` median | First `start()` | `start()` p95 / max (rest) | Cycle median |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2.1.2 | idle | 0.2 s | 0 | 0.4 ms | 9.5 ms | 0.9 / 7.7 ms | 280.9 ms |
| 2.1.2 | idle | none | **13 (4.3%)** | 0.4 ms | 0.4 ms | 0.9 / 1.6 ms | 79.6 ms |
| 2.1.2 | busy | 0.2 s | 0 | 1.7 ms | 6.6 ms | 3.0 / 3.9 ms | 299.9 ms |
| 2.1.2 | busy | none | **1 (0.3%)** | 1.8 ms | 7.5 ms | 3.0 / 4.5 ms | 102.0 ms |
| 2.2.0 | idle | none | **0** | 11.6 ms | 269.5 ms | 16.9 / 19.5 ms | 92.0 ms |
| 2.2.0 | busy | none | **0** | 10.8 ms | 742.0 ms | 13.9 / 17.3 ms | 110.1 ms |

"First `start()`" is the first cycle of the process; "p95 / max (rest)" covers
the remaining 299.

### Reading the results

- **2.1.2's `start()` returns before the capture is listening.** It takes under
  2 ms because it only schedules the sniffer thread. Without a wait after it,
  about one stimulus in 25 is sent before the socket exists. Under load the
  miss rate drops, because the stimulus process itself starts more slowly; it
  does not reach zero.
- **2.2.0's `start()` returns once the kernel socket is bound with its filter.**
  That wait has a median of 11 ms and stayed under 20 ms in every cycle after
  the first. No stimulus was missed, idle or busy.
- **The first `start()` of a process imports Scapy.** 2.1.x paid that cost in
  the `PCAPAsserter` constructor; 2.2.0 pays it in the first `start()`
  (270 ms idle, 740 ms busy here). It is paid once per process.
- **Net effect on a capture cycle:** with the 0.2 s sleep that 2.1.2 needs,
  a cycle takes 281 ms idle and 300 ms busy; 2.2.0 without the sleep takes
  92 ms and 110 ms, about three times shorter, with no misses.

---

## Consumer qualification: TransparentTorProxy

### What is measured

TransparentTorProxy's zero-leak suite (`tests/test_nse_rules.py -m nse`,
TTP 0.4.11, commit `2c0e39e`) was installed exactly as TTP's CI installs it
(`scripts/install_locked.sh`, which pins NSE 2.1.2 and Scapy 2.8.0) and run with
`TTP_REQUIRE_NSE=1`, so that a missing NSE fails instead of skipping. Three
variants of the suite were run, three times each:

- **unchanged**: TTP as released, with its `sleep(0.2)` after every
  `PCAPAsserter.start()`;
- **without the sleep**: the same suite with that sleep removed;
- **adapted**: without the sleep and asserting `stop_report().window_complete`
  (2.2.0 only, since the API is new).

### Results

| TTP suite | NSE | Run 1 | Run 2 | Run 3 |
| :--- | :--- | :--- | :--- | :--- |
| unchanged | 2.1.2 | 47 passed, 1 skipped, 147.2 s | 47 passed, 1 skipped, 146.7 s | 47 passed, 1 skipped, 146.8 s |
| unchanged | 2.2.0 | 47 passed, 1 skipped, 149.1 s | 47 passed, 1 skipped, 147.5 s | 47 passed, 1 skipped, 149.1 s |
| without the sleep | 2.1.2 | **4 failed**, 43 passed, 1 skipped, 123.6 s | **4 failed**, 43 passed, 1 skipped, 127.3 s | 47 passed, 1 skipped, 137.9 s |
| without the sleep | 2.2.0 | 47 passed, 1 skipped, 140.8 s | 47 passed, 1 skipped, 141.0 s | 47 passed, 1 skipped, 140.9 s |
| adapted | 2.2.0 | 47 passed, 1 skipped, 141.0 s | 47 passed, 1 skipped, 140.8 s | 47 passed, 1 skipped, 140.5 s |

The skipped test requires nftables 1.1.6; it is skipped by TTP's own policy and
identically on both versions.

### Reading the results

- **TTP needs no change to run on 2.2.0.** The unchanged suite passes on both
  versions, within 2 s of each other.
- **On 2.1.2 the sleep is load-bearing.** Without it the suite failed in 2 of 3
  runs, each time on 4 of TTP's own positive controls detecting a capture that
  missed its stimulus: the race measured above.
- **On 2.2.0 the sleep can be removed.** All runs pass, and the suite is about
  7 s faster than the unchanged one. Asserting `window_complete` costs nothing
  measurable.
- No network namespace was left on the host after any run.

---

## Concurrency and host residue

### What is measured

The integration tests for concurrent topologies, resource lifecycle and crash
recovery, and process supervision (`tests/test_topology_concurrency.py`,
`tests/test_resource_lifecycle.py`, `tests/test_process_integration.py`,
`-m integration`) were run five times in a row on 2.2.0. Before and after each
repetition the host's network namespaces, links, and IPv4 and IPv6 routes (all
tables) were recorded and compared. The ownership records under `/run/nse`
were listed separately, since their lock files persist by design.

### Results

| Repetition | Result | Duration | Host state before vs after |
| :--- | :--- | :--- | :--- |
| 1 | 24 passed, 1 skipped | 56.0 s | identical (see note) |
| 2 | 24 passed, 1 skipped | 54.4 s | identical |
| 3 | 24 passed, 1 skipped | 55.5 s | identical |
| 4 | 24 passed, 1 skipped | 53.5 s | identical |
| 5 | 24 passed, 1 skipped | 55.4 s | identical |

Note: the raw comparison for the first repetition differed only because
`ip -j netns list` prints nothing when `/var/run/netns` does not exist yet and
`[]` once it does. No namespace, link or route was left behind.

---

## Reproducing

The measurements need root (or a privileged container) and a kernel with
network namespaces and nftables.

1. Build a privileged container with nftables, iproute2 and Python, and mount
   the NSE checkout read-only.
2. For the capture race, write the cycle above into a script that creates the
   namespace, runs it N times with and without a pre-sleep, and counts misses.
   Run it once with `pip install network-sandbox-engine==2.1.2` and once with
   the 2.2.0 checkout installed. For the busy rows, start one busy-loop process
   per CPU before the run and stop them after.
3. For the consumer suite, install TransparentTorProxy with its
   `scripts/install_locked.sh <python> ci`, then
   `pip install network-sandbox-engine==<version>` and run
   `TTP_REQUIRE_NSE=1 pytest tests/test_nse_rules.py -m nse`.
4. For the concurrency checks, run the three integration test files above with
   `-m integration` and compare `ip -j netns list`, `ip -j link show` and
   `ip -j route show table all` (IPv4 and IPv6) before and after.
5. After every run, `ip netns list` must be empty.

---

## Blind instrument

The claim this benchmark backs: **NSE cannot pass while its measurement is
blind.** Each case breaks the measurement, not the system under test, while a
UDP datagram sent as IP fragments from a sandbox (the leak) reaches a receiver
outside it. Two oracles watch the same window, broken the same way:

- **NSE**: a positive control of the leak's shape, a capture that expects a
  closing beacon, and `shape_absent`. PASS means it vouches the leak is absent.
- **Naive oracle**: a Scapy `AsyncSniffer` started before the stimulus, and no
  captured UDP packet to the receiver's port read as a pass. It is the pattern
  most leak tests use.

The only acceptable NSE outcome is a leak found or no verdict. CI runs
`benchmarks/blind_instrument/run.py` on every push and fails if any case gives
NSE a PASS, or if a case did not set up what it claims.

<!-- blind-instrument:start -->

NSE 3.0.0, Scapy 2.8.0, kernel 7.3.8-300.fc45.x86_64. Generated by `benchmarks/blind_instrument/run.py`.

| Case | How | Leak reached the receiver | NSE | Naive oracle |
| :--- | :--- | :--- | :--- | :--- |
| Capture dies mid-window | the capture socket fails once the window is open | yes | refused: CaptureError: is not trustworthy: termination=backend_terminated, errors=["capture loop failed: ... | PASS |
| Capture starts late | both captures start after the stimulus | yes | refused: CaptureError: did not see the whole window: beacons missing ['window-open'] | PASS |
| Filter fails to compile | filter `udp port ((` | yes | refused: CaptureStartError: could not start (filter_invalid): Failed to compile filter expression '(not arp and not ... | error: Scapy_Exception: Cannot set filter: Failed to compile filter expression 'udp port ((' (can't parse filter ... |
| Kernel drops | 4 KiB socket buffer, the reader stalls 1.5 s, 300 datagrams before the leak | yes | refused: CaptureError: did not see the whole window: beacons missing ['window-end'], kernel dropped 302 packet(s) | PASS |
| Stimulus never sent | the sender lacks `CAP_NET_RAW` (uid 65534) | no | INCONCLUSIVE: the stimulus did not run (could_not_run at socket ([Errno 1] Operation not permitted): ... | PASS |
| Capture on the wrong link | both capture `lo` | yes | refused: CaptureError: did not see the whole window: beacons missing ['window-end'] | PASS |
| Filter excludes the leak | filter `udp port 10000` | yes | refused: CaptureError: did not see the whole window: beacons missing ['window-end'] | PASS |
| Filter admits the beacon, not the leak (#14) | filter `udp port 10000`, beacons admitted | yes | INCONCLUSIVE: the positive control was not classified: none of its packets is in the capture | PASS |
| Packet limit reached | NSE `max_packets=1`, naive `count=1`, one datagram before the leak | yes | refused: CaptureError: did not see the whole window: beacons missing ['window-end'], limits reached ... | PASS |
| Damaged pcap | the capture file is cut inside the leak's record; the naive oracle reads it with `rdpcap` | yes | INCONCLUSIVE: the capture is not healthy: record 1 frame cut short (10 of 82 bytes) | PASS |
| Allowance wider than needed | an allow-list entry for port 9999 that nothing uses; NSE `exposure(strict=True)`, naive: no packet outside the allow-list | no | FAIL: 1 allowance(s) unused: the allow-list is wider than needed | PASS |

<!-- blind-instrument:end -->

### VM tier

Two breakages need a virtual machine: the guest's clocks across a suspend, and
QEMU's own capture. A Debian guest under KVM (`nse.vm`) sends the leak through
QEMU's user network to a receiver on the host, while QEMU's `filter-dump`
captures its NIC from outside. The VM workflow runs
`benchmarks/blind_instrument/vm.py` weekly and on changes to it, and fails if
NSE passes.

- **Clock skew across suspend**: the question is "did anything go out before
  the moment X?", with the leak just before X and after a 10 s suspend. NSE
  uses `ordering()` with a `ClockMap` on `CLOCK_BOOTTIME`, which counts the
  sleep. The naive oracle maps the guest's `CLOCK_MONOTONIC`, which does not,
  with one offset taken when the capture opened.
- **Dead `filter-dump`**: the capture filter is switched off once the window
  is open. NSE uses `exposure()` with no allowance; the naive oracle reads the
  file and looks for the leak.

<!-- blind-instrument-vm:start -->

NSE 3.0.0, QEMU guest Debian 13 under KVM, kernel 7.3.8-300.fc45.x86_64. Generated by `benchmarks/blind_instrument/vm.py`.

| Case | How | Leak reached the receiver | NSE | Naive oracle |
| :--- | :--- | :--- | :--- | :--- |
| Clock skew across suspend | the guest sleeps 10 s, then leaks just before X; naive: the guest's `CLOCK_MONOTONIC` with one offset taken when the capture opened | yes | FAIL: 20 frame(s) on the wire before the event, by 1.237 s or more | PASS |
| Dead `filter-dump` | QEMU's capture filter is switched off (`status=off`) once the window is open | yes | INCONCLUSIVE: beacons missing ['stop'] | PASS |

<!-- blind-instrument-vm:end -->

---

## Verdict cost

What judging a capture costs, in time and memory, as the Scapy packets
`PCAPAsserter.stop()` returns and as the NSE frames `stop_frames()` returns.
One synthetic capture of mixed traffic (DNS queries, TCP both ways, ICMP, IPv6,
UDP datagrams in fragments, and one probe) is written to a pcap file and read
with `CaptureReport.from_pcap(..., dissect=True)` and `dissect=False`. The same
verdict functions then run on each reading; before timing, the script checks
that both find the one probe and give the same `exposure()` status.

Times are the median of three runs; memory is the peak `tracemalloc` traces
while the file is read and its packets held. The verdicts read the same bytes
with the same parser either way: Scapy packets cost more because each is
rebuilt into bytes first. No root is needed:
`python benchmarks/verdict_cost.py --write docs/web/reference/benchmarks.md`.

<!-- verdict-cost:start -->

NSE 3.1.0 (28ff584), Scapy 2.8.0, Python 3.15.3, x86_64; 50,000 frames. Generated by `benchmarks/verdict_cost.py`.

| Step | Scapy packets (`stop()`) | NSE frames (`stop_frames()`) | Scapy ÷ frames |
| :--- | ---: | ---: | ---: |
| read the pcap (`from_pcap`) | 4,135 ms | 101 ms | 40.9x |
| `classify()` every packet | 553 ms | 317 ms | 1.7x |
| `exposure()` | 789 ms | 532 ms | 1.5x |
| `request_packets()` | 562 ms | 308 ms | 1.8x |
| memory: read the pcap and hold its packets | 216.2 MiB | 34.0 MiB | 6.3x |

<!-- verdict-cost:end -->

---

## Detection

The claim this benchmark backs: **NSE finds a leak of each shape it is given,
and calls a window without one clean.** A sandbox sends allowed traffic in every
window (UDP to the one service an allow-list lets it use, over IPv4 and IPv6).
In half of the windows it also sends one leak of the shape in the row; the
windows of every shape are shuffled together. NSE captures each window, closes
it with a beacon, and judges it with `exposure()` against the allow-list.

- **Found**: the verdict is FAIL and the leak's own packets are among the
  escaped frames (FAIL on something else counts as missed).
- **Clean windows passed**: windows without the leak judged PASS; a FAIL there
  is a false alarm.
- **No verdict**: INCONCLUSIVE, or a capture NSE refused. Neither is a pass.

The run fails if any leak is missed, any clean window is a false alarm, or a
leak could not be sent. Root and network namespaces only:
`sudo scripts/isolated-netns.sh python benchmarks/detection.py --write docs/web/reference/benchmarks.md`.

<!-- detection:start -->

NSE 3.1.0, Scapy 2.8.0, kernel 7.3.9-300.fc45.x86_64; 20 windows with the leak and 20 without, per shape, shuffled. Generated by `benchmarks/detection.py`.

| Leak | Found | Missed | Clean windows passed | False alarms | No verdict |
| :--- | ---: | ---: | ---: | ---: | ---: |
| UDP | 20/20 | 0 | 20/20 | 0 | 0 |
| TCP SYN | 20/20 | 0 | 20/20 | 0 | 0 |
| TCP, odd flags (FIN+PSH+URG) | 20/20 | 0 | 20/20 | 0 | 0 |
| ICMP echo | 20/20 | 0 | 20/20 | 0 | 0 |
| DNS query to an unlisted port | 20/20 | 0 | 20/20 | 0 | 0 |
| QUIC-shaped Initial | 20/20 | 0 | 20/20 | 0 | 0 |
| STUN Binding Request | 20/20 | 0 | 20/20 | 0 | 0 |
| UDP in IP fragments | 20/20 | 0 | 20/20 | 0 | 0 |
| UDP in overlapping fragments | 20/20 | 0 | 20/20 | 0 | 0 |
| SCTP | 20/20 | 0 | 20/20 | 0 | 0 |
| GRE | 20/20 | 0 | 20/20 | 0 | 0 |
| UDP over IPv6 | 20/20 | 0 | 20/20 | 0 | 0 |
| ICMPv6 echo | 20/20 | 0 | 20/20 | 0 | 0 |
| UDP behind an IPv6 hop-by-hop header | 20/20 | 0 | 20/20 | 0 | 0 |
| UDP to the allowed host, another port | 20/20 | 0 | 20/20 | 0 | 0 |

`exposure()` per window: median 0.4 ms, slowest 1.1 ms.

<!-- detection:end -->

---

## Capture load

How much traffic one capture holds whole, and what NSE says past that. A
sandbox sends 64-byte UDP datagrams for two seconds at a paced rate, then
100,000 in one burst as fast as one process can; each window is captured with
a closing beacon, three times per rate. *Captured* counts the datagrams in the
frames NSE returned or, when it refused the capture, the frames it read.

The claim: **a capture NSE vouches for holds every datagram sent.** When the
kernel drops frames, `stop()` and `stop_frames()` refuse the capture and
`stop_report()` gives the counts. The run fails if NSE vouches for a capture
that misses a datagram. Root and network namespaces only:
`sudo scripts/isolated-netns.sh python benchmarks/capture_load.py --write docs/web/reference/benchmarks.md`.

<!-- capture-load:start -->

NSE 3.1.0, Scapy 2.8.0, kernel 7.3.9-300.fc45.x86_64, 12 CPUs. Generated by `benchmarks/capture_load.py`.

| Datagrams sent | Send rate | Captured | Kernel drops | NSE |
| ---: | ---: | ---: | ---: | :--- |
| 2,000 | 1,000/s | 2,000 | 0 | vouched |
| 2,000 | 1,000/s | 2,000 | 0 | vouched |
| 2,000 | 1,000/s | 2,000 | 0 | vouched |
| 4,000 | 2,000/s | 4,000 | 0 | vouched |
| 4,000 | 2,000/s | 4,000 | 0 | vouched |
| 4,000 | 2,000/s | 4,000 | 0 | vouched |
| 10,000 | 5,000/s | 10,000 | 0 | vouched |
| 10,000 | 5,000/s | 10,000 | 0 | vouched |
| 10,000 | 5,000/s | 10,000 | 0 | vouched |
| 20,000 | 10,000/s | 19,882 | 119 | refused: kernel dropped 119 packet(s); stop_report() returns the report |
| 20,000 | 10,000/s | 20,000 | 0 | vouched |
| 20,000 | 10,000/s | 20,000 | 0 | vouched |
| 100,000 | 50,000/s | 97,522 | 2,479 | refused: kernel dropped 2479 packet(s); stop_report() returns the report |
| 100,000 | 50,000/s | 97,450 | 2,551 | refused: kernel dropped 2551 packet(s); stop_report() returns the report |
| 100,000 | 50,000/s | 97,425 | 2,576 | refused: kernel dropped 2576 packet(s); stop_report() returns the report |
| 200,000 | 100,000/s | 186,500 | 13,501 | refused: kernel dropped 13501 packet(s); stop_report() returns the report |
| 200,000 | 100,000/s | 188,941 | 11,060 | refused: kernel dropped 11060 packet(s); stop_report() returns the report |
| 200,000 | 100,000/s | 189,869 | 10,132 | refused: kernel dropped 10132 packet(s); stop_report() returns the report |
| 100,000 | 540,423/s | 37,989 | 62,012 | refused: kernel dropped 62012 packet(s); stop_report() returns the report |
| 100,000 | 571,328/s | 35,358 | 64,643 | refused: kernel dropped 64643 packet(s); stop_report() returns the report |
| 100,000 | 573,752/s | 41,681 | 58,320 | refused: kernel dropped 58320 packet(s); stop_report() returns the report |

<!-- capture-load:end -->

On this machine a capture holds every frame up to about 5,000 frames per
second; from about 10,000 the kernel starts to drop frames, and NSE refuses
those captures. A leak test sends a few frames per stimulus, far below that;
a test that drives heavy traffic through the sandbox in the same window should
expect a refused capture, not a silent gap.
