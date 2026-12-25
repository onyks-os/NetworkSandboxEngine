<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

<p align="center">
  <img src="https://raw.githubusercontent.com/onyks-os/NetworkSandboxEngine/main/assets/logo.svg" alt="Network Sandbox Engine" width="720">
</p>

---

<!-- <h1 align="center">
  Network Sandbox Engine (NSE)
</h1> -->

<h4 align="center">A Linux engine for deterministic <b>nftables firewall testing</b> inside isolated network namespaces.</h4>

<p align="center">
  <img src="https://img.shields.io/badge/OS-Linux-blue?style=for-the-badge&logo=linux" alt="Linux">
  <img src="https://img.shields.io/badge/Python-3.10+-yellow?style=for-the-badge&logo=python" alt="Python">
  <a href="https://github.com/onyks-os/NetworkSandboxEngine/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/onyks-os/NetworkSandboxEngine/ci.yml?style=for-the-badge&logo=github" alt="CI Status"></a>
  <a href="https://onyks-os.github.io/nse/"><img src="https://img.shields.io/badge/docs-mkdocs-526CFE?style=for-the-badge&logo=materialformkdocs&logoColor=white" alt="Documentation"></a>
  <a href="https://pypi.org/project/network-sandbox-engine/"><img src="https://img.shields.io/pypi/v/network-sandbox-engine?style=for-the-badge&logo=pypi" alt="PyPI"></a>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
  <a href="https://scorecard.dev/viewer/?uri=github.com/onyks-os/NetworkSandboxEngine"><img src="https://img.shields.io/ossf-scorecard/github.com/onyks-os/NetworkSandboxEngine?style=for-the-badge&label=OpenSSF%20Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/18054"><img src="https://img.shields.io/cii/level/18054?style=for-the-badge&label=OpenSSF%20Best%20Practices" alt="OpenSSF Best Practices"></a>
</p>

<p align="center">
  <a href="#why-nse">Why NSE?</a> •
  <a href="#the-oracle-contract">Oracle contract</a> •
  <a href="#asserting-on-the-wire">Wire assertions</a> •
  <a href="#features">Features</a> •
  <a href="#requirements">Requirements</a> •
  <a href="#download">Download</a> •
  <a href="#installation">Installation</a> •
  <a href="#quickstart">Quickstart</a> •
  <a href="#examples">Examples</a> •
  <a href="#how-it-works">How It Works</a> •
  <a href="#project-structure">Project Structure</a>
</p>

## Download

| Platform | Download | Install |
| --- | --- | --- |
| Any Linux · Python 3.10+ | [![NSE on PyPI](https://img.shields.io/badge/PyPI-network--sandbox--engine-3775A9?style=for-the-badge&logo=pypi&logoColor=white)](https://pypi.org/project/network-sandbox-engine/) | `pip install "network-sandbox-engine[cli]"` |
| Arch Linux | [![Arch Linux AUR package](https://img.shields.io/badge/AUR-package-1793D1?style=for-the-badge&logo=archlinux&logoColor=white)](https://aur.archlinux.org/packages/network-sandbox-engine) | `yay -S network-sandbox-engine` |
| From source | [![Latest release on GitHub](https://img.shields.io/badge/GitHub-latest_release-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/onyks-os/NetworkSandboxEngine/releases/latest) | `git clone https://github.com/onyks-os/NetworkSandboxEngine.git && cd NetworkSandboxEngine && make setup` |

<sub>Wheel, sdist, SBOM and checksums: [latest release](https://github.com/onyks-os/NetworkSandboxEngine/releases/latest). System requirements, the 3.0 migration notes and the AUR details: [Requirements](#requirements) and [Installation](#installation).</sub>

---

## Why NSE?

Testing firewall rulesets on a live Linux system poses significant risks: malformed rules can drop SSH management sessions, leak cleartext traffic during testing, or leave orphan firewall tables active on the host.

Network Sandbox Engine (NSE) provides a safe, reproducible testing harness. It constructs ephemeral Linux network namespaces, wires virtual ethernet pairs, compiles `nftables` rulesets, and injects synthetic Layer 2 and Layer 3 packets using Scapy. All evaluation happens inside the sandbox namespace: host firewall state is never altered.

Key architectural properties:

* **The host firewall is never touched**: the ruleset under test is loaded only inside the sandbox namespaces. What a run does create on the host is temporary and declared; see [What a run changes on the host](#what-a-run-changes-on-the-host).
* **Self-verifying Oracle**: Every run injects a *canary* packet before the test packets and again after them, and reports a result only if the kernel trace for both was observed. See [The oracle contract](#the-oracle-contract).
* **Dual-Stack and Topologies**: Native support for IPv4 and IPv6 traffic, plus multi-namespace Gateway topologies for router, NAT, and forwarding ruleset validation.
* **Traffic from a real user, observed four ways**: `nse.stimuli` sends UDP, TCP, ICMP, DNS, QUIC-shaped and STUN traffic from a socket in a process running as a chosen UID/GID, so `output`-hook rules on `skuid`/`skgid` are tested as they run. `nse.receivers` are known servers that log every arrival. `nse.observe()` reports sent, on the wire, received and reply seen as separate facts, and "unknown" whenever the capture or the log cannot vouch for an absence. See [stimuli](https://onyks-os.github.io/nse/how-to/stimuli/), [receivers](https://onyks-os.github.io/nse/how-to/receivers/) and [observing a stimulus](https://onyks-os.github.io/nse/how-to/observing-a-stimulus/).
* **Traffic through a window of time**: `nse.streams.StimulusStream` sends a numbered stimulus at a fixed rate while a rule reload or a restart happens, and `correlate()` says for each attempt whether it was not sent, refused, sent but not seen, on the wire or received. A stream that paused, a capture that missed a [beacon](https://onyks-os.github.io/nse/how-to/beacons/) frame or an incomplete log makes the window inconclusive, never clean. See [streams](https://onyks-os.github.io/nse/how-to/streams/).
* **Phases on another machine**: a stream run over ssh in a VM records its boot and its clocks, so a suspend shows as a gap and a reboot cuts its log: judged up to its last attempt once the boot ID is shown to have changed, with the packets of attempts it never logged still reported. `CaptureReport.from_pcap()` reads a capture NSE did not take, in bounded memory, refuses any damage, and calls the window complete only when every expected beacon is there; `between()` gives the packets read between two beacons, in frame order. The agents can be written out as files, for a machine without NSE. Clocked beacons map the guest's clock onto the capture's, with an uncertainty that makes an attempt across a phase edge inconclusive. See [observing outside the sandbox](https://onyks-os.github.io/nse/how-to/observing-outside-the-sandbox/).
* **Packet shapes and a classifier that admits ignorance**: fragments (overlapping or alone), IPv6 extension headers, odd TCP flags, SCTP, GRE and any protocol number, sent through a raw socket as the identity under test. `nse.classify()` reads what each captured packet is and says `unparsed` when it cannot, which counts as inconclusive. A shape's absence is claimed only after its positive control was classified as itself. See [packet shapes](https://onyks-os.github.io/nse/how-to/packet-shapes/).
* **No pass while the measurement is blind**: the [blind-instrument benchmark](https://onyks-os.github.io/nse/reference/benchmarks/#blind-instrument) breaks the measurement thirteen ways (the capture dies, starts late, drops, watches the wrong link, filters the leak out, the guest's clock skips a suspend, an allow-list is wider than needed, ...) while a real leak crosses the link. NSE never passes: it finds the leak, refuses, or calls the case inconclusive. An oracle that sniffs and asserts nothing was seen passes twelve. CI fails on any NSE pass.
* **Small, auditable surface**: One package, no web server, no JavaScript, with a test coverage floor of 90% enforced in CI.

### What a run changes on the host

| Changed | Not changed |
| :--- | :--- |
| Network namespaces `nse_*` (`/var/run/netns`) | The host's nftables or iptables ruleset |
| The host end of each veth link (`vhr-*`), with its addresses | Host sysctls: forwarding and DAD settings are set inside the namespaces. On its own `vhr-*` interface NSE turns off `accept_ra` and `autoconf`, so that the sandbox cannot give the host routes |
| In the gateway topology, routes to the sandbox subnets via that link | Existing interfaces, addresses and routes |
| Ownership journals and locks under `/run/nse` | Anything outside the run's own records |

With `create_namespace(..., isolated_host=True)` the host end of the link is not
in the host either: it goes into a namespace of its own, `nsh_<name>`, created and
removed with the sandbox. By default, traffic from the sandbox to the host end
is local input for the host and crosses the host's own firewall. firewalld, for
one, drops it. NSE warns when the host ruleset may filter it; see
[the host endpoint](https://onyks-os.github.io/nse/how-to/in-process-integration/#the-host-endpoint-and-the-hosts-firewall).

Every one of these is recorded in an ownership journal before it is created,
and removed at teardown, or by the next NSE start if a run was killed.
Processes still running in a sandbox namespace are stopped before it is deleted.

Setup refuses to start rather than shadow anything: an interface name already in
use, or a sandbox subnet overlapping an existing host route, is an error before
the kernel is touched. A cleanup that cannot prove ownership preserves the
resource and says so.

### Requires root

NSE creates network namespaces, loads nftables rulesets and reads kernel trace
events, so it runs as root. It does not open a socket, a port or an RPC endpoint
of any kind — it is a library and a CLI that you invoke, and it holds privileges
only for the duration of a run.

Version 2.1.0 removed the FastAPI/Svelte web interface that earlier releases
shipped. That interface ran in-process as root from 2.0.0 onward, which was a
large attack surface for a testing tool; the code remains in the git history at
tag `v2.0.0` if you need it.

---

## The oracle contract

A firewall test is a negative assertion — *"this packet did not get through"* —
and a negative assertion is worth nothing unless the instrument is known to be
working. A trace monitor that never attached to the kernel and a firewall that
blocked everything produce byte-identical output.

NSE therefore refuses to report a verdict it cannot show it measured:

| ID | Guarantee | Mechanism | Verified by (breaks the mechanism, expects a failure) |
| :--- | :--- | :--- | :--- |
| G-1 | The monitor was attached **before** the first test packet | A readiness canary is injected and re-injected until its kernel trace is observed. No observation, no run. | `tests/test_pipeline_unit.py::test_pipeline_reports_an_oracle_error_when_readiness_canary_is_lost`, `tests/test_trace_readiness.py::test_a_monitor_that_never_sees_the_canary_is_not_ready` |
| G-2 | The monitor was **still** attached after the last one | A liveness canary runs after injection. If it is missed, the verdict stream is declared truncated. | `tests/test_pipeline_unit.py::test_pipeline_reports_an_oracle_error_when_liveness_canary_is_lost`, `tests/test_runner_cli.py::test_truncated_run_exits_nonzero` |
| G-3 | The parser understood what the kernel said | Trace lines that no pattern matches are counted, and any count above zero is an error rather than a debug log. | `make test-blind`, `ci.yml#blindness`, `tests/test_oracle_e2e.py::test_a_blind_parser_fails_the_run_instead_of_passing_it`, `tests/test_trace_harvester.py::test_unparsed_trace_lines_are_counted_and_reported` |
| G-4 | The monitor did not die quietly | The read loop records *why* it ended — clean stop, unexpected EOF, timeout or crash — and only a clean stop is acceptable. | `tests/test_trace_harvester.py::test_state_is_clean_eof_when_the_monitor_dies_on_its_own`, `tests/test_trace_harvester.py::test_state_is_timeout_when_the_deadline_expires`, `tests/test_trace_harvester.py::test_state_is_error_when_the_read_loop_raises` |
| G-5 | A missing verdict is not a pass | The CLI runner fails when the number of observed verdicts differs from the number expected, in either direction. | `tests/test_runner_logic.py::test_evaluate_case_zero_observed_verdicts_fails`, `tests/test_runner_logic.py::test_evaluate_case_fewer_observed_than_expected_fails`, `tests/test_runner_logic.py::test_evaluate_case_more_observed_than_expected_fails` |
| G-6 | One packet's verdict is not another's | The kernel can give two packets the same trace id. A stimulus's trace id that enters the same chain twice was shared with another packet, and is an oracle error. | `tests/test_pipeline_unit.py::test_pipeline_reports_a_reused_stimulus_trace_id_as_an_oracle_error`, `tests/test_trace_attribution.py::test_a_stimulus_trace_id_reused_by_another_packet_is_an_oracle_problem` |

Canary packets are excluded from results by trace id, so they never appear in
your verdict stream.

The suite proves this holds, rather than asserting it: `make test-blind` forces
the parser to understand nothing, and the build fails unless the runner exits
non-zero. That job runs in CI on every push.

Each test in the last column disables its mechanism and expects the run to
fail: `make test-blind` and the `blindness` CI job run the whole suite with a
blind parser; `test_oracle_e2e.py` runs in a network namespace; the others are
unit tests. `tests/test_traceability.py` fails when a reference here, or under
[Features](#features), names a test, job or make target that does not exist.

---

## Asserting on the wire

`nft monitor trace` reports what the ruleset *decided*. It cannot report what
left an interface the ruleset never matched on, which is the question a
zero-leak claim actually asks. `PCAPAsserter` covers that: it captures on a
named interface, so a test can assert that a stimulus produced **no** frame.

```python
from nse import PCAPAsserter

asserter = PCAPAsserter(iface="vhr-...")
await asserter.start()   # returns once the kernel socket is filtering and bound
# ... send the stimulus ...
leaked = await asserter.stop()   # raises CaptureError if the capture broke or missed part of the window
assert not leaked, leaked
```

`stop()` raises when the capture failed or its report calls the window
incomplete, and `stop_report()` says why. Long captures can go to a PCAP file with
bounded memory. For an interface in another namespace, pass `netns=`: only the
capture thread enters it.

None of that, not even a complete window, proves the capture was watching
the path the stimulus took.
Readiness means the socket was armed on *that* interface; it does not mean the
stimulus crosses it. That evidence is the caller's to provide: capture the
stimulus once where it must be seen, and require it to be *seen* before
asserting its absence. [`examples/broken_observer.py`](examples/broken_observer.py)
shows the claim "nothing leaves" passing on the wrong interface, and its
positive control rejecting it.

**The default filter suppresses link-local noise, and nothing else.**
`DEFAULT_FILTER` excludes ARP and Neighbour Discovery (ICMPv6 types 133-137)
that stays on its link: hop limit 255, and a link-local source, a link-local or
link-scope destination, or both ends in one /64. Everything else is captured,
including ICMPv6 echo, or an ND-typed packet, to a globally routable address. A
`filter` argument is combined with that default; `replace_default_filter=True`
uses yours alone. The escape hatch exists because the filter is compiled into
BPF and evaluated in the kernel: a packet it excludes never reaches userspace,
so no consumer can recover it downstream. Until 2.1.2 the default read `not arp
and not icmp6`, which discarded routable ICMPv6 as well - see
[issue #14](https://github.com/onyks-os/NetworkSandboxEngine/issues/14).

---

## Features

* **F-1** **In-Process Engine**: Direct Python API (`run_test_pipeline`) returning structured Pydantic models (`TestRequest`, `TraceEvent`). Verified by `tests/test_oracle_e2e.py::test_accept_on_match`, `tests/test_oracle_e2e.py::test_drop_on_miss`.
* **F-2** **Scapy Packet Injection**: Forge arbitrary TCP (with custom SYN, ACK, FIN, RST flags), UDP, ICMP, and ICMPv6 packets. Verified by `tests/test_engine_internals.py::test_build_scapy_script_carries_tcp_flags`, `tests/test_engine_internals.py::test_build_scapy_script_selects_ipv6`, `tests/test_netns.py::test_scapy_injector_outgoing`.
* **F-3** **Isolated Topologies**: Verified by `tests/test_netns.py::test_netns_lifecycle`, `tests/test_netns.py::test_create_gateway_topology`, `tests/test_experiment_report.py::test_gateway_runs_name_both_namespaces`.
  * **Simple**: Single sandbox namespace (`nse_<id>`) wired directly to the host.
  * **Gateway**: Router (`nse_router_<id>`) and Server (`nse_server_<id>`) chain for forwarding and NAT testing.
* **F-4** **Wire-level Leak Assertions**: `PCAPAsserter` captures on a named interface so a test can assert that a stimulus produced no frame at all. See [Asserting on the wire](#asserting-on-the-wire). Verified by `ci.yml#blind-instrument`, `tests/test_blind_capture_integration.py::test_stop_refuses_a_window_its_report_calls_incomplete`, `tests/test_blind_capture_integration.py::test_a_blind_window_only_a_positive_control_can_tell`.
* **F-5** **Ownership-aware Cleanup**: Private journals and owner locks protect active runs. Startup recovery removes only verified abandoned resources; prefix matches without ownership evidence are preserved. Failed teardowns retain their records for retry. See [Namespace lifecycle](docs/web/explanation/namespace-lifecycle.md). Verified by `tests/test_engine_internals.py::test_startup_sweep_preserves_unregistered_prefix_matches`, `tests/test_resource_ownership.py::test_uncertain_link_ownership_preserves_resource_and_journal`, `tests/test_resource_ownership.py::test_failed_teardown_retains_ownership_and_recovery_retries`.
* **F-6** **CLI YAML Test Runner**: Execute declarative YAML test suites for automated CI/CD pipelines (`nse-runner`). Exits non-zero on a wrong verdict, on a verdict it failed to observe, and on a run that did not clean up. `--report-dir` keeps a JSON report and a SHA-256 manifest. Verified by `tests/test_runner_cli.py::test_wrong_verdict_exits_nonzero_without_blaming_the_oracle`, `tests/test_runner_cli.py::test_blind_run_exits_nonzero`, `tests/test_runner_cli.py::test_incomplete_teardown_fails_even_with_the_right_verdicts`, `tests/test_runner_cli.py::test_report_dir_writes_report_and_manifest`.
* **F-7** **Reproducible experiment reports**: `run_test_pipeline_report()` records input, environment, outcome, observations and timings, so a CI artifact is enough to reconstruct a run. Verified by `tests/test_experiment_report.py::test_json_is_stable_and_round_trips`.
* **F-8** **Managed application processes**: real servers and clients run in the sandbox with a verified UID, GID and capabilities, timeouts, and a namespace-wide process boundary. Verified by `tests/test_process.py::test_an_identity_mismatch_never_runs_the_application`, `tests/test_process.py::test_an_unsupported_capability_is_refused_before_starting`, `tests/test_process.py::test_timeout_stops_the_process_and_its_group`.
* **F-9** **Strict Quality Standards**: Full static type checking (`mypy --strict`), architectural boundary enforcement (`import-linter`), `ruff` formatting, and a coverage floor (`make coverage`, at least 90%). Verified by `ci.yml#lint`, `ci.yml#unit`.
* **F-10** **Stimuli and receivers**: real sockets run as a chosen user inside the sandbox, against controlled UDP/TCP echo, DNS and STUN receivers that log every arrival. `observe()` reports `on_wire`, `received` and `reply_on_wire` as `True`, `False` or `nse.UNKNOWN` when the instrument cannot vouch for an absence. `StimulusStream` repeats a numbered stimulus at a fixed rate through a change. See [Observing a stimulus](https://onyks-os.github.io/nse/how-to/observing-a-stimulus/). Verified by `tests/test_observe.py::test_an_absence_in_a_complete_capture_is_false`, `tests/test_observe.py::test_an_absence_the_capture_cannot_vouch_for_is_unknown`, `tests/test_receivers.py::test_a_receiver_killed_from_outside_has_an_incomplete_log`, `tests/test_streams.py::test_a_counted_stream_numbers_every_attempt_and_ends_by_itself`.
* **F-11** **Captures outside the sandbox**: beacon frames bracket a window in any capture, and a stdlib agent marks another machine's clocks, so a PCAP from a host, bridge or VM NIC says whether it saw the whole window. See [Observing outside the sandbox](https://onyks-os.github.io/nse/how-to/observing-outside-the-sandbox/). Verified by `tests/test_beacons.py::test_parse_ignores_anything_but_a_beacon`, `tests/test_remote_observation.py::test_the_agent_builds_exactly_the_frames_nse_decodes`.
* **F-12** **Ordering and declared exposure**: `nse.ordering()` fails when a frame left before an event in the machine under test, and `nse.exposure()` fails on any frame no declared `Allowance` covers. Both say inconclusive when the capture cannot vouch. See [Prove nothing escaped before X](https://onyks-os.github.io/nse/how-to/ordering/). Verified by `tests/test_ordering.py::test_an_early_frame_fails`, `tests/test_exposure.py::test_a_frame_no_allowance_matches_escaped`, `tests/test_exposure.py::test_an_escape_fails_even_when_the_capture_cannot_vouch`.
* **F-13** **Virtual machines**: `nse.vm` boots a checksummed cloud image under QEMU, drives it over a control channel kept off the guest's network, and captures its NIC from outside the guest. Verified by `tests/test_vm.py::test_verify_image_refuses`, `tests/test_vm.py::test_the_command_line_keeps_control_off_the_network`, `vm.yml#guest`.

---

## Requirements

* **Linux OS** (Kernel 5.4 or later with network namespace and nftables support)
* **Python 3.10+**
* **nftables** (`nft`)
* **iproute2** (`ip`)
* **util-linux** (`nsenter`, and `setpriv` to run a process as another identity; Fedora's minimal `util-linux-core` lacks `setpriv`)
* **Root privileges** (required for `ip netns` and kernel trace operations)

On Debian or Ubuntu systems:

```bash
sudo apt update && sudo apt install -y nftables iproute2 util-linux conntrack
```

On Fedora:

```bash
sudo dnf install -y nftables iproute util-linux conntrack-tools
```

---

## Installation

### 1. PyPI Package (Recommended)

Install the core engine with CLI support, `pip install "network-sandbox-engine[cli]"`,
as in the [Download](#download) table above.

Upgrading to 3.0 can need code changes. The public API is what `nse.__all__`
and the documented submodules declare, and a test checks it. Imports from
`nse.core`, `nse.cli` and `nse.models` are internal, and some results the
instrument cannot vouch for are now `nse.UNKNOWN` or an error. The
[CHANGELOG](CHANGELOG.md) lists each change, and its "Migration from 2.x"
table maps every 2.x import to its 3.0 name.

### 2. Arch Linux (AUR)

On Arch Linux, NSE is in the AUR as
[network-sandbox-engine](https://aur.archlinux.org/packages/network-sandbox-engine).
It installs the engine, the `nse-runner` CLI and the system tools it needs.
Install it with your AUR helper (for example `yay -S network-sandbox-engine`),
or by hand:

```bash
git clone https://aur.archlinux.org/network-sandbox-engine.git
cd network-sandbox-engine
makepkg -si
```

Thanks to Rafael Dominiquini, who packages and maintains it. The package is
maintained outside this repository, so a new release may reach it a little
after PyPI.

### 3. Manual Source Install

For local development:

```bash
git clone https://github.com/onyks-os/NetworkSandboxEngine.git
cd NetworkSandboxEngine
make setup
```

---

## Quickstart

### 1. Headless Python Library

```python
import asyncio
from nse import NetnsController, PacketSpec, TestRequest, run_test_pipeline

rules = """
table ip filter {
    chain input {
        type filter hook input priority 0; policy drop;
        tcp dport 80 accept
    }
}
"""

request = TestRequest(
    rules=rules,
    packets=[
        PacketSpec(protocol="tcp", src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80),
        PacketSpec(protocol="tcp", src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=22),
    ],
)


async def main():
    controller = NetnsController()
    events = await run_test_pipeline(request=request, controller=controller)
    for evt in events:
        if evt.verdict:
            print(f"[{evt.chain}] Verdict: {evt.verdict}")


asyncio.run(main())
```

### 2. YAML Test Suite Runner (CLI)

Create a test file `firewall_test.yaml`:

```yaml
tests:
  - name: "Allow HTTP Port 80, Drop SSH Port 22"
    topology: simple
    rules: |
      table ip filter {
        chain input {
          type filter hook input priority 0; policy drop;
          tcp dport 80 accept
        }
      }
    packets:
      - protocol: tcp
        src_ip: 10.0.0.1
        dst_ip: 10.0.0.2
        dst_port: 80
        expected_verdict: ACCEPT
      - protocol: tcp
        src_ip: 10.0.0.1
        dst_ip: 10.0.0.2
        dst_port: 22
        expected_verdict: DROP
```

`expected_verdict` is per packet. Unknown keys are rejected rather than
defaulted, so a typo fails the suite instead of quietly becoming an expectation
you never wrote.

Run the suite with root privileges:

```bash
sudo nse-runner --file firewall_test.yaml
```

Exit codes: `0` all packets matched; `1` a verdict was wrong **or** the engine
could not observe one. Oracle errors are reported separately from firewall
failures, because they mean the measurement broke, not the ruleset.

### 3. In a container

```bash
podman build -t nse .
podman run --rm --cap-add=NET_ADMIN --cap-add=NET_RAW \
    -v "$PWD/firewall_test.yaml:/suite.yaml:ro" nse --file /suite.yaml
```

Useful for pinning the nftables version your rules are tested against.

---

## Examples

[`examples/`](examples/) holds complete experiments, each with its input and
expected output. CI runs every one of them on a real kernel:

| Example | Shows |
| :--- | :--- |
| [`workstation.yaml`](examples/workstation.yaml) | A drop-by-default workstation policy, IPv4 and IPv6 |
| [`ipv6.yaml`](examples/ipv6.yaml) | A service published over IPv6 only |
| [`coexistence.yaml`](examples/coexistence.yaml) | An accept in one table does not override a drop in another |
| [`gateway_nat.yaml`](examples/gateway_nat.yaml) | Forwarding and masquerade through the gateway topology |
| [`real_application.py`](examples/real_application.py) | A real TCP/UDP server as `nobody`, a bounded file capture, positive controls |
| [`broken_policy.py`](examples/broken_policy.py) | A wrong ruleset with a sound observer: caught |
| [`broken_observer.py`](examples/broken_observer.py) | A blind oracle and a misplaced capture: both caught |

```bash
sudo nse-runner --file examples/gateway_nat.yaml
sudo python3 examples/real_application.py
```

### Who relies on NSE, and what stays with them

NSE is qualified against two independent consumers. One is
[TransparentTorProxy](https://github.com/onyks-os/TransparentTorProxy) (TTP).
Its test suite drives NSE's controller, rule engine, trace harvester, mock
listeners and `PCAPAsserter` for rule and leak-containment tests. The other is
the NAT gateway example above, which needs nothing from TTP. NSE guarantees the
measurement: an observed verdict, a confirmed capture, a verified process
identity, a clean teardown. Some decisions stay with the consumer:

* which verdicts are correct, and what counts as a leak;
* which positive control proves that a capture watches the path a stimulus
  takes;
* the topology and addresses, including a host whose routes collide with the
  defaults;
* retries, and what a failed run blocks in their pipeline.

---

## How It Works

NSE orchestrates Linux kernel network subsystems and trace interfaces through a structured multi-stage execution pipeline:

```mermaid
graph TD
    subgraph Step1["1. Test Specification"]
        Req["<b>TestRequest</b><br/>ruleset + packets + topology"]
    end

    subgraph Step2["2. Ephemeral Netns Sandbox"]
        direction TB
        Netns["<b>Netns Setup</b><br/>nse_&lt;id&gt; & veth links"]
        RuleEng["<b>Rule Engine</b><br/>validate & load nftables"]
        Inject["<b>Scapy Injector</b><br/>L2/L3 packet injection"]
        NFT["<b>Kernel nftables</b><br/>meta nftrace set 1"]

        Netns --> RuleEng
        RuleEng --> Inject
        Inject --> NFT
    end

    subgraph Step3["3. Trace Evaluation & Oracle"]
        direction TB
        Harvester["<b>Trace Harvester</b><br/>nft monitor trace stream"]
        Oracle["<b>Deterministic Oracle</b><br/>TraceEvents & verdicts"]

        Harvester --> Oracle
    end

    Step1 --> Step2
    Step2 --> Step3
```

1. **Ruleset Validation**: `RuleEngine.validate()` dry-runs the ruleset using `nft --check -f`.
2. **Sandbox Provisioning**: `NetnsController` creates the isolated network namespace and configures virtual ethernet (`veth`) interfaces.
3. **Trace Initialization**: Rulesets are loaded into the namespace with kernel tracing armed (`meta nftrace set 1`).
4. **Packet Injection**: `ScapyInjector` injects synthetic frames across the veth link.
5. **Verdict Harvesting**: `TraceHarvester` captures `nft monitor trace` events and returns structured `TraceEvent` objects.
6. **Teardown**: The namespace and all associated veth interfaces are automatically deleted.

For complete technical specifications, see the [Technical Architecture Guide](docs/ARCHITECTURE.md).

---

## Project Structure

```text
NetworkSandboxEngine/
├── nse/                        # Core PyPI package (network-sandbox-engine)
│   ├── *.py                    # Public submodules: stimuli, streams, receivers, agents,
│   │                           #   classifier, ordering, exposure, seeded_faults, vm
│   ├── _agents/                # Stdlib programs run in a namespace or another machine
│   ├── core/                   # Kernel primitives, pipeline, capture, and naming rules
│   ├── formats/                # Beacon frames, PCAP reading, IP classification
│   ├── models/                 # Pydantic models (TestRequest, PacketSpec, TraceEvent, ...)
│   └── cli/                    # Headless YAML runner entrypoint
├── benchmarks/                 # Blind-instrument benchmark (netns and VM tiers)
├── docs/                       # Architecture specs and MkDocs web documentation
├── examples/                   # Complete experiments, run in CI
├── fuzzing/                    # Coverage-guided fuzz targets (ClusterFuzzLite)
├── tests/                      # Unit, golden file, and privileged e2e tests
│   └── fixtures/nft_trace/     # Golden `nft monitor trace` corpus
├── pyproject.toml              # Build backend configuration
└── Makefile                    # Local automation and CI workflow
```

---

## Releasing

One tag. `git push origin vX.Y.Z` builds, signs with Sigstore, publishes the
GitHub Release, uploads to TestPyPI, installs from TestPyPI and smoke-tests it,
and only then uploads to PyPI. Rehearse with `make release-dry`.

See [docs/RELEASING.md](docs/RELEASING.md).

## Documentation

Full interactive web documentation is available at:  
[https://onyks-os.github.io/nse/](https://onyks-os.github.io/nse/)

Build the documentation locally:

```bash
make docs
```

Serve the documentation with hot-reload on `http://127.0.0.1:8000`:

```bash
make docs-serve
```

---

## Testing & Local CI

Run static linting and unit tests:

```bash
make verify
```

Run the full local CI pipeline (lint, type check, import boundaries, unit tests, docs build, and the release artifacts):

```bash
make ci-local
```

---

## Project statistics

<p>
  <a href="https://github.com/onyks-os/NetworkSandboxEngine/stargazers"><img src="https://img.shields.io/github/stars/onyks-os/NetworkSandboxEngine?style=flat-square&logo=github" alt="GitHub stars"></a>
  <a href="https://pypistats.org/packages/network-sandbox-engine"><img src="https://img.shields.io/pypi/dm/network-sandbox-engine?style=flat-square&logo=pypi" alt="PyPI downloads per month"></a>
  <a href="https://pepy.tech/projects/network-sandbox-engine"><img src="https://img.shields.io/pepy/dt/network-sandbox-engine?style=flat-square&logo=pypi&label=total%20downloads" alt="PyPI downloads in total"></a>
</p>

<a href="https://star-history.com/#onyks-os/NetworkSandboxEngine&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=onyks-os%2Fnetworksandboxengine&type=Date&theme=dark">
    <img src="https://api.star-history.com/svg?repos=onyks-os%2Fnetworksandboxengine&type=Date" alt="Star history" width="600">
  </picture>
</a>

NSE has no telemetry and never will: these numbers are read from outside. NSE
is installed from PyPI, so its download counts are PyPI's: monthly from
[pypistats](https://pypistats.org/packages/network-sandbox-engine), which leaves
out known mirrors, and in total from
[pepy](https://pepy.tech/projects/network-sandbox-engine). Both include CI
pipelines that install NSE on every run, and one person installing twice counts
twice. The files attached to GitHub releases are not counted here. They exist
for verification, and every one of them has been fetched once or twice, by
automation as far as the counts can tell.

## AI policy

Most of NSE is written by AI coding agents, under the direction of one
maintainer. This section says how, so that you can weigh the project
accordingly.

**Who writes what.**

* **Code, tests, documentation, CI workflows, commit messages, issues and pull
  requests are written by AI coding agents.** That has mostly been Claude Code,
  with Anthropic's Claude Opus models; OpenAI Codex did part of the 2.2.0 work,
  and GitHub Copilot Autofix fixed one code-scanning alert.
* **The maintainer decides.** They choose and order the work (as issues), set
  the rules below, review the results and decide every release. Dependabot
  opens the dependency updates; it is automation, not AI.

**How it is marked.**

* AI-written commits carry a `Co-Authored-By:` trailer naming the model or tool.
  On `main`, on 2026-12-09:

  | Trailer | Commits |
  | :--- | ---: |
  | Claude | 50 of 68 |
  | Copilot Autofix | 1 |
  | Dependabot | 9 |
  | None | 8 |

  The 8 without a trailer predate the convention (2026-06-21 to 2026-09-11)
  and say nothing either way.
* Pull requests, issues and comments written by an agent end with "Generated
  with Claude Code".
* Commits are made under the maintainer's account with a DCO `Signed-off-by:`,
  so the maintainer answers for every one of them.

**The rules agents work under.**

* **The same gates as any code.** Nothing merges without green CI: lint, strict
  type checks, import boundaries, unit tests with a 90% coverage floor,
  privileged integration tests, a job that proves a blind oracle fails the
  suite, the installed wheel and sdist checked against the declared API,
  CodeQL and dependency review. A nightly canary also runs the zero-leak suite
  of the known consumer (TransparentTorProxy) against `main`.
* **Thresholds and verdicts stay where they are.** A threshold is never lowered
  to make CI pass; lowering one is the maintainer's decision, as the coverage
  floor's move from 98% to 90% in 2.9.0 was. A verdict changes only as an
  issue asks. A change to a verdict path is marked as needing review by a
  model from another family before it merges.
* **Claims come with evidence.** A claim of a result is posted with the
  measured number and the command that produced it. Invariants are taken from
  the documentation and past bugs before the code is read. "Inconclusive" is
  never reported as "clean".
* **Work stays small.** One small pull request per issue, squash-merged.
  Generated files go to a git-ignored folder or to tmpfs and are deleted.
* **Agents stop and ask before:**
  * a release or a tag (tags are signed, and made only at the maintainer's
    explicit request);
  * lowering a threshold;
  * adding a runtime dependency;
  * changing a verdict beyond what an issue asks;
  * making a non-blocking CI job blocking.
* **Agents do not touch other repositories.** A bug found through the consumer
  is reported and labelled `found-by:consumer`.

**What is checked independently of the model, and what is not.** A model
that writes the code, its tests and the oracle can share one blind spot across
all three. For each check below, the verdict comes from something the model
did not write. Results as of 3.0.0:

| Check | What makes it independent | Result | Runs |
| :--- | :--- | :--- | :--- |
| Differential decoding (#64) | tshark decodes the same 52 labelled frames | 0 disagreements | every push |
| Blind instrument (#58) | the kernel and a receiver outside the sandbox or VM confirm a real leak while the capture is broken | NSE passes 0 of 13 cases; a naive oracle passes 12 | every push (11 netns cases, not required); weekly (2 VM cases) |
| Mutation (#61) | mutmut changes the verdict path mechanically | 2,588 mutants, 0 that turn a FAIL into a PASS | weekly |
| Fuzzing (#63) | Hypothesis generates the input bytes | 100,000 random inputs per parser; 1 crash found and fixed (#93) | weekly; 300 fixed inputs on every push |
| Consumer canary (#65) | TTP's zero-leak suite, written for TTP and not for NSE | 54 of 54 pass | nightly |

What these checks do not cover:

* **The reviews are not independent.** The 400 mutants that survive were
  classified by the same model, and no human or model of another family has
  reviewed the verdict path.
* **TTP is written by the same model.** No user outside TTP is known (#60).
* **The mutation run uses the unit suite only,** so the capture's socket loop
  was judged by reading.
* **This round still found false passes:** #70, #91 and #101, plus 8 mutants
  that turned a FAIL into a PASS because a test was missing. All are fixed.

**Why NSE is still Beta.** The PyPI classifier is
`Development Status :: 4 - Beta`. It moves to Stable when all three of these
hold:

1. A new verification round finds no new false pass.
2. A human, or a model of another family, has reviewed the verdict path.
3. At least one user outside TTP relies on NSE.

## License

This project is licensed under the [MIT License](LICENSE).
