# Threat model: Network Sandbox Engine (NSE)
<!-- threat-model-format: 1 -->
<!-- DRAFT written by an agent from the code and SECURITY.md; not yet reviewed by an owner. Entries marked (assumed) are guesses to correct. -->

## System

NSE is a Python library and a CLI (`nse-runner`) that tests nftables rulesets inside ephemeral Linux network
namespaces, injects packets with Scapy, runs real processes as a chosen UID/GID in the sandbox, captures traffic,
and reports verdicts. It runs as root on a developer machine or a CI runner, for the duration of one run; it opens
no listening socket on the host. `nse.vm` drives QEMU guests without root. Tests, benchmarks, examples, docs and
scripts do not ship in the wheel; `.github/workflows/**` and the release tooling produce the shipped artifacts.

## Principals

- P1 Sandbox code and traffic: the application under test, stimuli, receivers' peers, any process in an `nse_*`
  namespace, and a QEMU guest. Controls: every packet it sends, its own output and log files, replies to the guest
  agent, the timing of its actions. Trusted for: nothing.
- P2 Capture producer: whoever wrote a PCAP that `CaptureReport.from_pcap()` or `nse.formats.pcap` reads (a host,
  bridge or VM NIC capture). Controls: every byte of the file. Trusted for: nothing.
- P3 Unprivileged local user on the same host as a root run. Controls: their own processes, files in shared
  directories such as `/tmp`, the timing of races, possibly the environment of a `sudo` call. Trusted for: nothing.
- P4 Suite author: writes YAML/JSON suites, rulesets, packet specs and network configs. Controls: the content of
  those files and the arguments of the public API. Trusted for: defining tests that run inside the sandbox
  namespaces (assumed). Not trusted for: changing the host network namespace (SECURITY.md, scope item 2), or
  root code execution outside the sandbox (assumed).
- P5 Contributor to the repository: opens pull requests. Controls: PR content that CI workflows run. Trusted for:
  nothing beyond read-only CI (assumed).
- P6 Operator: invokes NSE as root, chooses the suite and the report directory. Trusted.

## Assets

- A1 Verdict integrity: a pass, `False`, a complete window or a clean exit means the instrument measured it.
  A false negative lets a leaking firewall ship as tested (SECURITY.md, scope item 1).
- A2 Host network state: the host's nftables ruleset, interfaces, addresses, routes and sysctls.
- A3 Root on the host running NSE.
- A4 Ownership journals and locks under `/run/nse`: decide what cleanup deletes.
- A5 Release artifacts and their signatures; the docs site token in CI.

## Wanted

- W1 Any input, ruleset, packet, timing or process behaviour under which `nse-runner` exits 0, `PCAPAsserter.stop()`
  returns a list, `observe()` says `False`, or `ordering()`/`exposure()` pass, for a window that was empty,
  truncated, unparsed or not vouched for. Where: S3, S4, S5, S1. Why: SECURITY.md scope item 1.
- W2 A ruleset, packet spec, suite file or network config that loads rules into, injects packets on, or creates or
  leaves interfaces, namespaces or routes in the host namespace. Where: S1, S2. Why: SECURITY.md scope item 2.
- W3 Sandbox code (P1) that forges evidence the root process trusts: beacon frames, receiver or stream logs, agent
  output, guest-agent replies, process identity. Where: S4, S5, S6. Why: turns a leak into a pass (assumed).
- W4 Local privilege escalation from P3 or P1 to root: binary resolution, temp files, journal or lock paths,
  signals sent to the wrong PID, files written as root in a directory another user controls. Where: S2, S4, S1.
  Why: NSE runs as root (assumed priority).
- W5 Cleanup that deletes a host resource NSE does not own, or keeps one it should remove. Where: S2.
  Why: docs/web/explanation/namespace-lifecycle.md "Setup refuses to start rather than shadow anything".
- W6 A malformed PCAP or beacon from P2 that makes the reader report a complete window, or that exhausts memory
  despite the bounded-memory claim. Where: S5. Why: docs/web/how-to/observing-outside-the-sandbox.md (assumed priority).
- W7 CI or release workflows that let P5 run code with write tokens, publish, or alter signed artifacts. Where: S7.
  Why: release artifacts are signed and reproducible (docs/verification.md).

## Not wanted

- N1 Vulnerabilities in third-party dependencies already tracked upstream. Reason: handled upstream.
  Source: SECURITY.md "Out of scope".
- N2 Findings that require an already-compromised host or physical access. Reason: out of scope.
  Source: SECURITY.md "Out of scope".

## Validation

- V1 A false-negative finding (W1) names the input or condition, the code path that turns it into a pass, and the
  guarantee (G-1 to G-6 in docs/web/reference/guarantees.md, or `window_complete`) that it defeats.
- V2 A host-escape finding (W2) names the field of the suite, ruleset or spec, and the command that runs in the
  host namespace with it.
- V3 Owners check findings with `make test-blind` and the unit tests under `tests/`; namespace tests need root (assumed).

## Surfaces

### S1 CLI suite runner and request models

- paths: `nse/cli/**`, `nse/models/test_request.py`, `nse/models/network_config.py`, `nse/models/experiment_report.py`
- reached by: P4, P6
- input: suite file (YAML via `yaml.safe_load`, or JSON), rules, packet specs, network addresses, `--report-dir`
- invariants:
  - I1 Suite files are parsed with `yaml.safe_load`. Enforced: `nse/cli/runner.py` `load_suite`.
  - I2 The runner exits non-zero when the number of observed verdicts differs from the number expected.
    Enforced: `nse/cli/runner.py` (G-5; tests in `tests/test_runner_logic.py`).
  - I3 Packet protocol is one of tcp/udp/icmp and IP fields are validated addresses. Enforced:
    `nse/models/test_request.py` `PacketSpec`.
- sinks: generated Scapy script, `nft -f`, report files written as root

### S2 Namespaces, rules, injection and cleanup

- paths: `nse/core/netns_controller.py`, `nse/core/rule_engine.py`, `nse/core/scapy_injector.py`, `nse/core/naming.py`, `nse/core/resource_registry.py`, `nse/core/resource_network.py`, `nse/core/host_firewall.py`, `nse/core/paths.py`, `nse/core/environment.py`
- reached by: P4, P3
- input: rules text, packet specs, namespace and interface names, the state of `/run/nse` and the host's links
- invariants:
  - I4 Rules are loaded only with the namespace exec prefix; an empty namespace name is refused.
    Enforced: `nse/core/rule_engine.py` `RuleEngine.load`.
  - I5 Every external binary is resolved from root-owned system directories, never `$PATH`.
    Enforced: `nse/core/paths.py` `resolve`.
  - I6 Journal and lock files are opened with `O_NOFOLLOW` under a `0o700` directory, and a resource is removed only
    with ownership evidence. Enforced: `nse/core/resource_registry.py`.
  - I7 Commands run without a shell; `exec_argv` passes each argument unchanged. Enforced:
    `nse/core/netns_controller.py` `_run`, `_validate_argv`.
  - I8 Setup refuses an interface name in use or a subnet overlapping a host route. Enforced:
    `nse/core/resource_network.py` (assumed location).
- sinks: `ip`, `nft -f`, `nsenter`, `python -c <generated script>`, deletion of links, namespaces and routes

### S3 Oracle: trace harvesting and verdicts

- paths: `nse/core/trace_harvester.py`, `nse/core/trace_attribution.py`, `nse/core/pipeline.py`, `nse/core/verdicts.py`, `nse/core/sniffer.py`, `nse/core/mock_listener.py`
- reached by: P1 (packets and timing), P4
- input: `nft monitor trace` output, conntrack lines, captured frames
- invariants:
  - I9 Readiness and liveness canaries must be observed before a verdict is reported (G-1, G-2).
    Enforced: `nse/core/pipeline.py`.
  - I10 Unparsed trace lines are counted and any count above zero is an error (G-3).
    Enforced: `nse/core/trace_harvester.py`.
  - I11 Only a clean stop of the monitor is acceptable (G-4). Enforced: `nse/core/trace_harvester.py`.
  - I12 A stimulus trace id seen twice in one chain is an oracle error (G-6). Enforced: `nse/core/trace_attribution.py`.
  - I13 `PCAPAsserter.stop()` raises when the capture failed or the window is incomplete. Enforced: `nse/core/sniffer.py`.
- sinks: verdict lists, exit status

### S4 Sandbox processes, stimuli, receivers and streams

- paths: `nse/core/process.py`, `nse/stimuli.py`, `nse/receivers.py`, `nse/streams.py`, `nse/_agents/**`, `nse/agents.py`, `nse/models/stream.py`, `nse/models/process.py`, `nse/models/stimulus.py`, `nse/core/async_work.py`
- reached by: P1, P4
- input: process output and log files written by code in the sandbox, process identity, signals, PIDs in `/proc`
- invariants:
  - I14 A process runs only after `setpriv` applied the requested UID, GID and capabilities; a mismatch never runs
    the application. Enforced: `nse/core/process.py` `_setpriv_args`.
  - I15 Signals go only to PIDs verified to be in the sandbox namespace and process group, through pidfds.
    Enforced: `nse/core/process.py` `_send`, `_belongs`.
  - I16 Output files are created with `O_CREAT|O_EXCL`, mode `0o600`. Enforced: `nse/core/process.py`.
  - I17 A receiver log that is incomplete makes the result unknown, not absent. Enforced: `nse/receivers.py`.
- sinks: verdicts of `observe()` and `correlate()`, signals as root

### S5 Captures, parsers and window judgement

- paths: `nse/formats/**`, `nse/models/capture_report.py`, `nse/models/_pcap_report.py`, `nse/models/clock.py`, `nse/models/trace_event.py`, `nse/classifier.py`, `nse/ordering.py`, `nse/exposure.py`, `nse/core/beacons.py`, `nse/core/probe_packets.py`
- reached by: P2, P1
- input: PCAP bytes, frames on the wire (beacons, DNS, STUN), clock marks
- invariants:
  - I18 A window is complete only when every expected beacon is present. Enforced:
    `nse/models/capture_report.py` `window_complete`.
  - I19 A packet the classifier cannot read is `unparsed` and counts as inconclusive. Enforced: `nse/classifier.py`.
  - I20 `exposure()` fails on any frame no declared `Allowance` covers, even when the capture cannot vouch.
    Enforced: `nse/exposure.py`.
- sinks: `window_complete`, `between()`, verdicts of `ordering()` and `exposure()`

### S6 Virtual machines

- paths: `nse/vm.py`
- reached by: P1 (the guest), P4
- input: guest-agent replies over virtio-serial, QMP replies, image files and checksum lists
- invariants:
  - I21 A base image is booted only after its checksum is verified. Enforced: `nse/vm.py` `verify_image`.
  - I22 Guest-agent replies are bounded in size. Enforced: `nse/vm.py` `_MAX_REPLY`.
- sinks: files copied from the guest to the host, capture reports

### S7 Build, CI and release

- paths: `.github/workflows/**`, `Dockerfile`, `Makefile`, `make/**`, `scripts/**`, `pyproject.toml`, `requirements*.txt`
- reached by: P5
- input: pull request content
- invariants:
  - I23 Workflows declare `permissions:` explicitly. Enforced: `.github/workflows/*.yml`.
- sinks: release publishing, docs deploy token, signed artifacts

## Global invariants

- G1 Nothing NSE runs as root changes the host's nftables ruleset, or a sysctl other than those of the interfaces it
  creates. Enforced: `nse/core/rule_engine.py`
  (namespace exec prefix), `nse/core/netns_controller.py`.
- G2 No external command runs through a shell or a `$PATH` lookup. Enforced: `nse/core/paths.py` `resolve`.
