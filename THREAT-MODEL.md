# Threat model: Network Sandbox Engine (NSE)
<!-- threat-model-format: 1 -->

## System

NSE is a Python library and a CLI (`nse-runner`) that tests nftables rulesets inside ephemeral Linux network
namespaces, injects packets with Scapy, runs real processes as a chosen UID/GID in the sandbox, captures traffic,
and reports verdicts. It runs as root on a developer machine or a CI runner, for the duration of one run; it opens
no listening socket on the host. `nse.vm` drives QEMU guests without root; a guest's default NIC is QEMU's user
networking, which reaches the network and the host's loopback, and `nics=["user,restrict=on"]` isolates it. Tests, benchmarks, examples, docs and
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
  those files. Trusted for: defining tests that run inside the sandbox namespaces, and what they expect. Not
  trusted for: changing the host network namespace (SECURITY.md, scope item 2), reading host files as root (why
  `include` is refused), or running code as root outside the sandbox.
- P5 Contributor to the repository: opens pull requests. Controls: PR content that CI workflows run. Trusted for:
  nothing beyond CI with a read-only token and no secrets.
- P6 Operator: invokes NSE as root, chooses the suite and the report directory, or writes the Python program that
  calls the library (its API arguments and callbacks, the programs it runs in the sandbox). Trusted.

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
  output, guest-agent replies, process identity. Where: S4, S5, S6. Why: turns a leak into a pass (SECURITY.md scope item 1).
- W4 Local privilege escalation from P3 or P1 to root: binary resolution, temp files, journal or lock paths,
  signals sent to the wrong PID, files written as root in a directory another user controls. Where: S2, S4, S1.
  Why: NSE runs as root.
- W5 Cleanup that deletes a host resource NSE does not own, or keeps one it should remove. Where: S2.
  Why: docs/web/explanation/namespace-lifecycle.md "Setup refuses to start rather than shadow anything".
- W6 A malformed PCAP or beacon from P2 that makes the reader report a complete window, or that exhausts memory
  despite the bounded-memory claim. Where: S5. Why: docs/web/how-to/observing-outside-the-sandbox.md "Memory stays bounded with `keep`".
- W7 CI or release workflows that let P5 run code with write tokens, publish, or alter signed artifacts. Where: S7.
  Why: release artifacts are signed and reproducible (docs/verification.md).

## Not wanted

- N1 Vulnerabilities in third-party dependencies already tracked upstream. Reason: handled upstream.
  Source: SECURITY.md "Out of scope".
- N2 Findings that require an already-compromised host or physical access. Reason: out of scope.
  Source: SECURITY.md "Out of scope".
- N3 A sandboxed process that outlives the teardown through a user namespace of its own, or signals a later run
  that uses the same UID. Reason: accepted risk, it gains no privilege. Source: SECURITY.md "Accepted risks".
- N4 The probe ID or token on the command line of an agent that the user starts on another machine. Reason:
  accepted risk; NSE's own launch does not have it. Source: SECURITY.md "Accepted risks".
- N5 An image swapped between `verify_image()` and QEMU's open by the same user or root. Reason: accepted risk,
  they could change NSE itself. Source: SECURITY.md "Accepted risks".
- N6 A sandbox subnet that only the host's default route covers is accepted. Reason: refusing it would refuse every
  subnet; only private ranges are allowed. Source: `nse/models/network_config.py`.
- N7 What the operator (P6) does with the Python API to their own host. Reason: trusted principal, already root.
  A default or a documented use that is unsafe is still wanted. Source: principal P6.

## Validation

- V1 A false-negative finding (W1) names the input or condition, the code path that turns it into a pass, and the
  guarantee (G-1 to G-6 in docs/web/reference/guarantees.md, or `window_complete`) that it defeats.
- V2 A host-escape finding (W2) names the field of the suite, ruleset or spec, and the command that runs in the
  host namespace with it.
- V3 Check a finding with a unit test under `tests/` (`make test`, no root) that fails on the current code. When
  it needs a real kernel, use `make oracle-test` and `make test-blind`; both need root, so run them in a
  disposable container or VM.

## Surfaces

### S1 CLI suite runner and request models

- paths: `nse/cli/**`, `nse/models/test_request.py`, `nse/models/network_config.py`, `nse/models/experiment_report.py`, `nse/models/artifacts.py`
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

- paths: `nse/core/netns_controller.py`, `nse/core/rule_engine.py`, `nse/core/scapy_injector.py`, `nse/core/naming.py`, `nse/core/resource_registry.py`, `nse/core/resource_network.py`, `nse/core/host_firewall.py`, `nse/core/paths.py`, `nse/core/environment.py`, `nse/core/utils.py`
- reached by: P4, P3
- input: rules text, packet specs, namespace and interface names, the state of `/run/nse` and the host's links
- invariants:
  - I4 Rules are loaded only with the namespace exec prefix; an empty namespace name is refused.
    Enforced: `nse/core/rule_engine.py` `RuleEngine.load`.
  - I5 Every external binary that NSE itself chooses is resolved from root-owned system directories, never `$PATH`.
    Enforced: `nse/core/paths.py` `resolve`. The program a caller gives to `exec_argv()` is looked up on `$PATH`.
  - I6 Journal and lock files are opened with `O_NOFOLLOW` under a `0o700` directory, and a resource is removed only
    with ownership evidence. Enforced: `nse/core/resource_registry.py`.
  - I7 Commands run without a shell; `exec_argv` passes each argument unchanged. Enforced:
    `nse/core/netns_controller.py` `_run`, `_validate_argv`.
  - I8 Setup refuses an interface name in use or a subnet overlapping a host route. Enforced:
    `nse/core/netns_controller.py` `_preflight`.
  - I24 A ruleset that uses `include` is refused before nft reads it. Enforced: `nse/core/rule_engine.py` `_checked`.
  - I25 The host end of a sandbox link ignores Router Advertisements, or the setup fails. Enforced:
    `nse/core/netns_controller.py` `_ignore_router_advertisements`.
- sinks: `ip`, `nft -f`, `nsenter`, `python -c <generated script>`, deletion of links, namespaces and routes

### S3 Oracle: trace harvesting and verdicts

- paths: `nse/core/trace_harvester.py`, `nse/core/trace_attribution.py`, `nse/core/pipeline.py`, `nse/core/verdicts.py`, `nse/core/sniffer.py`, `nse/core/mock_listener.py`, `nse/seeded_faults.py`, `nse/models/fact.py`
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
  - I26 An agent refuses to run while another process traces it. Enforced: `nse/_agents/**` (`TracerPid`).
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
  - I27 With `max_file_bytes`, no file that QEMU writes for the guest grows past it; the default has no limit.
    Enforced: `nse/vm.py` (`RLIMIT_FSIZE`).
- sinks: files copied from the guest to the host, capture reports

### S7 Build, CI and release

- paths: `.github/workflows/**`, `Dockerfile`, `Makefile`, `make/**`, `scripts/**`, `pyproject.toml`, `requirements*.txt`, `tools/**`, `.clusterfuzzlite/**`
- reached by: P5
- input: pull request content
- invariants:
  - I23 Workflows declare `permissions:` explicitly. Enforced: `.github/workflows/*.yml`.
  - I28 No workflow uses `pull_request_target`; the one `workflow_run` trigger runs after a tag that only the
    maintainer can push. Enforced: `.github/workflows/*.yml`, checked by zizmor.
  - I29 The signing job takes nothing but `sbom.json` from the job that runs third-party tools. Enforced:
    `.github/workflows/release.yml`.
- sinks: release publishing, docs deploy token, signed artifacts

## Global invariants

- G1 Nothing NSE runs as root changes the host's nftables ruleset, or a sysctl other than those of the interfaces it
  creates. Enforced: `nse/core/rule_engine.py`
  (namespace exec prefix), `nse/core/netns_controller.py`.
- G2 No external command runs through a shell, and none that NSE itself chooses through a `$PATH` lookup.
  Enforced: `nse/core/paths.py` `resolve`, `nse/core/netns_controller.py` `_validate_argv`.
