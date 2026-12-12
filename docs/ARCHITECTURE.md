# Network Sandbox Engine (NSE) - Technical Architecture

## 1. System Goal

The Network Sandbox Engine (NSE) provides an isolated, deterministic testing environment for `nftables` firewall rulesets.

Unlike userspace packet filtering simulators, NSE leverages the actual Linux kernel network stack via Network Namespaces (`netns`) and Virtual Ethernet pairs (`veth`) to validate and trace real packets through real kernel code paths. This guarantees full fidelity to production Linux routing and firewall behavior.

NSE ships as one thing: `network-sandbox-engine` on PyPI, a Python library plus a
CLI runner, depending only on `scapy` and `pydantic` (`pyyaml` for the `[cli]`
extra). The FastAPI + Svelte web interface that earlier versions carried was
archived in 2.1.0; it remains in git history at tag `v2.0.0`.

---

## 2. Repository Layout

```text
NetworkSandboxEngine/
|
|-- nse/                        # PyPI wheel (only this directory is packaged)
|   |-- __init__.py             # Public API: nse.__all__ (recorded in tests/data/api-3.0.0.json)
|   |-- stimuli.py              # Stimulus, observe(), observe_window(): real sockets as a chosen identity, four facts
|   |-- streams.py              # StimulusStream, correlate(): a numbered stimulus at a fixed rate
|   |-- receivers.py            # Controlled receivers: UDP/TCP echo, DNS, STUN, with a receipt log
|   |-- agents.py               # The portable agents as files, for machines without NSE
|   |-- classifier.py           # What a captured packet is, or an honest "cannot tell"
|   |-- ordering.py             # ordering(): no frame before an event in the machine under test
|   |-- exposure.py             # exposure(): every frame covered by a declared Allowance
|   |-- seeded_faults.py        # Break a ruleset on purpose and require the oracle to notice
|   |-- vm.py                   # QEMU guests: verified images, control off the network, NIC capture
|   |-- _agents/                # Stdlib programs run in a namespace or another machine (stimulus, receiver, beacon, shape)
|   |-- formats/
|   |   |-- beacon.py           # Beacon frame format, clocked beacons and their follow-ups
|   |   |-- ip.py               # A captured frame's IP shape, read from its bytes
|   |   `-- pcap.py             # Classic pcap reading that refuses structural damage
|   |-- core/
|   |   |-- probe_packets.py    # Probe IDs, DNS/STUN/QUIC/ICMP bytes, finding a probe in a capture
|   |   |-- beacons.py          # Non-IP beacon frames that prove a capture saw a window
|   |   |-- naming.py           # Uniform netns/veth derive_names() and sweep rules
|   |   |-- host_firewall.py    # Warns when the host's input hooks may filter the host endpoint
|   |   |-- netns_controller.py # Namespace lifecycle, veth wiring, and startup sweep
|   |   |-- process.py          # Managed processes: verified identity, trees, namespace sweep
|   |   |-- resource_registry.py # Private journals, owner leases and coordinated recovery
|   |   |-- resource_network.py # Kernel identity and ownership marker verification
|   |   |-- scapy_injector.py   # L2/L3 packet forging and injection
|   |   |-- sniffer.py          # PCAPAsserter (confirmed-ready capture, optional bounded PCAP output)
|   |   |-- pipeline.py         # One experiment, two entry points: run_test_pipeline() / _report()
|   |   |-- environment.py      # Versions of NSE, Python, dependencies, kernel and tools
|   |   |-- verdicts.py         # One verdict per stimulus, shared by the CLI and the report
|   |   |-- rule_engine.py      # nft load / validate / trace-arm (prerouting, optionally output)
|   |   |-- trace_harvester.py  # nft monitor trace parser and readiness probe
|   |   |-- trace_attribution.py # Attribute traces before NAT, keeping responses and background events
|   |   |-- paths.py            # Trusted resolution of the binaries NSE runs as root
|   |   |-- async_work.py       # Finish thread work before propagating cancellation
|   |   `-- mock_listener.py    # TCP/UDP echo daemons, started managed and confirmed bound
|   |-- models/
|   |   |-- artifacts.py        # ArtifactEntry, SHA-256 hashing, atomic report writes
|   |   |-- capture_report.py   # CaptureReport: what a capture could see, saw, and how it ended
|   |   |-- clock.py            # ClockMap, EventMark: a sender's clock placed on the capture's
|   |   |-- fact.py             # UNKNOWN: a fact the instrument cannot vouch for
|   |   |-- network_config.py   # Dual-stack addresses for topologies
|   |   |-- stream.py           # A stream of stimuli and the fate of each attempt
|   |   |-- experiment_report.py # ExperimentReport: input, environment, result, observations, run
|   |   |-- process.py          # ProcessIdentity, EffectiveIdentity, ProcessResult
|   |   |-- stimulus.py         # StimulusResult, Receipt, ReceiptLog, Endpoint
|   |   |-- test_request.py     # PacketSpec, TestRequest, TopologyType
|   |   `-- trace_event.py      # TraceEvent model
|   `-- cli/
|       `-- runner.py           # nse-runner CLI entrypoint (YAML/JSON)
|
|-- examples/                   # Complete experiments, run by tests/test_examples.py
|
|-- tests/
|   |-- test_netns.py             # Legacy unit suite (namespaces, injection, models)
|   |-- test_engine_internals.py  # Rule engine, controller, injector, listeners
|   |-- test_trace_harvester.py   # Read-loop terminal states and blindness detection
|   |-- test_trace_parser.py      # Golden-file corpus for the trace parser
|   |-- test_runner_logic.py      # Pure decision logic of the CLI runner
|   |-- test_runner_cli.py        # Runner exit codes with the pipeline stubbed
|   |-- test_pipeline_unit.py     # Canary contract with every boundary stubbed
|   |-- test_docs_examples.py     # The YAML in the docs must parse
|   |-- test_oracle_e2e.py        # Privileged e2e oracle integration tests
|   `-- fixtures/nft_trace/       # Golden `nft monitor trace` corpus
|
|-- pyproject.toml              # Build config (packages only nse/)
|-- Makefile                    # Development & local CI automation
`-- conftest.py                 # sys.path root injection for pytest
```

### Architectural Boundaries

Enforced by `import-linter` contracts in `make lint`:

- `nse.core` and `nse.models` must not import `nse.cli` - the engine cannot
  depend on the CLI that drives it.
- `nse.models` must not import the engine - models stay a leaf.

`pydantic` is a mandatory core dependency of `nse/`.

---

## 3. Component Reference

### 3.1 `NetnsController` (`nse/core/netns_controller.py`)

Manages the full lifecycle of network namespaces.

- `create_netns(name)` / `destroy_netns(name)`: namespace creation and verified ownership teardown, with three deletion attempts. An unowned or replaced resource is preserved; failed deletions keep their journal records.
- `startup_sweep()`: recovers only validated abandoned ownership journals whose owner lock is available. Prefix matches are diagnostic, never authorization to delete. Journals are private, scoped to the current network namespace and coordinated across processes. See [Namespace lifecycle](web/explanation/namespace-lifecycle.md).
- `create_veth_pair(ns, host_iface, peer_iface, host_ip, peer_ip)`: veth creation, peer assignment into the namespace, IP configuration, and link-up.
- `create_namespace(name, host_ip, peer_ip, *, isolated_host=False)`: the simple topology as an async context manager yielding a `NamespaceSandbox`. With `isolated_host=True` the host end lives in `nsh_<name>` (`sandbox.ext_netns`) and `sandbox.host` runs programs there; otherwise the host's nftables ruleset is read once per process and a warning is logged if an `input` hook may filter traffic to `host_ip` (`host_firewall.py`).
- `create_gateway_topology(...)`: three-namespace setup (Host, Router, Server) with dual-stack IPv4/IPv6, sysctl forwarding, and static routes.

### 3.2 `RuleEngine` (`nse/core/rule_engine.py`)

Handles compilation and injection of `nftables` rulesets with enforced subprocess timeouts.

- `validate(rules_text)`: dry-run using `nft --check -f <file>`. Raises `RuleValidationError` on failure with line-level details.
- `load(rules_text, netns)`: loads rules into a specific namespace and prepends `meta nftrace set 1` to arm kernel tracing.
- `RuleEngine(trace_output=True)` also arms tracing in the `output` hook (priority -350), so traffic a process generates inside the namespace is traced too.

### 3.3 `TraceHarvester` (`nse/core/trace_harvester.py`)

Parses `nft monitor trace` output into structured `TraceEvent` objects, and makes
every way it can stop seeing observable.

- `state` (`HarvestState`): why the read loop ended - `STOPPED` (we asked),
  `CLEAN_EOF` (the monitor died on its own), `TIMEOUT`, or `ERROR`. Only
  `STOPPED` is acceptable. These were previously indistinguishable: all four
  pushed the same `None` sentinel.
- `unparsed_trace_lines`: lines that look like trace output but that no pattern
  matched. Any value above zero means the parser does not understand this
  kernel's format, and is reported as an oracle error rather than a debug log.
- `health_errors()`: the reasons this harvester cannot be trusted, which the
  pipeline turns into `error` events.
- `wait_for_event(timeout)`: resolves only once the kernel has actually delivered
  a parsed event. This is the readiness proof the canary probe uses.
- `prove_ready(send, predicate)`: sends a canary until one of its own trace
  events comes back, and returns a `TraceReadiness` whose `without(events)`
  removes the canary's traces. `stimuli.trace_ready()` uses a stimulus as the
  canary.
- `wait_ready(timeout=2.0)`: signals that *this process* is reading. Retained for
  diagnostics and explicitly **not** sufficient to conclude that a later packet
  will be observed - it fires before `nft monitor trace` has subscribed to the
  kernel.
- `extend_deadline(seconds)`: pushes the inactivity deadline out. The read loop
  polls its deadline so an extension takes effect mid-read; a fixed deadline
  previously truncated long runs silently.
- `aclose(timeout)`: stops the monitor and drains the read loop without
  cancelling it mid-line, so the state it returns is trustworthy.
- Supports an optional `on_event` callback for synchronous event collection alongside queue streaming.

### 3.4 `run_test_pipeline` (`nse/core/pipeline.py`)

Main orchestrator function:

```python
async def run_test_pipeline(
    request: TestRequest,
    controller: NetnsController | None = None,
    queue: asyncio.Queue[TraceEvent | None] | None = None,
    run: TestRun | None = None,
) -> list[TraceEvent]
```

`run_test_pipeline_report(..., timeout=None) -> ExperimentReport` runs the same
experiment (`_execute`) and returns the full report instead of the event list;
it records errors by stage instead of raising, and can stop a run at a deadline.

Executing:

1. Network topology setup
2. Mock listener spawning (one per injected `dst_port`)
3. Ruleset loading & kernel trace arming
4. Trace harvester startup
5. **Readiness canary** - a probe packet is injected and re-injected until its
   own kernel trace event is observed. If it never is, the run emits an oracle
   error and the test packets are never injected: no verdict from a blind
   monitor would be evidence of anything.
6. Sequential packet injection, extending the trace deadline after each packet
7. **Liveness canary** - a second probe after the last test packet, proving the
   monitor was still watching. A miss means the verdict stream is truncated.
8. Conntrack polling, harvester close, and health check
9. Full resource teardown in a `finally` block

Canary trace ids are stripped from the returned event list, so probes never
appear in a caller's verdict stream. See
[The Verdict Oracle](web/explanation/deterministic-oracle.md).

### 3.5 Stimuli and receivers (`nse/stimuli.py`, `nse/receivers.py`)

Traffic for `output`-hook rules has to come from a socket owned by the identity
under test, so these run as programs inside the namespace rather than as
injected frames.

- Each stimulus and receiver is a standard-library script in `nse/_agents/`,
  run as `python -I -S -c <source> <json plan>` through `run_process()` /
  `start_process()`, so identity, timeouts and process-tree cleanup are those
  of managed processes. The script prints one JSON report (stimulus) or JSON
  lines (`ready`, then one `receipt` per arrival, numbered from 1).
- `StimulusResult.outcome` is one of `sent`, `answered`, `no_reply`,
  `refused`, `could_not_run`, never folded together. Failing to create or
  bind the socket is `could_not_run`, because no packet can have been produced.
- Every stimulus carries a probe ID; a bare SYN binds its own source port
  instead. `nse/core/probe_packets.py` builds the bytes and finds a result's
  request and reply in a capture.
- A receiver's log is complete only if every sequence number arrived, no
  output was dropped and it was stopped rather than exiting on its own.
- `observe()` runs one stimulus inside one `PCAPAsserter` window and reports
  `on_wire`, `received` and `reply_on_wire` as `True`, `False` or
  `nse.UNKNOWN` (the instrument cannot vouch for the absence). `Observation.contradictions()`
  names combinations that mean an instrument is blind. With `canary=`, an
  absence is `False` only if the canary sent after the stimulus was seen in the
  same window; `observe_window()` runs several stimuli in one window, and
  `nat=True` recognises a probe after its destination was rewritten.
- `StimulusStream` runs one program that sends a stimulus once per period, each
  attempt with its own sequence number and probe ID. `correlate()` joins its
  log with a capture and a receiver's log, and reports gaps longer than
  `max_gap_periods` as an inconclusive window.
- Beacons (`nse/core/beacons.py`) are EtherType `0x88B5` frames sent through
  `AF_PACKET` at a known moment; a `CaptureReport` with an expected beacon
  missing is not `window_complete`.
- Clocked beacons from the beacon agent give a `ClockMap` from another
  machine's `CLOCK_BOOTTIME` to the capture's clock. `ordering()` uses it to
  place an event mark and fails on any frame read before it; `exposure()`
  fails on any frame no declared `Allowance` covers. Both are inconclusive,
  never a pass, when the capture cannot vouch for the window.
- `nse.vm` runs a QEMU guest from a verified image, with its control channel
  off the guest's network, and captures its NIC from outside the guest with
  `filter-dump`, bracketed by beacons sent from inside it.

---

## 4. Network Topologies

### 4.1 Simple (Host - Sandbox)

```text
  Root (Host) Namespace              Sandbox Namespace ("nse_XYZ")
+------------------------+          +------------------------+
|  iface: vhr-XYZ        |          |  iface: vrh-XYZ        |
|  IPv4: 10.0.0.1/24     |<- veth ->|  IPv4: 10.0.0.2/24     |
|  IPv6: fd00::1/64      |          |  IPv6: fd00::2/64      |
+------------------------+          +------------------------+
```

`XYZ` is an 11 character digest of the test ID (see
[Namespace Lifecycle](web/explanation/namespace-lifecycle.md)). Addresses shown
are the defaults; `TestRequest.network` overrides them so that runs can coexist.

Traffic from the sandbox to the host end is local input for the host namespace
and crosses the host's firewall. `create_namespace(..., isolated_host=True)`
replaces the root namespace on the left with `nsh_<name>`, so no host rule is on
the path:

```text
  Host endpoint ("nsh_<name>")       Sandbox Namespace ("<name>")
+------------------------+          +------------------------+
|  iface: vhr-XYZ        |          |  iface: vrh-XYZ        |
|  IPv4: 10.0.1.1/24     |<- veth ->|  IPv4: 10.0.1.2/24     |
|  IPv6: fd00::1/64      |          |  IPv6: fd00::2/64      |
+------------------------+          +------------------------+
```

### 4.2 Gateway (Host - Router - Server)

```text
   Host (Root)             Router Netns ("nsr_XYZ")             Server Netns ("nss_XYZ")
+--------------+          +--------------------------------+     +--------------+
| vhr-XYZ      |<- veth ->| vrh-XYZ  (10.0.1.2/fd00:1::2) |     | vsr-XYZ      |
| 10.0.1.1     |          |                                |<- veth ->| 10.0.2.2     |
| fd00:1::1    |          | vrs-XYZ  (10.0.2.1/fd00:2::1)  |     | fd00:2::2    |
+--------------+          +--------------------------------+     +--------------+
```

---

## 5. Security and Isolation

- **Namespace Isolation**: Rulesets are confined to isolated network namespaces identified by per-test UUIDs. `RuleEngine.load()` refuses an empty namespace name, so a missing argument cannot fall through to the host firewall.
- **No listening surface**: NSE runs as root because `ip netns` and kernel tracing require it, but it opens no socket, port or RPC endpoint. It is invoked, it measures, it exits. The web server that ran in-process as root in 2.0.0 was removed in 2.1.0.
- **Owned teardown and recovery**: teardown removes verified owned links before namespace names. Startup recovery acquires an inactive owner's lease and verifies kernel markers/identities before deletion. Uncertain ownership and failed cleanup remain recorded; deleting a namespace name does not terminate processes holding that namespace.
- **Pre-Validation**: `nft --check` runs before any `load()` call, preventing malformed rulesets from reaching the kernel.
