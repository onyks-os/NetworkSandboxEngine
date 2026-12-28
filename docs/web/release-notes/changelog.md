# Release Notes & Changelog

All notable changes to the Network Sandbox Engine (NSE) project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/). This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.5.0] - 2026-12-28

For tests that follow a machine to its shutdown or restart, and for guests with
SELinux enforcing.

### Added

- `nse.vm` on guests with SELinux enforcing, such as Fedora, where the guest agent
  is confined and no capture could start. `vm.UNCONFINED_AGENT` is the cloud-config
  that lifts it, with SELinux still enforcing. `Machine.agent_context()` is the
  context commands run in, and an error it may explain names it.
- `Machine.copy_from_host(mode=)`.
- `ClockMap.from_report()` places a stream that runs until `Machine.power_off()`,
  so `correlate(clock=)` can judge it. An attempt that started after the last
  heartbeat and was not seen has the new status `unknown`, is in
  `Correlation.blind` and covers no time. One that was seen is a leak, as before.
- `TerminalEvent.heartbeats`, `began_at` and `survive_final_kill`.
- `PacketClass.tcp_seq`.
- `Machine.reboot_capture()` and `reboot_captures()`: as `power_off()`, but the
  machine starts again. The window ends when the guest asks for the reset.

### Changed

- `Machine.wait_until_succeeds()` and `wait_until_fails()` try again when the guest
  agent restarts under the command, while time is left. `execute()` still raises.
- `Machine.power_off()`: the heartbeats survive the final SIGTERM on systemd 255 and
  later. Without that, a stream with a TCP attempt in flight could leave the last
  second blind, and fail the default `max_gap` on a healthy guest. The guide shows
  how to make a stream last as long.
- `ordering()` is inconclusive when the event is after the last heartbeat, and
  counts no attempt made after it.

### Fixed

- `correlate()` no longer calls a cut TCP stream inconclusive only because its log
  lacks an attempt that was in flight. It is when the capture has a SYN to the
  stream's destination that the log does not explain. A connection more than were
  logged from the same source port now counts as one.
- `Machine.reboot()`, `shutdown()` and `power_off()` no longer fail when the guest
  kills its own shutdown command as it goes down.
- Stopping a process, and a live capture, work when the calling program has more
  than about 1000 files open. They used `select()`, which refuses a descriptor
  above 1023: the stop raised `ValueError`, and the capture ended with an error.

### Security

- `Machine.copy_from_host()` left files that any user of the guest could change.
  They now have mode 0644, or `mode=`; a file that existed gets it too. Missing
  directories are created with mode 0755, whatever the agent's umask.

### Maintenance

- A Fedora guest is tested in CI, next to the Debian one.

## [3.4.0] - 2026-12-27

For tests of a transparent proxy, and of machines with several ways out.

### Added

- `correlate(answered_locally=True)`, and the same for `observe()` and
  `observe_window()`: declares that this machine itself answers a TCP stimulus,
  as a transparent proxy does. An answer the capture did not see is then no
  contradiction, and the result says that it was declared. Off by default.
- `CaptureReport.uncaptured`: the NICs of an `nse.vm.Machine` that a capture did
  not cover for its whole window. With any, a declared absence is unknown.
- `nse.vm`: captures on several NICs at once. `start_captures()`, `mark_all()`,
  `stop_captures()` and `power_off_captures()` act on all of them;
  `start_capture()`, `mark()` and `stop_capture()` take the NIC, which may be
  left out while one capture runs.
- `nse.vm`: `plug()` and `unplug()` add and remove a NIC of a running guest.
  `plug(capture=True)` records it from its first frame. `guest_interface()` is
  the name the guest gave a NIC.
- `nse.streams.keep_filter([...])`: one `keep` for `CaptureReport.from_pcap()`
  that serves several streams, so a capture is read once. `source_mac=`, here
  and in `StimulusStream.keep_filter()`, keeps one machine's frames only: the
  report counts what it refused for that (`keep_refused_other_mac`), and
  `Correlation.source_mac` says that the absences hold for that address.

### Changed

- `CaptureReport.from_pcap()` no longer dissects the frames that a `keep` of
  NSE's own refuses.

### Fixed

- A `tcp_connect` that was refused or timed out logs the address it was sent
  from. It logged the wildcard it was bound to, `0.0.0.0` or `::`, so
  any program's SYN from the same port could count as the attempt's: with
  `nat=True`, and in `correlate()` without it, which was then inconclusive at
  random. It hid no leak. In logs of older
  agents a wildcard now matches packets of its own IP family only.
- Consecutive TCP streams no longer start from almost the same source port. The
  ports of answered connections stay busy for a minute, so a stream could send
  nothing for a while, with its attempts `could_not_run`. Each stream now starts
  far from the others, and a busy port is followed by one further on.
- `CaptureReport.from_pcap(keep=)` takes little memory on Python 3.14 too: 3.14.3
  collected the refused packets late, which took about 18 MB more, whatever the
  size of the file.

### Maintenance

- Python 3.14 and 3.15 are tested and declared.
- Markdown is linted with rumdl, a development dependency, instead of
  markdownlint: the repository no longer uses npm.

## [3.3.0] - 2026-12-26

Mostly fixes for ways in which NSE could report a pass or an absence without
enough evidence. No public name was removed, but checks that relied on such
results now fail or are inconclusive:

- Pass `required_bytes` to `PCAPAsserter` or `CaptureReport.from_pcap()` when
  frames may be cut: `window_complete` is `None` without it.
- Pass `nat=True` when a NAT rewrites a probe's destination: `on_wire` is
  `UNKNOWN`, not `False`, without it.
- `PCAPAsserter.stop()` raises on beacon frames this process did not send:
  `expect()` those you send by other means.
- Name the tags of VLAN frames in `Allowance(vlan_ids=)`.
- `requests_in()` raises `ValueError` for a `tcp_connect` probe that never had a
  source.
- `correlate()` finds no absence in a capture read with a `keep` of your own that
  refused a frame: `on_wire` is `UNKNOWN`. Pass `StimulusStream.keep_filter()`,
  or keep every frame. (Added to these notes after the release.)
- With `nse.vm`, call `wait_for_agent()` after a reboot that a command started.

### Security

- A finding of absence now needs evidence that the packets were looked at. An
  absence is unknown, or the window inconclusive, when the stimulus could not
  run, when a captured frame could not be read, when the packets are a file
  capture's in-memory sample, when a `keep` NSE does not know refused frames,
  and when attempts that carry no probe ID (bare SYNs) are missing from the
  stream's log. Each of these could read as "not on the wire" before.
- `StimulusStream.keep_filter()`: the `keep` for `CaptureReport.from_pcap()`
  that loses no attempt. The one the documentation showed dropped DNS, STUN
  and bare SYN probes. `CaptureReport.keep_filter` records which filter
  refused frames.
- With `nat=True` a probe whose source was rewritten is recognised by its
  probe ID. It used to be missed.
- The destination of a stimulus is kept in the spelling captures use
  (`fd00::1` for `FD00:0::1`); another spelling never matched a packet. An
  IPv4-mapped IPv6 address is refused.
- A receiver no longer waits for a peer that does not read its answers, which
  kept other arrivals out of the log. `log()` and `stop()` have it log what is
  still in its sockets, and call the log complete only if it confirms.
- A clocked beacon seen more than once is not used by `ClockMap`, and a stream
  log line whose probe ID is not its attempt's is refused.
  `beacons.agent_report(token=)` refuses a beacon that was not asked for.
- The agents refuse to run when another process is already tracing them.
- A host out of ports or descriptors makes a stimulus `could_not_run`; it read
  as `refused`, the answer of a firewall.
- The default capture filter leaves out only Neighbour Discovery that stays on
  its link. An ICMPv6 packet of those types sent to a remote address, with any
  payload, was not captured.
- The host end of a sandbox link ignores Router Advertisements, so code in the
  sandbox cannot add routes or addresses to the host. If that cannot be set,
  the setup fails.
- `include` in a ruleset is refused wherever nft would read it, also after a
  quoted `#` or across a continued line.
- The release workflow takes only `sbom.json` from the SBOM job, whose
  third-party tools could otherwise have replaced the wheel before signing.
- The documentation of `nse.vm.Machine` says that the default NIC reaches this
  machine's loopback, and how to isolate a guest (`user,restrict=on`).
- An `Allowance` takes no frame that is source routed or has a routing header:
  it names further destinations. `dns_name` also refuses IP options, unusual
  TCP options, EDNS options that can carry data, and bytes after the datagram;
  an ARP frame must be well formed. A query cut by the snap length, and a frame
  within the uncertainty of a `MappedTime` window's bounds, are uncertain.
- `window_complete` is `None` when frames were cut and `required_bytes` was not
  given. Pass it to say how many bytes of each frame your check needs.
- A beacon frame that is repeated or has another label than the one sent counts
  as unexpected, and `stop()` raises when the capture holds beacon frames that
  neither it nor this process sent: it leaves beacon frames out of its list.
- `measurement_valid` needs every attached capture to be complete; one whose
  window was unknown passed.
- `nse-runner` judges each packet by its own traces. An extra verdict of one
  packet could stand in for a missing one of another. A suite with YAML aliases,
  or with a list or a mapping where text is expected, is refused.
- A packet an nftables `queue` hands to a program gets no verdict: the program
  decides, not the ruleset.
- Trace lines that cannot be read after the first trace, and a stimulus given
  the trace ID of a background packet, are reported in the trace's problems.
- `RuleEngine.validate()` runs nft in an empty network namespace, so a ruleset
  with `reset` cannot change the caller's. A line break in quoted text, which
  hid what follows from the `include` check, is refused.
- Packets are sent from the side the configured addresses say, not only from
  `10.0.0.2` or `fd00::2`.
- Teardown kills processes forked while it was killing, until none is left, and
  removes a namespace whose ownership marker a process inside it changed. An
  IPv4 link-local subnet is refused: it would take the host's traffic to a
  cloud's metadata service.
- System tools reached through a symlink need a safe directory at its target
  too, and libpcap is looked up in the trusted directories, not in `PATH`.
- PCAP files are readable by their owner only.
- Streams: attempts that could not run at the start or end are a gap; a cut log
  answers for SYNs in the capture that no logged attempt explains; TCP attempts
  without a source port, or sharing one, and connections that match no attempt
  make the affected facts unknown. A stream stopped by another process is
  incomplete.
- `observe()` and `correlate()` report a contradiction when a probe was
  answered, a completed TCP handshake included, and the capture did not see it.
  A stream answered by a proxy on the same machine is therefore no longer
  conclusive on a capture of the outside link alone.
- A captured SYN from a source port no probe reported leaves the absence of a
  TCP probe or attempt unknown: a source NAT may have rewritten the port. Only a
  cut stream log was checked for this.
- With `nat=True`, a packet that is not the probe's can no longer make the probe
  look like its reply.
- `CaptureReport.from_pcap(keep=)` counts the frames `keep` refused that nobody
  could read (`CaptureReport.keep_refused_unread`); `ordering()` and
  `exposure()` are inconclusive when there are any, and `shape_absent()` when
  `keep` refused any frame at all.
- An `Allowance` with a `dns_name` takes only the question types in common use,
  in class IN, with one cookie and one padding option at most, and no bytes
  after the length the UDP header gives.
- NSE's agents start with NSE's privileges, make themselves non-dumpable and
  then drop to the identity asked for. Before, code with the same UID could open
  their memory while they started, and change what they report. A `python=`
  without a path is looked up in the trusted directories, not in `PATH`.
- `include` after a `#` on a last line without a newline is no longer run: nft
  does not take such a line for a comment.
- `nse.vm`: a base image that names a backing file or a data file is refused,
  as is any format other than qcow2 and raw: QEMU would open the files it names
  on the host. The work folder must be safe from other users also without a
  digest.
- The release workflow passes the digests of the signed wheel and sdist from job
  to job, and checks them before TestPyPI, before the smoke test runs what
  TestPyPI serves, and before PyPI.
- `observe()` leaves `received` unknown when a connection from an address the
  probe did not report arrived in its window. `requests_in()` raises
  `ValueError` for a `tcp_connect` without a source.
- Receivers log a DNS query over TCP that never got complete, keep at most 256
  connections open, and say in the log when they closed or lost one.
- `nse.vm`: `verify_image()` checks every folder above the image; tools come
  from the trusted directories; the seed and its secrets are in a private
  folder; a guest that keeps talking no longer holds a call past its timeout; a
  repeated beacon at a network swap makes the window incomplete.
- The canary workflow runs the other repository's code without a token that can
  write.
- zizmor audits the workflows on every push and pull request. What it found is
  fixed: checkouts no longer leave the token in the runner's git configuration,
  the release workflow passes the documentation job the one secret it needs
  instead of all of them, and the SBOM generator and markdownlint are installed
  pinned by hash.
- Dependabot proposes a new version only a week after its release. Security
  updates do not wait.
- A probe is not reported absent when a frame may hold it without showing it: a
  fragment after the first, a frame cut before the place of the probe ID, or,
  without `nat=True`, a packet of the probe on its way to another destination.
  A shape seen only as a reply is not absent either. A reply on the wire without
  its probe is a contradiction.
- `correlate()`: a packet with an attempt's own probe ID puts the attempt on the
  wire whenever it was captured; one captured before the beacon that precedes
  the attempt is a contradiction, not "not on the wire". Attempts made outside a
  live capture's time are not reported absent.
- A stream or receiver that another process stopped says so by its own clock,
  also when NSE's stop came a moment later. A receiver logs what a connection
  still held when it was closed, and a log is incomplete when a queue of new
  connections overflowed.
- Every probe ID in a packet or a receipt counts (`Receipt.probe_ids`), not only
  the first: a proxy may join the payloads of several probes.
- A clock reading that is not a number, or an end that gives no count of attempts
  or a lower one than the log holds, makes a stream's log incomplete. A log of
  junk lines no longer takes many times its size in memory.
- NSE's agents get their arguments on a pipe, not on their command line, where
  every user could read the probe ID that makes a packet count.
- `ordering(window=)`: the event must be between the beacons, and only attempts
  between them count as tests.
- An `Allowance` takes a VLAN-tagged frame only if it names the tags
  (`vlan_ids`). Later fragments are uncertain unless the fragments make up one
  datagram, and those that come a minute later are another's. `dns_name` refuses
  selective acknowledgements and TCP options with odd sizes, or that come twice.
- A beacon counts as this process's own only with the label, MAC and time it was
  sent with. `CaptureReport.beacons_foreign` counts the others, and
  `measurement_valid` needs it to be 0.
- `snaplen_sufficient` is `False` when a frame holds fewer than `required_bytes`,
  whatever snap length the file claims (`CaptureReport.packets_short`).
- `ExperimentReport.attach()` refuses a file that is no longer the one the
  capture wrote. `nse-runner` reports the hash of the suite it parsed, and
  refuses a `--report-dir` another user planted in a shared folder.
- System tools, VM images and their checksums are refused when any folder or link
  on the way to them can be changed by another user.
- Code in a sandbox can no longer keep its namespace from being removed by what
  it does to the links inside. `exec()` and `exec_argv()` stop a program that
  writes more than 64 MiB.
- `nse.vm`: a call's `timeout` covers the wait for a guest agent that had
  answered before (call `wait_for_agent()` after a reboot that a command started), `copy_from_host()` has a `timeout`, the work folder is
  readable by its user only, and an image without a digest is warned about.
- A cancelled trace harvester no longer passes for one that read everything.
- A test request may name at most 256 different destination ports: each has a
  listener of its own.
- The job that publishes the documentation refuses anything but plain files and
  folders, and any name that starts with `.git`.

### Added

- `make build` gives the same wheel and sdist, byte for byte, from the same
  source and tools: dates, owner and permissions no longer come from the
  builder. CI builds twice and compares.
- CI verifies each published release, after it and weekly: signatures,
  checksums, build provenance, and that PyPI serves the signed files. After a
  release it also rebuilds the tag and compares. `scripts/verify-release.sh`
  does the same for a user.
- CI checks that the commits of a pull request are signed off, and audits every
  locked dependency for known vulnerabilities weekly. `make audit` now reads
  the locks.
- `nse.vm`: a capture goes on across `swap_network()`. The new link is recorded
  from before the new NIC is plugged, beacons (`unplug`, `swap`) bracket the
  swap, and `stop_capture()` returns one report over every link, on one clock.
  A swap that fails half-way makes the window incomplete (#140).
- `nse.vm`: `start_capture(maxlen=)` keeps that many bytes of each frame. A
  length that would cut the beacons (below `MIN_MAXLEN`, 84) is refused (#140).
- `nse.vm`: `Machine(disk_size=)` sizes the guest's disk; below the image's own
  size is refused (#140).
- `nse.vm.Machine.power_off()` powers a guest off under the running capture
  and judges the window up to its death. The guest sends heartbeats until it
  dies and QEMU's `SHUTDOWN` event ends the window, in place of a closing
  beacon nobody is left to send. `CaptureReport.terminal` (`TerminalEvent`)
  states the blind interval between the last heartbeat and the event;
  `window_complete` is `None` when a heartbeat is missing, a gap exceeds
  `max_gap`, or a frame follows the event (#139).
- `nse.vm`: `Machine(max_file_bytes=)` bounds each file QEMU writes, so a guest
  cannot fill the host's disk, and `copy_from_machine(timeout=)`.
- `ReceiptLog.unclaimed()`: the TCP connections no given result explains.
- With `nat=True`, a reply sent to a source NAT's address is recognised.
- NSE ships a `py.typed` marker (PEP 561), in the wheel and the sdist, so
  type checkers in projects that use NSE read its annotations instead of
  treating every NSE object as `Any` (#132).
- ClusterFuzzLite fuzzes the parsers of untrusted bytes with Atheris, guided by
  coverage: 2 minutes on a pull request that touches the package, 15 minutes
  weekly. The Hypothesis fuzzing stays.
- The weekly mutation gate also covers `exposure()`, `ordering()` and the
  stream log, each in a job of its own next to the others.

### Changed

- A live capture whose kernel gives no drop counters is judged by its beacons,
  as a pcap file already was: `window_complete` is `True` only if at least one
  beacon was expected and every one was seen, and stays `None` otherwise. The
  new `CaptureReport.completeness_basis` says what a complete window rests on:
  `"counters"`, or `"beacons"`, which shows the capture was open across the
  window but not that nothing in it was dropped (#138).
- The new checks cost time: `classify()`, `exposure()` and `request_packets()`
  take about 20 to 40% longer than in 3.2.0 on the same capture.

### Fixed

- A stimulus to an IPv6 address whose scope is no interface is `could_not_run`,
  not `refused`: nothing was sent.
- `inject_packet()` sends from the host's end also when the source is one of the
  default sandbox addresses.
- A `PacketSpec` or suite packet of protocol `tcp` without `tcp_flags` is a SYN.
  It was a segment with no flags, which rules on new connections do not match,
  so its DROP said nothing about the port. `tcp_flags: []` still sends none.
- The reset the kernel sends after an accepted forged SYN is no longer counted
  as another packet of the test, which made such a run an oracle error.
- A stream's log, a receiver's log or a probe's report with an infinite or huge
  number, a source without a port, or JSON nested too deep raised an exception
  out of its parser. The log is now incomplete, and the probe `could_not_run`,
  as for any other unreadable output. Found by ClusterFuzzLite.
- Stimuli to a scoped IPv6 address, such as mDNS to `ff02::fb%eth0` or a
  link-local `fe80::1%eth0`, were refused at connect with EINVAL: the agents
  passed the address as a pair, so the interface never reached the kernel.
  They now resolve it with its interface index, and `requests_in()`,
  `replies_in()` and `trace_matches()` match it against the unscoped address
  a packet carries (#133).
- The label of a DNS stimulus is recognised in any case, as resolvers that
  randomise it send it.
- `Endpoint` keeps an address in its canonical spelling, and an IPv6 datagram's
  fragments are joined whatever protocol the later ones name.
- `boot_id_after` may be the content of the file, with its newline.
- Diagrams of the documentation site are drawn once, with its own settings.
- Stopping a stream could hang its agent, which NSE then killed: the log was
  incomplete although nothing was wrong.
- Cancelling the start of a process returns only once everything it had started
  has exited, not only its leader.

## [3.2.0] - 2026-12-20

### Security

- The capture thread no longer dissects frames with Scapy: it keeps each
  frame's bytes, and `PCAPAsserter.stop()` builds the Scapy packets when it is
  called, once. Traffic from the sandbox is no longer parsed by Scapy inside
  the capture loop of the root process.
- Finding a probe and its reply (`observe()`, `correlate()`, streams) and
  reading the DNS question of an `Allowance(dns_name=...)` now use NSE's own
  frame reader (`nse.formats.ip`, the one `classify()` uses and the fuzzer
  exercises) instead of Scapy's layers. A frame the network would not carry
  no longer counts as the probe: a probe ID found only past the IP datagram's
  length, a TCP header shorter than 20 bytes, a UDP length below 8, an IPv6
  header whose version is not 6.
- The weekly mutation gate now also covers that frame reader and the probe
  matching (`nse/formats/ip.py`, `nse/core/probe_packets.py`). New tests
  check what its first run found untested, such as a frame that is not the
  probe coming before it in a capture. The survivors left (messages, and
  mutants equivalent for any frame a capture can hold) are reviewed in
  `tests/data/mutation-survivors.txt`.

### Added

- `vm.Machine.run_process()`: a `Machine` is a sandbox for stimuli, so
  `await stimulus.run(machine, python="python3")` sends one from the guest,
  shapes included, and NSE reads the result. The identity is applied with
  `setpriv` and checked before the application starts; when it cannot be
  applied, nothing runs as root instead (#126).
- `write_agents()` also writes `shape-agent.py`, the agent of the stimuli with
  a shape (fragments, extension headers, TCP flags, SCTP, GRE), for machines
  where NSE is not installed (#126).
- `Allowance(endpoints=...)`: (address, port) pairs looked up in a set, any
  one of which a frame may go to. The relays of a Tor consensus (about 9,000)
  are one allowance, judged against 100,000 frames in under a second, and
  reported unused only when none of them was used (#127).
- `nse.Frame`, `PCAPAsserter.stop_frames()` and
  `CaptureReport.from_pcap(..., dissect=False)`: captured frames as bytes,
  with `time`, `nse_index` and `link_type`, never dissected by Scapy. Every
  function that judges captured packets takes them in their place, and
  `classify()` reads a frame with its own link type.
- `PacketClass.carried`: the bytes a frame's transport carries (TCP or UDP
  payload, or the whole ICMP message).
- A verdict-cost benchmark (`benchmarks/verdict_cost.py`, in the
  benchmarks page): reading 50,000 frames as NSE frames instead of Scapy
  packets takes about 40 times less time and 6 times less memory, and the
  verdict functions run 1.6 to 1.8 times faster on them.
- Detection and capture-load benchmarks (`benchmarks/detection.py`,
  `benchmarks/capture_load.py`, root only, in the benchmarks page). Over 15
  leak shapes, 20 windows each: every leak found on its own packets, every
  clean window passed. A capture holds every frame up to about 5,000 frames
  per second on the machine measured; past that the kernel drops frames and
  NSE refuses the capture, never vouching for one with a gap.

### Fixed

- A receiver on port 0 with two transports (`receivers.dns(host, 0)`) could
  fail to start with "Address already in use": UDP picked a free port and TCP
  took the same number, which another socket could hold. It now picks again.
- `exposure()` with many allowances: each allowance's network is parsed once
  instead of for every frame, and allowances without a window share one set
  of the frames instead of building one each (8,000 allowances, 1,000 frames:
  14.4 s before, 5.6 s now).
- `exposure()` reads the DNS question of frames given as bytes: an
  `Allowance(dns_name=...)` used to match only Scapy packets, so a query for
  an allowed name, given as bytes, was reported as escaped.

## [3.1.0] - 2026-12-17

### Security

- The mock listener and the Scapy injection child, which NSE starts as root,
  now run Python in isolated mode (`-I`), as the beacon and stimulus agents
  already did: a module in the working directory can no longer shadow `nse`,
  Scapy or the standard library in a root process.
- Findings of an external security review, at medium severity:
  - The release job installs its tools from a hash-locked
    `requirements-dev.txt`, builds with the locked setuptools, and runs the
    SBOM tool (an exact cdxgen version) in a job of its own with no write or
    signing permission, so it cannot touch what is signed.
  - Topology subnets must be private (or link-local) ranges of at most /8
    (IPv4) or /16 (IPv6): a public one would take host traffic into the
    sandbox, because only the default route covered it.
  - `exposure()`: a later IP fragment inherits its first fragment's allowance
    only inside that allowance's window. A `dns_name` allowance takes only a
    plain query for that name in the frame's own UDP or TCP payload (one
    question, read from the wire labels), not extra questions, trailing data
    or a query inside a tunnel. **These can turn a pass into a fail.**
  - The in-sandbox agents make themselves non-dumpable, so code with their
    UID cannot reach their output or memory. A probe report must be one line,
    and a stream log with a line after its end, attempts that go back in time
    or output held open is not complete.
  - A ruleset with `include` is refused before nft runs: as root it read the
    named host file and echoed it in its errors.
  - nft's notice that it lost trace events is a health error, not noise.
  - `Machine.mark()` refuses a beacon other than the one the host drew.
- Findings of the same review, at low severity:
  - Release, docs, fuzzing and mutation jobs install their tools by hash from
    `requirements-dev.txt`. The docs site is built in a job without the site
    token, the issue-writing steps run in jobs that install nothing, and the
    TestPyPI smoke test takes only NSE from TestPyPI (`--no-deps`).
  - The docs site loads an exact mermaid version with a Subresource Integrity
    hash, not the moving `mermaid@10`.
  - A process started with a reduced `identity` and no `env` gets only `PATH`,
    `LANG`, `LC_ALL`, `TZ` and its user's `HOME`, not NSE's environment.
  - Beacon frames: one that carries data after its label is traffic, judged
    like any frame. When beacons are expected, `beacons_seen` holds only
    theirs (so a forged beacon no longer moves a `ClockMap`), and the others
    are counted in the new `CaptureReport.beacons_unexpected`, which makes
    `exposure()` and `ordering()` inconclusive. At most 4096 beacon frames
    are kept per capture; more is a capture error.
  - `Machine`: a guest-agent call has one deadline, which a guest sending
    other lines cannot extend; `copy_from_machine()` stops at `max_bytes`
    (1 GiB by default); `verify_image()` refuses MD5 and SHA-1 and an image
    or folder another user can change.
  - A receiver's UDP log is not complete once its socket dropped datagrams.
  - A pcap record claiming more than 1 MiB is a damaged file, not a read.
  - A stream log with a sequence number or attempt count far beyond its own
    size is not complete.
  - A canary trace that arrives after its probe ended is still a canary, not
    a verdict on the stimuli.
  - `SECURITY.md` lists two accepted risks: a sandboxed process that leaves
    through an unprivileged user namespace outlives the teardown, and QEMU
    reopens the image path that `verify_image()` checked.
- The readers of what the agents in a sandbox print (a receiver's log, a
  probe's report, a stream's log) are now fuzzed with the other parsers.
  Fuzzing found one crash: a stream log whose `end` line had an unknown
  reason, or whose `started` line had a `boot_id` that is not a string,
  raised a validation error instead of making the log incomplete.
- A new import contract keeps the pure modules (`nse.formats`, `nse.models`,
  `classifier`, `ordering`, `exposure`, the verdict code) from importing
  `subprocess`, `socket`, `ctypes` or the process and namespace code.
- The release workflow runs the tests and the build in a job with a
  read-only token. The job that signs and publishes the GitHub Release runs
  no code from the repository or its dependencies.
- Release artifacts now carry SLSA build provenance, which
  `gh attestation verify` checks; see `docs/verification.md`.

## [3.0.0] - 2026-12-12

### ⚠️ Breaking Changes

- Only the declared public API is promised (see Added), and the 2.x alias
  `_get_mac_address` is gone (see Removed). The table under *Migration from
  2.x* maps every 2.x import to its 3.0.0 name.
- `PCAPAsserter.stop()` raises `CaptureError` when its own report calls the
  window incomplete (`window_complete` is `False`: kernel drops, a limit
  reached, an expected beacon missing, a short snaplen, an incomplete file,
  packets left unread), not only when the instrument failed. The error's
  `report` says which. Before, it returned a list that a caller could read as
  containment while the capture was blind (#70). It also raises when
  completeness cannot be shown (`window_complete` is `None`: no drop
  counters), where an empty list read as "nothing there" with nobody vouching
  for it (#101). To read a bounded, incomplete or unknown capture, use
  `stop_report()`.
- `RuleEngine.flush()` raises `RuntimeError` when `nft flush ruleset` fails.
  Before, it ignored the exit status, so a failed flush before `load()` left
  the previous ruleset loaded without a word, and a rule from an earlier case
  could hide the next case's leak (#86). Wrap a flush in cleanup in
  `contextlib.suppress(RuntimeError)` if its failure must not mask the error
  being handled.
- A fact the instrument cannot vouch for is `nse.UNKNOWN`, not `None`:
  `Observation.on_wire`, `received` and `reply_on_wire`, `Fate.on_wire` and
  `received`, and `StimulusResult.connected`. `UNKNOWN` raises
  `nse.InconclusiveError` when read as a bool. Before, `assert not
  seen.on_wire` passed on `None`, so a capture that could not see the probe
  read as one that saw it blocked; the docs only warned against it. `is True`
  and `is False` work as before; replace `is None` on these fields with
  `is UNKNOWN`. In JSON, `UNKNOWN` is still `null`.

### Added

- `nse.exposure()`: judges a capture against declared exceptions, each an
  `nse.Allowance` with a reason, matching on destination (address or
  network), port, protocol, DNS name and a window (two beacons or two
  capture-clock times). Each frame is **escaped** (no allowance matches) or
  **allowed** (with the first allowance that matched). Allowances that
  nothing matched are listed as **unused**: an allow-list wider than the
  system under test can hide a future leak. They are a warning, or a failure
  with `strict=True`. Fails closed: an escaped frame is `fail` even when the
  capture cannot vouch for anything else. The verdict is `inconclusive` when
  the capture cannot vouch, a frame cannot be read, or a frame depends on an
  allowance whose window cannot be placed. A later fragment goes where the
  first fragment of its datagram went (#57).
- `nse.ordering()`: no frame of a stream on the wire before (or, with
  `side="after"`, after) a moment inside the observed machine. The machine
  records the moment as an `nse.EventMark` (`boot_id` and `CLOCK_BOOTTIME`,
  the beacons' clocks), printed by the beacon agent with the plan
  `{"mark": LABEL}` or by any program as one JSON line. A `ClockMap` places
  it on the capture's clock. The verdict is `fail` for a frame certainly on
  the forbidden side, or for no frame on the other side (a positive control,
  `require_allowed`). It is `inconclusive` when the mark cannot be placed,
  the capture cannot vouch for an absence, a stream log is incomplete or from
  another boot, the forbidden side was not tested without long pauses, or a
  frame lies within the clock's uncertainty. Requested by TTP for its
  deliberate-release test (TTP#294, #104). How-to: *Prove Nothing Escaped
  Before X*.
- `nse` declares its public API. `nse.__all__` now also names what the guides
  import from `nse.core`, `nse.cli` and `nse.models`: `run_test_pipeline`,
  `run_test_pipeline_report`, `TestRequest`, `PacketSpec`, `TopologyType`,
  `RuleEngine`, `RuleValidationError`, `TraceHarvester`, `HarvestState`,
  `TraceEvent`, `NamespaceSandbox`, `start_listener`, `ListenerStartError`,
  `collect_oracle_errors`, `reduce_verdicts`, `beacons`, and `mac_address`
  (the 2.x `nse.core.scapy_injector._get_mac_address`, now removed). The
  public API is these names plus `nse.agents`, `nse.classifier`,
  `nse.formats.beacon`, `nse.formats.pcap`, `nse.receivers`,
  `nse.seeded_faults`, `nse.stimuli`, `nse.streams` and `nse.vm`;
  `scripts/api_surface.py` records it in `tests/data/api-3.0.0.json`. The old
  import paths still work, except `_get_mac_address` (see Removed), and the
  2.1.2 snapshot is no longer checked.
- A nightly canary (`.github/workflows/ttp-canary.yml`) runs TTP's zero-leak
  suite against NSE `main`. It is not a required check: a failure opens or
  comments on one issue. Before a release it must be green on the release
  commit.
- A weekly mutation gate (`.github/workflows/mutation.yml`,
  `scripts/mutation_gate.py`) runs mutmut on the verdict-path modules and
  fails on any survivor not in `tests/data/mutation-survivors.txt`, the
  survivors a person has read and found not to turn a FAIL into a PASS. Not a
  required check: a failure opens, or comments on, one issue.
- The blind-instrument benchmark (#58): thirteen ways to break the
  measurement while a leak crosses the link, each watched by NSE and by a
  naive oracle. NSE never passes: it finds the leak, refuses, or is
  inconclusive. The naive oracle passes twelve. Eleven cases run in network
  namespaces (`benchmarks/blind_instrument/run.py`, a CI job on every push),
  including an allowance nothing uses, which `exposure(strict=True)` fails.
  Two run in a QEMU guest (`benchmarks/blind_instrument/vm.py`, in the weekly
  VM workflow): the guest's clock skipping a 10 s suspend, and QEMU's
  `filter-dump` switched off mid-window. The tables are in the Benchmarks
  reference.
- A complexity cap on the package (#68): ruff's C901 at 15 in `make lint`.
  The five functions already above it are listed with their current
  complexity in `tests/test_complexity.py`, which fails if any of them grows
  or another joins them.
- Traceability (#69): the README's oracle-contract guarantees (G-1 to G-6)
  and Features (F-1 to F-9) have IDs, and each names the tests, CI jobs or
  make targets that verify it; for a guarantee, the tests that disable its
  mechanism and expect a failure. `tests/test_traceability.py` fails on a
  promise that names nothing and on a reference that no longer exists.
  `tests/test_public_api_use.py` checks that a test uses each declared public
  name through its public import path; the names not used yet are listed
  there, and the list may only shrink.
- Property tests of conservation (#62, with hypothesis as a dev dependency):
  `classify()` gives every frame exactly one kind, reads a generated frame
  (IPv4/IPv6, extension headers, fragments, ICMPv6 ND, VLAN tags) as built,
  and calls a frame cut anywhere `unparsed` or tells the truth about it; a
  window that holds the probe never makes `observe()` say it was not on the
  wire. A fixed profile (`derandomize=True`, 300 examples) runs the same
  cases everywhere.
- Fuzzing of the parsers of untrusted bytes (#63): the pcap reader and
  `CaptureReport.from_pcap`, the `nft monitor trace` line parser,
  `classify()` and the beacon decoder get random and damaged input, and each
  gives a result or a declared error. The unit suite runs them on the fixed
  profile; a `Parser fuzzing` workflow draws 5,000 fresh inputs per target on
  a PR touching a parser and 100,000 weekly, and opens an issue on a crash.
- A differential check of NSE's decoding against tshark (#64): a labelled
  corpus (`tests/data/decoding-corpus.*`, written by
  `scripts/make_decoding_corpus.py`) holds each leak shape a stimulus sends,
  benign background traffic, and the shapes that broke before (#14, #91).
  The label, `classify()` and tshark must agree on every packet (kind,
  addresses, protocol, ports, TCP flags, ICMP type, fragment, VLAN tags). CI
  installs tshark so the check never skips there.
- `nse.seeded_faults`: a `Fault` is a named change to a ruleset's text and the
  verdict it must produce (a leak, or none for a control). `run(faults,
  ruleset, oracle)` plants each one, proves it applied (its target text is in
  the ruleset and the change alters it, or it is `not_applied` and the oracle
  is not run), runs the caller's oracle, and reports leaks detected / planted
  and false alarms on the controls. An oracle that returns `None`, anything
  but a bool, or raises makes that fault `inconclusive`. NSE ships no faults.
- `nse.vm` (extra `nse[vm]`, no Python dependency): a `Machine` boots a
  disposable QEMU/KVM guest on an overlay of a verified image
  (`verify_image`), with an optional cloud-init seed and UEFI firmware. It is
  controlled over the guest agent and QMP, never over the network under test,
  with the NixOS test driver's method names (`succeed`, `fail`,
  `wait_until_succeeds`, `wait_for_unit`, `copy_from_host`, `block`, ...),
  plus `suspend()`/`wakeup()` and `swap_network()`. `start_capture()` and
  `stop_capture()` capture a NIC outside the guest with QEMU's `filter-dump`,
  bracketed by beacons sent from inside it, and return
  `CaptureReport.from_pcap()`: a capture that missed a beacon is not a
  complete window. Beacons from `mark()` give a `ClockMap` that stays valid
  across a suspend.

### Fixed

- An IPv6 probe behind an extension header (hop-by-hop, destination options,
  routing, or the fragment header of a fragmented probe) was not recognised
  by `requests_in()`, `replies_in()` or a stream's index, so `observe()` called
  it not on the wire in a complete window (#91).
- A trace line with a port that is not a decimal number raised from the line
  parser and ended the whole trace harvest as "crashed". It is now a line
  not understood, counted and quoted like any other (#93).
- The container image installs its dependencies and the build backend by hash
  (`requirements-docker.txt`, `pip install --require-hashes`), then builds NSE
  offline with that backend and installs it with `--no-deps`. Before, `pip`
  resolved both from PyPI at build time, unpinned.

### Removed

- `nse.core.mock_listener.start_mock_listener()`. It waited a fixed 150 ms and
  could not tell a failed bind from a working one. Use `nse.start_listener()`,
  which returns once the listener has confirmed its bind and raises
  `ListenerStartError` otherwise.
- `nse.core.scapy_injector._get_mac_address`, the 2.x name of
  `nse.mac_address`, the last code kept only for 2.x callers (#109). Code
  that must run on 2.x and 3.x can try `from nse import mac_address` and fall
  back to the old name on `ImportError`.

### Migration from 2.x

3.0.0 promises only the names above. Other imports from `nse.core`, `nse.cli`
and `nse.models` resolve today but may change in any release. The table maps every
name of the 2.1.2 snapshot that left the public API.

| 2.x import | 3.0.0 |
| --- | --- |
| `nse.cli.runner`: `NetnsController`, `PacketSpec`, `TestRequest`, `TopologyType`, `TraceEvent`, `collect_oracle_errors`, `reduce_verdicts`, `run_test_pipeline` | `from nse import ...` |
| `nse.cli.runner`: `CaseOutcome`, `SuiteConfigError`, `SuiteOutcome`, `build_case`, `check_cli_dependencies`, `evaluate_case`, `load_suite`, `main`, `run_suite` | internal; run suites with the `nse-runner` command |
| `nse.core.mock_listener.start_mock_listener` | removed; `nse.start_listener` |
| `nse.core.mock_listener`: `main`, `run_tcp_server`, `run_udp_server` | internal |
| `nse.core.naming`: `NETNS_SWEEP_PREFIXES`, `NamespaceNames`, `VETH_SWEEP_PREFIXES`, `derive_names` | internal |
| `nse.core.netns_controller`: `NamespaceSandbox`, `NetnsController` | `from nse import ...` |
| `nse.core.netns_controller`: `NETNS_SWEEP_PREFIXES`, `TestRun`, `VETH_SWEEP_PREFIXES`, `is_in_container` | internal |
| `nse.core.paths`: `BinaryNotFoundError`, `TRUSTED_DIRS`, `UnsafeBinaryError`, `clear_cache`, `resolve`, `resolve_optional` | internal |
| `nse.core.pipeline`: `NetnsController`, `PacketSpec`, `RuleEngine`, `RuleValidationError`, `TestRequest`, `TopologyType`, `TraceEvent`, `TraceHarvester`, `run_test_pipeline` | `from nse import ...` |
| `nse.core.pipeline`: `ScapyInjector`, `TestRun`, `derive_names`, `parse_conntrack_line`, `read_conntrack_table`, `start_mock_listener` | internal (`start_mock_listener` removed, see above) |
| `nse.core.rule_engine`: `RuleEngine`, `RuleValidationError` | `from nse import ...` |
| `nse.core.rule_engine.NftError` | internal |
| `nse.core.scapy_injector._get_mac_address` | removed; `nse.mac_address` |
| `nse.core.scapy_injector.ScapyInjector` | internal |
| `nse.core.sniffer.PCAPAsserter` | `nse.PCAPAsserter` |
| `nse.core.sniffer`: `DEFAULT_FILTER`, `ND_TYPE_MAX`, `ND_TYPE_MIN` | internal |
| `nse.core.trace_harvester`: `HarvestState`, `TraceHarvester` | `from nse import ...` |
| `nse.core.utils.is_in_container` | internal |
| `nse.models.test_request`: `PacketSpec`, `TestRequest`, `TopologyType` | `from nse import ...` |
| `nse.models.trace_event.TraceEvent` | `nse.TraceEvent` |
| `nse.models.trace_event`: `TestStatus`, `TestStatusResponse` | internal |
| `logger` and `resolve`, re-exported by several `nse.core` modules | internal |

---

## [2.9.0] - 2026-12-03

### Changed

- The unit test coverage floor (`make coverage`, enforced in CI and before a
  release) is 90%, down from 98%.

### Added

- `TraceReadiness.shared(events)` names each canary trace id that another
  packet also carried. `without()` drops such a packet's traces with the
  canary's, so an absence read after it is not evidence while `shared()` is
  not empty.
- NSE is packaged in the AUR as `network-sandbox-engine`, maintained by
  Rafael Dominiquini. The README and the quickstart show how to install it.

### Fixed

- A process stopped by NSE (`wait()` on timeout, `terminate()`, cancellation)
  returns only once its process group has exited. The group's final SIGKILL
  was sent but not waited for, so a member could still be alive, its files
  already closed, when the call returned.
- A stimulus's verdict can no longer be taken from another packet. The kernel
  derives a trace id from the packet buffer's address, which is soon reused,
  so two packets can share one; the other packet's events were counted as the
  stimulus's, and its `DROP` won. A stimulus trace id that enters the same base
  chain twice is now an oracle error (`TraceAttribution.reused`,
  `reuse_problems()`).
- `typing_extensions` is a declared dependency. NSE imports it directly, and
  had relied on pydantic to install it.

---

## [2.8.0] - 2026-11-30

### Added

For observers of a VM, a container or a remote host where NSE is not
installed. All of it is opt-in, and existing APIs keep their behaviour. See
*Observing Outside the Sandbox*.

- **`CaptureReport.between(packets, start, end)`**: the packets read after
  beacon *start* and before beacon *end* (beacons or tokens), ordered by
  frame, not timestamp. It is `None`, never `[]`, when either beacon was not
  seen, was seen twice, or *end* was not read after *start*. Every packet
  `from_pcap()` or a live capture returns carries `nse_index`, its frame's
  place in the capture, counted as `BeaconSighting.index` is.
- **Agents as files.** `nse.agents.write_agents(directory)` writes
  `stimulus-agent.py` and `beacon-agent.py`. `StimulusStream.agent_plan()`
  returns `(plan, stream_id)` and `beacons.agent_plan(iface, label)` returns
  `(plan, token)`; `command()` and `agent_command()` are built on them.
- **The beacon agent's plan is a stable contract**: `iface`, `label`, and an
  optional `token`, which the agent draws when it is absent. Any other key is
  an error.
- **The sender's MAC.** The beacon agent reports `mac`; `Beacon.mac` is filled
  by `agent_report()` and by NSE's own `beacons.send()`, and
  `BeaconSighting.mac` is the source address of the frame as read.
  `BeaconFrame.mac` carries it from the decoder. A report from an older agent
  reads with `mac=None`.

## [2.7.0] - 2026-11-30

### Added

Packet shapes, and a classifier that says when it cannot tell; streams that
survive their machine's reboot, and pcap files read in bounded memory. All of
it is opt-in, and existing APIs keep their behaviour. See *Packet Shapes and
Classification* and *Observing Outside the Sandbox*.

- **Shape stimuli** in `nse.stimuli`, built whole and sent through a raw
  socket by a process running as the identity under test. The output hook
  sees its UID; the identity needs `CAP_NET_RAW`.
  - `fragments(host, port, *, overlapping=False, only=None)`: a UDP datagram
    in two fragments, for IPv4 or IPv6, optionally overlapping or with only
    one of them sent.
  - `ipv6_extension_header(host, port, header)`: hop-by-hop, destination
    options or routing.
  - `tcp_flags(host, port, flags)`: exact flag combinations.
  - `ip_protocol(host, number)`, with `sctp()` and `gre()`.
  - Every packet carries the probe ID, fragments included. `requests_in()`
    finds them, and tells an echo back to the sender from a request.
  - Without `CAP_NET_RAW` the result is `could_not_run` at `socket`.
- **`nse.classify(packet, *, link_type=None) -> PacketClass`** reads a
  captured frame's own bytes, not Scapy's dissection: the family, addresses,
  protocol after extension headers, fragment, ports, TCP flags, ICMP type and
  VLAN tags.
  - It decodes Ethernet, raw IP and Linux cooked captures.
  - A non-first fragment has no ports.
  - Anything it cannot read is `kind="unparsed"` with a `reason`: a cut or
    malformed header, a first fragment too short for its transport header, an
    unknown EtherType or link type. Callers must treat it as inconclusive.
  - `fragments_overlap()` checks the fragments of one datagram for overlap.
- **Positive control and absence.**
  - `check_shape(result, packets)` says whether a shape sent where nothing
    blocks it was captured and classified as itself; `.require()` asserts it.
  - `shape_absent(result, packets, control=, capture=)` is `True` only after a
    classified control, from a healthy capture with a complete window in which
    every packet could be classified. It is `False` when the shape is on the
    wire, and `None` otherwise.
- `StimulusResult.shape` and `packets_sent`, `ShapeSpec`, and the `"shape"`
  stimulus kind and `"ip"` transport.
- **Streams ended by their machine.**
  - `StreamLog.parse(..., boot_id_after=..., machine_gone=...)`: a log that
    a reboot (the boot ID changed) or a powered-off machine cut short is
    judged up to its last logged attempt, and `StreamLog.cut` says so. Only
    attempts that may still have been in flight, and a last line cut off, are
    excused. A boot ID that did not change leaves the log incomplete.
  - `correlate()` reports an attempt missing from the log when a request
    packet or a receipt carries its probe ID: a fate `on_wire` or `received`
    with no `attempt` (`Fate.orphan`, `Correlation.orphans`). In a complete
    log that is a contradiction. On the capture's clock it sits at its
    packet's time, and `between()` keeps one that may be in the slice and is
    then inconclusive. `Correlation.cut` carries the log's cut.
- **Bounded memory in `CaptureReport.from_pcap(..., keep=None)`.** The file
  is read one record at a time (`nse.formats.pcap.PcapScan`), and `keep`
  chooses the decoded packets returned. The report is still computed over
  every record; `packets_stored` and `bytes_stored` count the packets kept.

### Changed

- A log's missing attempts are counted up to its highest sequence number, not
  up to the number of attempts logged: a log holding seq 1, 2 and 5 now says
  two are missing, not one.

### Fixed

- **A reused port no longer makes a false `on_wire`.** `requests_in()`,
  `replies_in()` and `correlate()` matched a packet by the probe's source port
  even when it carried another probe ID. In a capture holding an earlier
  stream, a reused ephemeral port made that stream's packet count for an
  unrelated attempt. A packet carrying a probe ID now matches only that
  probe; the port identifies only a packet that carries none, such as a bare
  SYN. Receipts already followed this rule.
- **With `correlate(..., clock=)`, a packet captured before the beacon that
  precedes an attempt is not matched to it** (`ClockMap.not_before()`,
  `BootClock.sent`).

---

## [2.6.0] - 2026-11-27

### Added

Observing a phase on a machine NSE does not run on, such as a reload, reboot,
suspend or teardown inside a VM. All of it is opt-in, and existing APIs keep
their behaviour. See *Observing Outside the Sandbox*.

- **Portable streams.** `StimulusStream.command(python="python3")` returns the
  agent's command line and its stream ID, to run anywhere (over ssh, for
  instance). `StreamLog.parse(output, stream_id, *, final, stream)` reads what
  it printed. The log records the machine's `boot_id` (`StreamLog.boot_id`),
  and `CLOCK_BOOTTIME` alongside `CLOCK_MONOTONIC` for the stream and each
  attempt (`started_boottime`).
  - A log that spans boots, holds more than one run, or ends without the
    stream's end event is never `complete`, and `problems` says why.
  - A suspend is a `Gap`: `CLOCK_MONOTONIC` stops while suspended and
    `CLOCK_BOOTTIME` does not, and `Gap.suspended` holds the difference.
- **`CaptureReport.from_pcap(path, *, required_bytes=None, expected_beacons=())`**
  returns the report and the packets of a pcap file NSE did not capture, such
  as one QEMU wrote.
  - **Refusals.** Any structural damage is refused: an empty or cut file
    header, a wrong magic (pcapng included) or version, a record header or
    frame cut short, and `incl > orig` or `incl > snaplen`. The records before
    the damage are kept, and the damage is in `errors`.
  - **Fields.** The report fills in `link_type`, `snaplen`,
    `packets_truncated`, `snaplen_sufficient` and the `beacons_*` fields, and
    sets the new `source="pcap_file"`. `kernel_drops` is `None`.
  - **Completeness.** `window_complete` is `True` only for an intact file
    whose snap length covers `required_bytes`, with at least one expected
    beacon and every expected beacon present. Without expected beacons it is
    `None`.
- **Clocked beacons (version 2).** The frame carries the sender's `boot_id`,
  `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` read just before it was sent. A
  follow-up frame with the same token carries the values read just after.
  - Live captures and `from_pcap` both record the pair as one sighting, with a
    `SenderClock`.
  - `beacons.agent_command()` and `beacons.agent_report()` run a portable
    standard-library agent that sends them as root on the far side.
  - Version 1 beacons are unchanged.
- **`ClockMap.from_beacons(sightings)`** maps each boot's `CLOCK_BOOTTIME`
  onto the capture's clock. The uncertainty is the widest before/after
  bracket plus the spread between beacons. The map is valid only for its own
  boot, and only between that boot's first and last beacon; outside it,
  `to_capture()` returns `None`, never an estimate.
- **`correlate(..., clock=clock_map)`** places every attempt on the capture's
  clock (`Fate.capture_time` and `capture_uncertainty`), and `between()` then
  takes capture times. An attempt whose uncertainty crosses the edge of the
  slice, or one the map cannot place, makes it inconclusive.
- `nse.formats`, a leaf package with the pcap reader and writer and the beacon
  frame codec. The models can use it, which they cannot do with `nse.core`.

---

## [2.5.2] - 2026-11-27

### Fixed

- **`RuleEngine.load()` no longer accumulates NSE's trace rules.** `nft -f`
  appends to a chain that already exists, so every `load()` into the same
  namespace added another `meta nftrace set 1` to `nse_trace_prerouting` (and
  `nse_trace_output`). Verdicts were unaffected, but each packet's trace
  repeated NSE's rule once per load. A `load()` without `trace_output` also
  kept the output chain of an earlier `load()` with it. The trace block now
  starts with `table inet nse_trace` and `delete table inet nse_trace` in the
  same transaction: after every `load()` the table holds exactly the chains
  that call asked for.
- **Cancelling `spawn_process()` while the child is being created no longer
  leaves part of it running.** The child exists before
  `asyncio.create_subprocess_exec()` returns. A cancel in that window reached
  asyncio, which killed only the group leader, so whatever the launch chain had
  already started survived, adopted by init. This made
  `test_cancelling_the_start_leaves_nothing_running` fail intermittently on
  Ubuntu, where `/bin/sh` forks a command it could have replaced itself with.
  Creation now finishes, shielded from the cancel, and then the whole process
  group is killed.

### Added

- When `TraceHarvester.prove_ready()` (and so `stimuli.trace_ready()`) cannot
  prove readiness, `TraceReadiness.problems` says whether `inet nse_trace` is
  missing from the namespace, as after a ruleset that starts with
  `flush ruleset`, or lacks its prerouting or output chain.

---

## [2.5.1] - 2026-11-23

### Fixed

- **Two attempts of a bare-SYN stream could leave from the same source port.**
  Attempt *n* bound `base + n - 1`; when that port was busy it moved to the
  next one, which was attempt *n + 1*'s. A bare SYN is identified only by its
  source port, so `correlate()` could credit one attempt's packet to the
  other. Ports now come from one counter per stream: a busy port is skipped
  and never shared. Ports are distinct, ascending, and no longer necessarily
  consecutive.
- The release workflow's TestPyPI smoke test now installs with
  `--no-cache-dir` and waits up to 10 minutes. pip had kept re-reading the
  index page it cached on its first attempt, so v2.5.0 never appeared and was
  not published to PyPI. 2.5.1 is the first 2.5 release on PyPI.

---

## [2.5.0] - 2026-11-23

Traffic through a window of time, and captures that prove they saw it. A rule
reload or a restart is not an instant: the question is what happened to the
traffic throughout it. NSE now sends a numbered stimulus at a fixed rate,
says what became of every attempt, and calls a window inconclusive whenever
the stream paused, the capture cannot prove it was reading, or a log is
incomplete. Observations gain a canary in the same window and NAT-aware
matching, and the trace oracle can follow traffic a process generates.
Everything is opt-in; code written against 2.4.0 keeps working unchanged.

### Added

- **`nse.streams.StimulusStream(stimulus, period, count=None, duration=None,
  max_in_flight=256)`**: one program inside the sandbox sends the stimulus once
  per period, each attempt in its own thread, with a sequence number and its
  own probe ID (a bare-SYN stream binds consecutive source ports). `await
  stream.start(sandbox, identity=...)` returns a `RunningStream` with `log()`,
  `stop()` and `wait()`; slots that cannot be used are skipped, never made up
  with a burst. `StreamStartError` when it does not start.
- **`correlate(log, packets, receipts=None, *, capture=None,
  max_gap_periods=3.0)`** gives each sequence number a `Fate`: `not_sent`,
  `refused`, `sent_not_seen`, `on_wire` or `received`, with the facts it rests
  on as `True`, `False` or `None`. The `Correlation` is not `conclusive` when
  no attempt that could run started for more than `max_gap_periods` periods,
  when the stream's log, the capture or the receiver's log is incomplete, when
  nothing was tested, or when the instruments contradict each other.
  `between(start, end)` slices it and adds gaps at the edges.
- **Window beacons**: `await asserter.mark(label)` (optionally `via=sandbox`)
  and `await sandbox.beacon(label)` with `asserter.expect(beacon)` send an
  Ethernet frame with EtherType `0x88B5` at a known moment. A `CaptureReport`
  with an expected beacon missing is not `window_complete`. Beacons are written
  to the PCAP file but never returned by `stop()`. `mark()` refuses on a
  custom filter unless `PCAPAsserter(..., beacons=True)`, and on a link without
  an Ethernet header.
- **`CaptureReport`** gains `hardware_type`, `link_type`, `snaplen`,
  `packets_truncated`, `required_bytes` (from `PCAPAsserter(required_bytes=...)`)
  and `snaplen_sufficient`, plus `beacons_expected`, `beacons_seen` and
  `beacons_missing`. A declared `required_bytes` larger than the snaplen makes
  the window incomplete.
- **A canary in the same window**: `observe(..., canary=stimulus,
  canary_identity=...)` sends the canary after the stimulus inside the same
  capture. Unless the canary was seen on the wire, no absence is `False`.
  `Observation.canary` holds the canary's own observation.
- **`observe_window(sandbox, stimuli, ...)`** runs several stimuli and an
  optional canary in one capture and returns a `Window` with one `Observation`
  per stimulus, `vouched`, `conclusive`, `contradictions()` and `describe()`.
- **NAT-aware matching**: `nat=True` on `observe()`, `observe_window()`,
  `requests_in()`, `replies_in()` and `correlate()` recognises a probe after a
  DNAT or redirect rewrote its destination: by probe ID (or a bare SYN's
  source port) and the probe's own source, wherever it went.
- **Tracing locally generated traffic**: `RuleEngine(trace_output=True)` adds an
  `output`-hook trace chain at priority -350, so packets a process sends from
  inside the namespace are traced. `TraceHarvester.prove_ready(send,
  predicate)` and `stimuli.trace_ready(harvester, sandbox, canary)` send a
  canary until its own trace comes back and return a `TraceReadiness`;
  `without(events)` removes the canary's traces. Without the output chain a
  local canary is never traced, and readiness is `False`.
- The new names are exported from `nse`: `StimulusStream`, `RunningStream`,
  `StreamStartError`, `StreamAttempt`, `StreamLog`, `Correlation`, `Fate`,
  `Gap`, `correlate`, `Beacon`, `BeaconSighting`, `Window` and
  `observe_window`.
- Documentation: [streams](https://onyks-os.github.io/nse/how-to/streams/),
  [beacons](https://onyks-os.github.io/nse/how-to/beacons/),
  [tracing a process's own traffic](https://onyks-os.github.io/nse/how-to/tracing-local-traffic/),
  and [observing a stimulus](https://onyks-os.github.io/nse/how-to/observing-a-stimulus/)
  for canaries, windows and NAT.

### Fixed

- A missing `setpriv` (util-linux) made `Stimulus.run(..., identity=...)` raise
  `BinaryNotFoundError` instead of returning `could_not_run`, as its contract
  says. It is now `could_not_run` at `launch`. The error for any missing binary
  NSE runs now names the package that provides it, for instance util-linux for
  `setpriv`, which Fedora's minimal `util-linux-core` lacks. The dependency is
  documented in the requirements and the stimuli guide.

### Notes

- Each feature has a test in which a deliberately blind setup fails visibly:
  a filter that drops a beacon, a beacon on a link the capture does not watch,
  a frozen stream, a stream that cannot run, a strict match after a DNAT, a
  capture that cannot see its canary, and a trace without an output chain.

---

## [2.4.0] - 2026-11-23

Stimuli from a real user, controlled receivers, and observations that keep
each fact apart. A firewall filters locally generated traffic by the identity
of the socket that sent it, which packet injection cannot reproduce. NSE now
sends traffic from a process running as a chosen UID/GID inside the sandbox,
runs known servers that log every arrival, and reports what the process, the
capture and the receiver each saw, saying "unknown" whenever an instrument
cannot vouch for an absence. Everything is opt-in; code written against 2.3.0
keeps working unchanged.

### Added

- **`nse.stimuli`**: UDP send, UDP round trip, TCP connect (a bare SYN), TCP
  round trip, ICMP and ICMPv6 echo, a DNS query over UDP or TCP for a unique
  name, a 1200-byte UDP datagram shaped like a QUIC Initial, and a STUN
  Binding Request, on IPv4 and IPv6. `await stimulus.run(sandbox,
  identity=ProcessIdentity(...))` runs a standard-library program through
  `run_process()` and returns a `StimulusResult`.
- **Typed outcomes, never folded together**: `sent`, `answered`, `no_reply`
  (only for a stimulus that waits), `refused` with the errno and the socket
  call that failed (`connect`, `send`, `receive`), and `could_not_run` when no
  packet can have been produced: no interpreter, an identity that cannot be
  applied, a socket that cannot be created (a raw socket without
  `CAP_NET_RAW`) or bound, or a program with no report. `run()` never raises
  for a failure of the stimulus itself.
- **Probe IDs**: every run carries a new ID in the packet (payload, DNS name,
  STUN transaction ID, QUIC connection ID). A bare SYN binds a distinct source
  port instead, and the result records the source address and port.
- **`nse.receivers`**: UDP echo, TCP accept-and-echo, DNS with fixed A/AAAA
  answers and the modes `answer`, `drop`, `servfail` and `refused` on UDP and
  TCP, and STUN returning XOR-MAPPED-ADDRESS. `start()` returns once every
  socket is bound and raises `ReceiverStartError` if one cannot be.
- **Receipt logs**: every arrival is logged before it is answered, with its
  sequence number, probe ID, source, destination, family, transport and
  monotonic and wall time. `ReceiptLog.complete` is `False`, with the reasons,
  on a missing sequence number, an unreadable or cut line, dropped output, or a
  receiver that exited on its own.
- **`nse.observe()`** runs one stimulus inside a capture window, optionally
  with a receiver, and returns an `Observation` with `sent`, `on_wire`,
  `received` and `reply_on_wire` kept apart. A fact the capture or the log
  cannot vouch for is `None`, never `False`. `contradictions()` names
  combinations that mean an instrument is blind, such as a probe the receiver
  logged but the capture did not see, and `describe()` includes them.
- `nse.stimuli.requests_in()` and `replies_in()` find a result's packets in a
  capture that holds several stimuli.
- `ManagedProcess.output_dropped()` says how many bytes of a stream were
  dropped past `max_output_bytes`.
- The new names are exported from `nse`: `Stimulus`, `StimulusResult`,
  `Observation`, `observe`, `Receiver`, `ReceiverSpec`, `ReceiverStartError`,
  `Receipt`, `ReceiptLog` and `Endpoint`.
- Documentation: [sending traffic as a user](https://onyks-os.github.io/nse/how-to/stimuli/),
  [controlled receivers](https://onyks-os.github.io/nse/how-to/receivers/) and
  [observing a stimulus](https://onyks-os.github.io/nse/how-to/observing-a-stimulus/).

### Notes

- A TCP SYN dropped by an `output` rule does not fail `connect()`: the kernel
  retransmits it, and the stimulus reports `no_reply` at `connect`. Only the
  capture can tell that it never left; use `observe()` for that claim.

---

## [2.3.0] - 2026-11-21

The host endpoint without the host's firewall. In the simple topology,
traffic from the sandbox to `host_ip` used to cross the host's own firewall, and
a test could blame the rules under test for what firewalld dropped. NSE now
warns when that can happen, and `isolated_host=True` takes the host endpoint out
of the host altogether. Everything is opt-in; code written against 2.2.0 and
2.1.x keeps working unchanged.

### Added

- **`create_namespace(..., isolated_host=True)`** puts the host end of the veth
  pair in a namespace of its own, `nsh_<name>`, instead of the namespace NSE
  runs in. Traffic from the sandbox to `host_ip` then no longer crosses the
  host's firewall. On Fedora, firewalld puts a new `vhr-*` interface in its
  default zone and drops it, so a test server on `host_ip` never answered and
  the test blamed the rules under test. The namespace is reserved, recorded and
  removed with the sandbox, and `host_ip` may overlap a host subnet. The default
  is unchanged.
- `NamespaceSandbox.ext_netns` names the namespace holding `ext_iface` (`None`
  by default). `NamespaceSandbox.host` is the isolated host end as a sandbox of
  its own, for running a server on `host_ip` or injecting towards the host end.
  Processes on both ends are stopped when the block exits.
- `PCAPAsserter(..., netns=...)` captures on an interface in another network
  namespace. Only the capture thread enters it. `CaptureReport.netns` records
  it.
- **A warning when the host firewall may filter the host endpoint.** With the
  default topology, `create_namespace()` reads the host's nftables ruleset once
  per process. It logs a warning naming the chain when an `input` hook drops by
  policy or reaches an unconditional `drop`/`reject`, and suggests
  `isolated_host=True`. It never fails a setup.

### Changed

- `ScapyInjector.inject(..., host_netns=...)` now also sends an incoming packet
  from inside `host_netns`. Until now it only looked up the host MAC there and
  sent from NSE's own namespace, where that interface does not exist. NSE's own
  callers pass `None` and are unaffected.

### Maintenance

- **The documentation site is published by the release itself.** The Release
  workflow creates the GitHub Release with `GITHUB_TOKEN`, and events caused by
  that token start no other workflow. *Publish Documentation* (`release:
  published`) therefore never ran for 2.1.1 to 2.2.0, and
  <https://onyks-os.github.io/nse/> still showed 2.1.0. `release.yml` now calls
  `publish-docs.yml` once PyPI has the version.

### Documentation

- The host endpoint and the host's firewall: what is on the path by default,
  the warning, and `isolated_host=True`. Covered in the in-process integration
  guide, the namespace lifecycle (`nsh_<name>`), the README's list of what a
  run changes on the host, the architecture pages (with the isolated topology)
  and the API reference (`nse.core.host_firewall`, `PCAPAsserter(netns=...)`).
- *Releasing* lists the documentation step and how to rerun it on a tag.
- The README has a *Project statistics* section: stars, PyPI downloads (monthly
  and total) and the star history, read from outside, with what the counts
  include.

---

## [2.2.0] - 2026-11-19

Results you can verify: who owns each resource, whether the observer was
ready, and whether what it recorded is complete.

Code written against 2.1.x keeps working. The 2.1.2 API surface is checked by a
test and on the installed packages. What changes is behaviour that used to fail
silently: a prefix sweep that could delete someone else's namespace, a capture
that could start without listening, a listener that could fail to bind
unnoticed. Each now fails explicitly or is replaced by a guarantee. See
[Upgrading to 2.2](https://onyks-os.github.io/nse/release-notes/upgrading-to-2.2/) for what to
check and what you can remove. Qualified against TransparentTorProxy's
zero-leak suite and the independent NAT gateway example.

### Fixed

- Replace prefix-based startup deletion with private ownership journals,
  lifetime owner locks and coordinated recovery. Live controllers, unmarked
  legacy resources, replaced names and uncertain metadata are preserved.
- Route ordinary teardown through the same ownership checks, including the
  pipeline's host veth cleanup. A failed setup cannot remove another controller's
  link; deletion failures retain their records for retry. Namespace and veth
  method signatures and return types are unchanged, but `destroy_netns()` now
  removes only resources owned by that controller.
- Add real two-process traffic tests for normal teardown, SIGKILL and recovery
  before veth alias application, plus regressions for corrupt metadata,
  concurrent recoverers and fork/exec lock inheritance. Integration CI now
  explicitly elevates privileges so these tests execute instead of skipping.
- Make topology setup transactional: namespaces are reserved under the shared
  lock before any kernel change, a duplicate run ID in the same controller fails
  without tearing down the active run, and a failure or cancellation at any
  setup step rolls back every resource created so far. Cancellation now waits
  for work already running in a thread before cleanup.
- Remove name collisions between concurrent runs: interface suffixes are a
  digest of the whole test ID within Linux's 15 byte limit, and the simple
  topology no longer creates a fixed `veth-nse` peer in the host namespace (its
  in-namespace peer is now `vrh-<suffix>`). **Behaviour change:** rules that
  matched `iifname "veth-nse"` inside the simple sandbox must match
  `iifname "vrh-*"` or the name from `derive_names()`; `veth-nse` will not
  return. Setup rejects interface names in use
  and subnets overlapping existing host routes before touching the kernel.
- Derive gateway host routes from the configured server subnets and record them
  as owned resources; pre-existing routes are never replaced or removed.
- Fix the gateway YAML case reporting three verdicts for two packets: the
  listener's dropped UDP reply was counted as a verdict. Traces are attributed
  to stimuli from their first hook; replies and background traffic are kept but
  not counted, and canaries must match their own packet. Oracle count checks are
  unchanged.
- ICMP traffic other than an echo request between the injected addresses (for
  example an ICMPv6 neighbour solicitation used for reachability probing) is no
  longer attributed as a stimulus, fixing an intermittent extra verdict in the
  IPv6 example.
- `NamespaceSandbox.inject_packet()` now honours the controller's `use_nsenter`
  choice, fixing injection in containers.
- A capture filter that fails to compile (invalid expression or libpcap missing)
  now fails `start()`. With Scapy < 2.6 it was logged and the socket opened
  **unfiltered**.
- A namespace whose creation fails because it cannot be entered (for example
  `ip netns exec` inside some containers) is now rolled back. The failed
  inspection used to replace the original error and leave the namespace behind.
- `NamespaceSandbox.exec()` documented accurately: it splits on whitespace and
  never uses a shell. Its behaviour is unchanged. Cancelling `exec()` or
  `exec_argv()` now kills and reaps the started process instead of leaving it
  running.
- Two packets to the same port no longer start two mock listeners, the second
  of which failed to bind unnoticed. Listeners used to be given a fixed 150 ms
  instead of confirming their bind.

### Added

- `TestRequest.network` (`SimpleNetwork` / `GatewayNetwork`) and the YAML
  `network:` key, for explicit dual stack addresses so independent topologies
  can run side by side. Defaults are unchanged.
- `TraceEvent` fields `packet_src_ip`, `packet_dst_ip`, `packet_protocol`,
  `packet_src_port`, `packet_dst_port` and `packet_role`.
- `PCAPAsserter.stop_report()` and `nse.CaptureReport`: interface, requested and
  effective filter, backend and version, timestamps, termination cause, packets
  and bytes observed/stored, kernel `PACKET_STATISTICS` packets and drops (or
  `None` with a reason, never an invented zero), errors, and the derived
  `instrument_healthy` / `window_complete` verdicts.
- `PCAPAsserter.start(timeout=...)` and `stop(timeout=...)`, plus
  `nse.CaptureError`, `nse.CaptureStartError` (classified `reason`) and
  `nse.CaptureStateError`.
- `NamespaceSandbox.exec_argv(argv)`: runs a program in the namespace with
  exactly the given arguments (no shell, no splitting), validated before
  anything starts. Same result and `CalledProcessError` contract as `exec()`.
- Bounded captures: `PCAPAsserter(output=...)` writes a readable PCAP file
  progressively and keeps only a declared in-memory sample (none by default).
  `limits=nse.CaptureLimits(...)` bounds packets, duration, file size and
  stored packets/bytes. The report gains `output_mode`, `limits`,
  `limits_reached`, `bytes_stored`, `packets_written`, `bytes_written`,
  `artifacts` and `artifact_complete`, the termination `limit_reached` and the
  start failure `output_unavailable`. Without `output=` or `limits=` every
  packet is kept, as before. A full disk or a write, flush or close error makes
  the instrument unhealthy, and no limit, slow writer or file error can produce
  a report that claims a complete window.
- Managed application processes: `NamespaceSandbox.start_process()` returns a
  `nse.ManagedProcess` handle, and `run_process()` runs a program to
  completion. Both take an exact argv and an optional `nse.ProcessIdentity`
  (UID, GID, groups, capabilities, no_new_privs), applied with `setpriv` after
  entering the namespace. Before the program runs, the kernel-reported identity
  of the process itself is compared with the request. A mismatch raises
  `nse.IdentityError` and never runs the program, with no fallback to root.
  - Results: `wait(timeout)`, `terminate(grace)` and cancellation stop the
    whole process group (SIGTERM, then SIGKILL). `nse.ProcessResult` carries
    the termination cause, exit status, verified identity and output.
  - Output: captured up to a limit (the excess is counted), discarded or
    written to a new file.
  - Readiness: `wait_for_output()` waits for an explicit signal from the
    process.
- Reproducible experiment reports: `nse.core.pipeline.run_test_pipeline_report()`
  runs the same experiment as `run_test_pipeline()` and returns an
  `nse.ExperimentReport`, which can be rebuilt from a CI artifact alone.
  - Sections: `input` (request, ruleset and request hashes), `environment`
    (NSE, Python, dependency, kernel and tool versions), `result`,
    `observations` and `run`.
  - `result.outcome` keeps completed, rules invalid, setup failure, instrument
    failure, execution failure and timeout apart. Errors are recorded with
    their stage, and teardown errors and residual resources are recorded too.
  - Captures and caller-declared `nse.PositiveControl` checks are linked with
    `attach()`, which also hashes the capture files.
  - JSON output has sorted keys and is written atomically.
  - `timeout=` stops a run that overruns, then tears it down.
- `nse-runner --report-dir DIR` writes `report.json` (status, expected and
  observed verdicts, and the experiment report of every case) and
  `manifest.json` (SHA-256 of every artifact). Both are written atomically, also
  for a failed, unreadable or interrupted suite. `--timeout SECONDS` bounds
  each case.
- `examples/`: complete experiments with their expected output, which need
  nothing but NSE:
  - YAML suites: a workstation firewall, an IPv6-only service, coexisting
    tables and a NAT gateway;
  - a real TCP/UDP application running as `nobody`, with a bounded file
    capture and positive controls;
  - two experiments that must fail: a wrong policy with a sound observer, and a
    sound policy with a blind oracle or a misplaced capture.

  CI runs all of them on a real kernel (`tests/test_examples.py`) and checks
  their exit codes and artifacts. ruff and mypy check them as well.
- Mock listeners are managed processes that confirm their bind
  (`nse.core.mock_listener.start_listener`). The pipeline starts one per
  protocol and port and reports a bind failure as a setup error, never as an
  unobserved stimulus.

### Changed

- **`nse-runner` fails a case that did not clean up.** A teardown error, or a
  resource of the run still recorded afterwards, prints `[TEARDOWN ERROR]` and
  exits 1, even when every verdict matched. Previously a cleanup that left
  resources behind was only logged. Timeouts, invalid rules and setup failures
  print `[TIMEOUT]`, `[RULES ERROR]` and `[SETUP ERROR]` instead of
  `[ORACLE ERROR]`. Output and exit codes are otherwise unchanged.
- `reduce_verdicts()` lives in `nse.core.verdicts`, so the engine and the CLI
  share one implementation; `nse.cli.runner.reduce_verdicts` still works.
- **Deleting a namespace stops every process still inside it**, whether
  started by NSE or left behind. This includes descendants that detached with
  `setsid`, which used to keep running in an unnamed namespace. It applies to
  normal teardown and to crash recovery. Processes are identified by namespace
  membership through a pidfd, never by a PID that may have been recycled.
  NSE's own namespace and PID 1's are refused outright.

- **`PCAPAsserter.start()` now returns only when capture is ready.** The kernel
  socket is filtering and bound when it returns, so a stimulus may be sent
  immediately; the `sleep()` that callers added after `start()` is no longer
  needed. The
  capture loop is NSE's own thread over Scapy's `L2ListenSocket` instead of
  `AsyncSniffer`, and `stop()` drains packets the kernel already queued instead
  of discarding them.
- **Capture failures are errors.** `start()` raises `CaptureStartError` instead of
  succeeding and failing later; `stop()` keeps returning `list[Packet]` but
  raises `CaptureError` when the instrument was unhealthy (start failure, backend
  crash such as a deleted interface, stop timeout). Kernel drops are logged and
  reported, not raised. Calling `start()` twice, or `stop()` before `start()`,
  raises `CaptureStateError` (previously a silent no-op returning `[]`). Scapy is
  now imported at `start()`, not in the constructor.

### Maintenance

- **The 2.1.2 API is a tested contract.** `scripts/api_surface.py` reads the
  public surface from source (modules, names, methods, attributes, parameter
  order, kinds and defaults, sync or async, return annotations), and
  `tests/test_api_compat.py` compares the checkout with the record of the v2.1.2
  tag in `tests/data/api-2.1.2.json`. The checker's own tests prove it reports
  each kind of break. `_get_mac_address`, private but used by
  TransparentTorProxy, is covered as if public.
- **CI installs the packages it would publish.** The `smoke-pypi` job used an
  editable install, which imports from the checkout. It now builds the wheel and
  sdist and installs each in a clean virtualenv outside the checkout, on Python
  3.10 to 3.13 (`scripts/check-dist.sh`, also `make dist-check` and part of
  `make release-dry`). It runs the core alone, then the `[cli]` extra, with
  `pip check`, the 2.1.2 API check against the installed files, the runner's
  message when PyYAML is missing, and every example suite. ruff and mypy now
  check `scripts/`.
- Python 3.13, already tested in CI, is declared in the classifiers.
- The privileged CI jobs run in a dedicated, empty network namespace
  (`scripts/isolated-netns.sh`). Some runner hosts route part of NSE's default
  subnet, which NSE correctly refuses to shadow.
- `make test-blind` (`scripts/check-blind.sh`) first requires a passing positive
  control and then requires the blind failure to come from the unobserved
  canaries. A host where the suite could not run at all used to pass it.

- Update Pydantic and pydantic-core together to 2.14.2 and 2.50.2 using the
  resolver. Their separate dependency PRs each left an incompatible pair of
  runtime pins, which the existing installs from `pyproject.toml` did not test.
- Group Pydantic/core updates in Dependabot and add CI coverage for installation
  of `requirements.txt` on Python 3.10/3.11 and the minimum Scapy 2.5.0 on Python
  3.10, including `pip check` and the coverage gate.

### Documentation

- **Upgrading to 2.2** lists the behaviour changes a 2.1.x caller may notice,
  the code that can be removed, and what can now be asserted. It includes a
  measured comparison of the capture readiness race in 2.1.2 and 2.2.0.
- **Benchmarks** records the measurements behind the 2.2.0 qualification: the
  capture readiness race, TransparentTorProxy's suite on both versions, and the
  concurrency checks with the host state compared before and after each run.
- The generic "Zero Host Mutation" claim is replaced by the exact guarantee.
  The ruleset under test, forwarding and DAD settings stay inside the
  namespaces, and the host firewall is never touched. A run does create, and
  journal, temporary namespaces, the host end of its veth links with their
  addresses, gateway routes, and ownership records under `/run/nse`.
- The oracle explanation now presents the canary, parser and liveness checks as
  the guarantee they are. It also states that capture readiness does not prove
  a stimulus crossed the captured interface.
- The namespace lifecycle documents the process boundary.
- A new "Worked Examples" page shows the expected output of each example.
- The README names NSE's qualifying consumers, TransparentTorProxy and the NAT
  gateway example, and lists the decisions that stay with consumers.

- **The README no longer opens with a screenshot of the web interface this
  project removed.** `assets/preview.png` showed the FastAPI/Svelte GUI archived
  in 2.1.0, directly above the paragraph explaining that it was gone. Replaced
  with an SVG mark that renders on both GitHub themes, and referenced by its raw
  URL so it also renders on PyPI, where a repository-relative path does not
  resolve.
- **`PCAPAsserter` is documented.** It is half of `nse.__all__` and appeared in
  no README section, no API reference page and no how-to. Added to all three,
  together with the rule its consumers actually need: an empty capture proves
  nothing without a positive control, and `DEFAULT_FILTER` is compiled into BPF,
  so what it excludes cannot be recovered downstream.
- **Corrected commands that do not exist.** The coverage ratchet is `make
  coverage`, not `make test-cov`; `make ci-local` builds no frontend and is not
  "the complete 5-job CI pipeline" — it omits `integration`, `blindness` and
  `smoke-pypi`, all of which need root or the network.
- The documentation homepage announced v2.0.0. The version was removed rather
  than bumped: nothing kept it honest.

---

## [2.1.2] - 2026-09-22

The default capture filter no longer hides routable ICMPv6 from consumers.

This is cut now rather than batched, because the fix is unreachable until it is
published. TransparentTorProxy has a leak-containment test for routable ICMPv6
that cannot pass on 2.1.1 — the packet is discarded in the kernel before any
consumer can classify it — and its investigation lost two CI cycles to the
assumption that the merged fix was the installed one. A fix that exists only on
`main` does not protect anyone.

### Added

- **`PCAPAsserter(..., replace_default_filter=True)`** — a caller-supplied
  `filter` was previously ANDed with the default, which made the default a
  ceiling rather than a starting point: no consumer could widen the capture back
  out to see a packet the default excluded. Combining stays the default
  behaviour; replacing is the escape hatch.

- **Behavioural tests for the default filter.** The existing tests asserted on
  the filter *string*; the defect was not a typo in the string but the string
  meaning more than its author intended. The new tests compile it with libpcap
  and replay packets through it from a pcap file — no interface and no
  privileges — asserting that a global-destination ICMPv6 echo now survives,
  that ND and ARP still do not, and that ordinary WAN traffic does. Both ends of
  the suppressed type range are pinned: widening it in either direction
  re-creates the original defect, and a first version of these tests did not
  catch that.

- **`publish-docs.yml`** — the documentation site is rebuilt and pushed to
  `onyks-os.github.io/nse` when a release is published, from the released tag.
  Publication was a manual step: 2.1.1 shipped on 2026-09-09 and the published
  site still did not mention it two days later.

### Fixed

- **`PCAPAsserter`'s default filter no longer discards routable ICMPv6.** It read
  `not arp and not icmp6`, which is broader than the noise its own comment
  described. ICMPv6 is not only Neighbour Discovery: the expression also excluded
  echo request/reply to a **globally routable** address — cleartext traffic
  leaving the host, which is exactly what a class documented as "asserting that
  no traffic leaks outside sandbox boundaries" exists to catch. Because the
  filter is compiled into BPF and evaluated in the kernel, those packets never
  reached userspace, so no consumer could see them or compensate downstream.
  Narrowed to ICMPv6 types 133-137, the Router Solicitation / Advertisement /
  Neighbour Solicitation / Advertisement / Redirect set the comment always
  claimed — all link-local, all discarded by the first router, none able to
  reach a remote observer. See
  [#14](https://github.com/onyks-os/NetworkSandboxEngine/issues/14).

- **The `S607` migration guard was linting a package that does not exist here.**
  It ran `ruff check --select S607 ttp/` — TTP's package name, copied across with
  the test. `ruff check` on a missing path warns on stderr, then prints "All
  checks passed!" and exits 0, so the guard reported success while reading no
  source at all. It now lints `nse/`, asserts the directory exists, and treats a
  lint that could not open its target as a failure.
- **The guard has a positive control.** "All checks passed!" is worth nothing
  unless the rule would have said otherwise, so a file with a bare-binary call is
  fed to ruff and `S607` must be reported.
- **CI could not find ruff.** The test invoked a bare `ruff`, which resolves
  through `$PATH`; `make setup` installs it into the virtualenv, which CI does not
  put on `$PATH`. A missing bare name raises `FileNotFoundError` rather than
  returning 127, so the "ruff is not available" skip never ran and all four unit
  jobs errored. Ruff is now invoked as `sys.executable -m ruff`.

---

## [2.1.1] - 2026-09-10

Security: the engine no longer resolves a root-executed binary through `$PATH`.

### Security

- **PATH hijacking closed.** NSE creates network namespaces and reads kernel
  trace events, so it runs as root - and it invoked `ip`, `nft` and `nsenter`
  **by bare name**, leaving the kernel to resolve them through `$PATH`. Anyone
  able to influence the environment of the `sudo` invocation could place their
  own `ip` earlier in the search order and have it executed with full
  privileges.

  This is the same defect that TTP closed in its 0.4.8 cycle, and it mattered
  more here than it looks: NSE is the instrument TTP's zero-leak claim rests on.
  A verification engine with a privilege-escalation path is a strange thing to
  trust about a firewall.

  New `nse/core/paths.py` resolves every binary against a fixed list of
  root-owned system directories, never `$PATH`, and refuses one that is group-
  or world-writable, or that sits in a writable directory - write access there
  is enough to replace the file by rename. `BinaryNotFoundError` is a
  `FileNotFoundError`, so callers that already handled a missing tool keep
  working unchanged.

  66 call sites migrated. The deliverable is
  `test_a_hostile_nft_on_path_is_not_executed` and
  `test_the_engine_really_invokes_the_trusted_binary`, which plant a hostile
  binary first on `$PATH` and assert the argv handed to `subprocess` still names
  the trusted absolute path - the second catches a call site the migration
  missed, which asserting on `resolve()` alone would not.

### Changed

- Test coverage 98.45% → 98.09% across a larger surface: 239 → 259 tests.

---

## [2.1.0] - 2026-09-08

Trustworthy oracle, archived web interface, and a test suite that can fail.

The theme of this release is one defect repeated in several places: **a check
that could not fail**. The CLI runner reported success when it observed nothing,
the readiness probe signalled readiness before the kernel was listening, an
unparsed trace line vanished at DEBUG level, and the parser's only test
disappeared if its fixture directory were emptied. Each of those made a green
result compatible with a blind instrument.

### ⚠️ Breaking Changes

- **Archived the web interface (`gui/`)**: the FastAPI + Svelte application, its
  Uvicorn server, the `gui` extra and the `nse.service` unit are removed. Since
  2.0.0 that server ran in-process **as root**, which is a large attack surface
  for a testing tool with no external users. The code remains in git history at
  tag `v2.0.0`. NSE is now a library and a CLI: no socket, no port, no RPC.
- **Stricter suite-file schema**: unknown keys in a test case or a packet entry
  are now errors instead of being silently defaulted. A misspelled
  `expect_verdict` used to become an implicit expectation of `ACCEPT`. The
  README's own YAML example was invalid under the real schema and has been
  corrected.
- **`REJECT` normalises to `DROP` in expectations**: the trace stream cannot
  distinguish them, so an expectation of `REJECT` is compared as `DROP` rather
  than never matching.
- **`ScapyInjector.inject()` takes `host_netns`**: the namespace owning the
  sending interface is now passed by the caller. It used to be derived from the
  interface name as `nse_router_<suffix>`, a namespace nothing has ever created,
  so gateway-topology MAC lookups could only fail.
- **`match` events report upper-cased verdicts**, consistent with `verdict`
  events. The same verdict previously had two spellings depending on the line it
  came from.

### Fixed

- **The runner could report PASSED having observed nothing** (`nse/cli/runner.py`).
  The count-mismatch branch printed `[FAIL] Oracle Error` without setting the
  failure flag, and `zip(..., strict=False)` truncated the comparison in both
  directions. A run with zero observed verdicts printed `=> SUCCESS` and exited
  0 — including in this project's own CI, where the YAML runner is the
  end-to-end gate.
- **The readiness probe proved nothing** (`nse/core/trace_harvester.py`).
  `wait_ready()` fired when the read loop was scheduled, not when `nft monitor
  trace` had subscribed to the kernel, so packets injected in that window were
  lost. It is retained for diagnostics and documented as insufficient.
- **The trace deadline could expire mid-run** (`nse/core/pipeline.py`). A fixed
  5-second budget, set when the loop started, truncated the verdict stream at
  roughly 33 packets. The deadline is now extended after every injection, and
  the read loop polls it so an extension actually takes effect.
- **A crashed read loop was indistinguishable from a clean one**. Both pushed the
  same `None` sentinel. The harvester now records a terminal state.
- **Unparsed trace lines vanished silently**. They are counted; any line that
  looks like trace output but matches no pattern is an oracle error.
- **The parser could not read valid nftables identifiers**. Table and chain names
  were matched with `\w+`, so any name containing `-`, `.` or `/`, or any quoted
  name, failed to parse — silently. Quoted names containing spaces now parse too.
- **Deleting the parser's fixtures deleted its tests**. `parametrize` over an
  empty glob collects zero tests and reports success.
- **`PacketSpec` validation errors escaped as tracebacks** instead of being
  reported as a failed test case.

### Added

- **Canary probes as a permanent positive control** (`nse/core/pipeline.py`). A
  probe packet is injected before the test packets and again after them; the run
  is reported only if both were observed in the kernel trace. Canaries are
  excluded from results by trace id. This is what makes a "no leak" result
  evidence rather than a hope.
- **`HarvestState` and `TraceHarvester.health_errors()`**: the read loop's
  outcome (clean stop, unexpected EOF, timeout, crash) is explicit, and the
  pipeline turns anything unhealthy into an `error` event the runner fails on.
- **`NSE_FORCE_BLIND` and `make test-blind`**: a test hook that makes the parser
  understand nothing, plus a CI job asserting the suite then *fails*. This is the
  meta-test that guards the guard.
- **Oracle errors are reported separately from firewall failures** in the runner
  summary: a broken measurement and a broken ruleset are different problems.
- **Golden corpus of six `nft monitor trace` fixtures** covering IPv6, gateway
  forwarding and NAT, NSE's own scaffolding table, hyphenated and quoted
  identifiers, and the quoted/unquoted `iif` variants — plus
  `scripts/capture_trace_fixture.sh` for adding captures from new kernels.
- **`test_parser_understands_every_line_of_a_real_trace`**: asserts on the actual
  kernel under test that zero trace lines were unparsed. CI runs it on
  `ubuntu-22.04` and `ubuntu-24.04`, so a format change breaks a build instead of
  blinding the oracle.
- **Coverage ratchet**: `make test-cov` enforces a floor (currently 98%), with
  `pytest-cov` a declared dev dependency rather than something you happen to have.
- **Runner logic is unit-testable**: `reduce_verdicts`, `build_case`,
  `evaluate_case` and `load_suite` are pure functions. `nse/cli/runner.py` went
  from **0%** to 98% coverage.
- **`nse.core.mock_listener.main()`**: the CLI entry point is a function, so it
  can be tested.
- **Container runner image**: the Dockerfile now builds a CLI image for running a
  suite against a pinned nftables version.

### Changed

- **Test coverage: 51% → 98%** across `nse/`, 21 tests → 232. The three modules
  that carry correctness were the three least covered: `runner.py` 0% → 98%,
  `pipeline.py` 30% → 99%, `trace_harvester.py` 35% → 98%.
- **Import contracts rewritten** now that `gui/` is gone: `nse.core` and
  `nse.models` may not import `nse.cli`, and `nse.models` may not import the
  engine.
- **`--strict-markers`**: a typo in a pytest marker silently deselected the test
  it was meant to tag.
- CI gained coverage, multi-image integration and blindness jobs, and lost the
  Node 24 frontend job.

---

## [2.0.0] - 2026-08-13

Single-Process In-Process Architecture, Pydantic Hard Dependency, Deterministic Verdict Oracle, and Strict Static Typing.

### ⚠️ Breaking Changes

- **Elimination of `rootd` Daemon**: Removed socket daemon `gui/rootd.py`, `gui/api/rootd_client.py`, and `gui/api/deps.py`. FastAPI web application and `NetnsController` now run directly in-process with root privileges.
- **Mandatory Pydantic Dependency**: `pydantic` promoted to a mandatory core dependency of `nse/`; eliminated all stdlib fallback dataclasses and stubs.
- **Consolidated Model Hierarchy**: Deleted `nse/models/base.py`. `TopologyType` and `PacketSpec` now collapse to a single source of truth in `nse.models.test_request`.
- **Target Orchestrator Signature**: Rewrote `run_test_pipeline` signature to target standard request-driven API returning `list[TraceEvent]`.
- **Purged Controller State**: Removed `enqueue_test`, `release_test`, `has_test`, `get_status`, `get_event_queue`, and `_tests` tracking methods from `NetnsController`.

### Added

- **Trace Harvester Readiness Probe**: Added `wait_ready()` in `TraceHarvester` using `asyncio.Event` readiness signal, eliminating hardcoded warm-up delay sleeps.
- **Uniform Naming & Startup Sweep**: Created `nse.core.naming` helper with `derive_names()` and automated orphan netns/veth startup sweep in `NetnsController`.
- **Teardown Retry & Subprocess Timeouts**: Implemented retry backoff in `destroy_netns` and enforced `timeout=` parameters across all `subprocess.run` calls.
- **Strict Static Typing & Import Boundaries**: Enforced `mypy --strict` across all 22 source files and configured `import-linter` contract preventing `nse/` from importing `gui/`.
- **MkDocs Web Documentation**: Created comprehensive web documentation site powered by MkDocs Material and `mkdocstrings`.
- **Local CI Automation**: Added `make ci-local` and `make docs` Makefile targets.

---

## [1.1.1] - 2026-08-05

Kernel tracing initialization fix, background noise filtering in YAML test runner, and Makefile dynamic binary resolution.

### Added

- **Automatic Kernel Tracing Prepending**: Automatically inject a high-priority `table inet nse_trace` prerouting chain (`meta nftrace set 1`) in `RuleEngine.load()` to guarantee `nft monitor trace` captures trace events for all test packets.

### Fixed

- **YAML Runner Trace Noise Filtering**: Filtered out background setup noise (IPv6 NDP, DAD, MLD, and socket init packets) in `nse.cli.runner` to accurately match verdicts (`ACCEPT`/`DROP`) to injected test packets.
- **`nft monitor trace` Regex Parser**: Updated `_PACKET_RE` in `gui/daemon/trace_harvester.py` to handle both quoted and unquoted `iif` strings in trace lines across different Linux kernel and `nftables` versions.
- **Dynamic Executable Resolution in Makefile**: Updated `Makefile` to dynamically detect `PYTHON`, `RUFF`, `TWINE`, and `PYTEST` in `.venv` with automatic fallbacks to `PATH` system binaries.
- **Ruff Code Quality Compliance**: Resolved all Ruff static analysis errors (`ASYNC221`, `I001`, `BLE001`, `UP037`, `TRY401`, `PIE790`) across `nse/`, `gui/`, and `tests/`.

---

## [1.1.0] - 2026-06-19

Introducing native container environments support and a Zero-Trust Privilege Separation architecture for the web server.

### Added

- **Native Container Support (`nsenter` fallback)**: Added robust container detection in `nse/core/utils.py` (checking `container` env, `/.dockerenv`, `/proc/1/environ`, and `cgroup` format). Dynamic fallback from `ip netns exec` to `nsenter --net` namespace switching prevents remount errors in container runtimes.
- **Zero-Trust Privilege Separation**:
  - `nse-rootd` UNIX domain socket server running as root and managing network namespaces, Scapy injection, and trace harvesting. Secure `/var/run/nse-core.sock` socket is automatically chowned to `SUDO_UID`/`SUDO_GID` when run via `sudo`.
  - `RootdClient` client proxy allowing unprivileged web server instances (`nse-web` / `gui/server.py`) to delegate low-level sandbox execution without running as root.
- **Dedicated RPC Unit Tests**: Added asynchronous mocking test `test_rootd_rpc_communication` to verify JSON-RPC protocol between client and daemon.

### Changed

- **Makefile and dev-setup**: Restructured commands (`make run-rootd`, `make run-web`, `make backend`, and `make dev`) and updated startup instructions to reflect the decoupled daemon architecture.

---

## [1.0.0] - 2026-06-18

First stable release of the Network Sandbox Engine.

### Summary

NSE v1.0.0 is published as a headless Python library (`network-sandbox-engine` on PyPI) with an optional GUI layer that lives in-repository. The core engine depends only on `scapy`; CLI tooling requires `pydantic` and `pyyaml` via the `[cli]` extra. The GUI daemon (FastAPI and Svelte) is excluded from the wheel by design and is run from a repository clone.

---

### Added

#### Core Headless Engine (`nse/`)

- `NetnsController`: async context manager for ephemeral Linux network namespace lifecycle (create, configure, teardown). Supports `simple` (host to sandbox) and `gateway` (host to router to server) topologies.
- `PCAPAsserter`: wraps Scapy `AsyncSniffer` to arm BPF-filtered captures on veth interfaces and assert captured packet counts in integration tests.
- `RuleEngine`: validates and loads `nftables` rulesets using `nft --check -f` and `nft -f`. Parses line-level error messages into structured `RuleValidationError` exceptions. Automatically arms kernel tracing via `meta nftrace set 1`.
- `ScapyInjector`: forges and injects IPv4/IPv6 TCP, UDP, ICMP, and ICMPv6 packets at Layer 2/3. Uses in-process `sendp()` for host-originating packets and `ip netns exec` subprocess for egress from inside a namespace.
- `run_test_pipeline()`: top-level orchestrator that chains validation, topology setup, mock listener spawning, rule loading, trace harvesting, sequential packet injection, conntrack polling, and namespace teardown.
- `parse_conntrack_line()`: parser for `/proc/net/nf_conntrack` entries. Extracts `proto`, `state`, `src`, `dst`, `sport`, and `dport` for both IPv4 and IPv6 flows.
- Stateful traffic and conntrack integration: `/proc/net/nf_conntrack` is polled after each packet injection and connection states (`SYN_SENT`, `ESTABLISHED`, `TIME_WAIT`) are streamed to consumers.
- Dual-stack IPv4/IPv6: all veth links are configured with both address families. DAD is disabled globally inside namespaces (`accept_dad=0`) for instant address availability.

#### Data Models (`nse/models/`)

- `PacketSpec`: Pydantic model (lazy import) defining protocol, IPs, ports, TCP flags, and packet size. Validates IPv4/IPv6 addresses and allowed flag values.
- `TestRequest`: Pydantic model with `rules`, `packets: list[PacketSpec]`, and `topology: TopologyType`.
- `TopologyType`: string enum with values `simple` and `gateway`.
- `TraceEvent`: Pydantic model for kernel trace output events of type `hook`, `match`, or `verdict`.
- `base.py`: pure stdlib dataclasses for use without Pydantic.

#### CLI Runner (`nse/cli/runner.py`)

- `nse-runner --file <yaml>` CLI entrypoint registered in `pyproject.toml`.
- Reads YAML test suites, invokes `run_test_pipeline()`, evaluates expected verdicts, and prints formatted results.
- Silent drops (no matching `TraceEvent`) are treated as `DROP`.
- Exits with `0` on full pass, `1` on any failure.
- Displays a clear install hint if `pydantic` or `pyyaml` is missing.

#### GUI Daemon (`gui/` - not on PyPI)

- `TraceHarvester`: async subprocess spawning `nft monitor trace` inside the evaluation namespace. Parsed events are pushed into an `asyncio.Queue`.
- `MockListener`: background TCP/UDP echo daemon spawner using `ip netns exec`. Enables complete TCP handshakes and valid conntrack state generation.
- FastAPI REST API: `POST /api/test` and `GET /api/status/{test_id}`.
- WebSocket streaming: `WS /ws/{test_id}` streams `TraceEvent` JSON messages to the frontend.

#### Frontend (`gui/gui_svelte/` - not on PyPI)

- Rule editor for `nftables` ruleset authoring.
- Multi-packet sequence crafter with topology selector.
- Real-time animated pipeline visualizer: hook, rule match, and verdict events.
- Conntrack table: live tabular view of active connection states.
- Offline documentation view at `#/docs`.

#### Packaging and Release

- `pyproject.toml` at repository root. Build backend: `setuptools`. Targets only `nse/` via `packages.find.include`. Hard dependency: `scapy>=2.5.0`. Optional extra `[cli]`: `pydantic>=2.0.0` and `pyyaml>=6.0`.
- `make release`: runs `lint + test`, builds the wheel and source distribution, copies deployment assets, generates `SHA256SUMS`, and signs it with GPG. The signing key is auto-detected from the keyring and can be overridden with `GPG_KEY_ID=<id>`.
- `Dockerfile`: multi-stage production image for containerized daemon deployment.
- `scripts/nse.service`: systemd unit template binding to `/run/nse.sock` in production.
- `tests/test_netns.py`: unified test suite with 20 unit tests and 2 root-only integration tests.
- `conftest.py`: root `sys.path` injection allowing pytest to discover both `nse/` and `gui/` packages.

#### Makefile Targets

| Target                  | Description                          |
| ----------------------- | ------------------------------------ |
| `make setup`            | Bootstrap venv and run npm install   |
| `make test`             | Run unit tests                       |
| `make integration-test` | Run root-level integration tests     |
| `make lint`             | Ruff static analysis                 |
| `make format`           | Ruff auto-format                     |
| `make verify`           | Run `lint` and `test`                |
| `make release`          | Build and sign all release artifacts |
| `make publish-test`     | Upload to TestPyPI via Twine         |
| `make publish`          | Upload to PyPI via Twine             |

---

### Changed

- Repository restructured from a monolithic `backend/nse/` layout to a root-level separation:
  - `nse/` is the headless PyPI package (replaces `backend/nse/`).
  - `gui/` is the GUI daemon (replaces GUI modules formerly in `backend/nse/` and the `frontend/` directory).
  - `tests/` is the unified test suite (replaces `backend/tests/`).
- `TraceHarvester` and `MockListener` moved to `gui/daemon/`. These components are part of the GUI layer and are not included in the wheel.
- Pydantic imports in `nse/` models are wrapped in `try/except ImportError` to allow the core to be imported with only `scapy` installed.
- `TestRequest.packet` changed to `TestRequest.packets: list[PacketSpec]` to support packet sequences. This is a breaking API change.
- `pyproject.toml` migrated from `backend/pyproject.toml` to the repository root. Build backend changed from Poetry to setuptools.
- `Makefile` updated with root-level paths.

---

### Fixed

- GPG signing in `make release` failed with "no default secret key" in non-interactive shells. Fixed by adding `--local-user $(GPG_KEY_ID)` with automatic key detection from the keyring.
- Interface name assertion in `test_create_namespace_lifecycle_mocked` was off by one character for 8-character namespace names.
- Svelte compilation crash caused by raw curly braces in code blocks. Fixed by escaping them as `&#123;` and `&#125;`.

---

[1.1.1]: https://github.com/onyks-os/NetworkSandboxEngine/releases/tag/v1.1.1
[1.1.0]: https://github.com/onyks-os/NetworkSandboxEngine/releases/tag/v1.1.0
[1.0.0]: https://github.com/onyks-os/NetworkSandboxEngine/releases/tag/v1.0.0
