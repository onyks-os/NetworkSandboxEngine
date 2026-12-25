# Reference: Guarantees and Features

What NSE promises, and the test that verifies each promise.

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

## Features

* **F-1** **In-Process Engine**: Direct Python API (`run_test_pipeline`) returning structured Pydantic models (`TestRequest`, `TraceEvent`). Verified by `tests/test_oracle_e2e.py::test_accept_on_match`, `tests/test_oracle_e2e.py::test_drop_on_miss`.
* **F-2** **Scapy Packet Injection**: Forge arbitrary TCP (with custom SYN, ACK, FIN, RST flags), UDP, ICMP, and ICMPv6 packets. Verified by `tests/test_engine_internals.py::test_build_scapy_script_carries_tcp_flags`, `tests/test_engine_internals.py::test_build_scapy_script_selects_ipv6`, `tests/test_netns.py::test_scapy_injector_outgoing`.
* **F-3** **Isolated Topologies**: Verified by `tests/test_netns.py::test_netns_lifecycle`, `tests/test_netns.py::test_create_gateway_topology`, `tests/test_experiment_report.py::test_gateway_runs_name_both_namespaces`.
  * **Simple**: Single sandbox namespace (`nse_<id>`) wired directly to the host.
  * **Gateway**: Router (`nse_router_<id>`) and Server (`nse_server_<id>`) chain for forwarding and NAT testing.
* **F-4** **Wire-level Leak Assertions**: `PCAPAsserter` captures on a named interface so a test can assert that a stimulus produced no frame at all. See [Asserting on the wire](../how-to/in-process-integration.md#asserting-that-nothing-left-the-interface). Verified by `ci.yml#blind-instrument`, `tests/test_blind_capture_integration.py::test_stop_refuses_a_window_its_report_calls_incomplete`, `tests/test_blind_capture_integration.py::test_a_blind_window_only_a_positive_control_can_tell`.
* **F-5** **Ownership-aware Cleanup**: Private journals and owner locks protect active runs. Startup recovery removes only verified abandoned resources; prefix matches without ownership evidence are preserved. Failed teardowns retain their records for retry. See [Namespace lifecycle](../explanation/namespace-lifecycle.md). Verified by `tests/test_engine_internals.py::test_startup_sweep_preserves_unregistered_prefix_matches`, `tests/test_resource_ownership.py::test_uncertain_link_ownership_preserves_resource_and_journal`, `tests/test_resource_ownership.py::test_failed_teardown_retains_ownership_and_recovery_retries`.
* **F-6** **CLI YAML Test Runner**: Execute declarative YAML test suites for automated CI/CD pipelines (`nse-runner`). Exits non-zero on a wrong verdict, on a verdict it failed to observe, and on a run that did not clean up. `--report-dir` keeps a JSON report and a SHA-256 manifest. Verified by `tests/test_runner_cli.py::test_wrong_verdict_exits_nonzero_without_blaming_the_oracle`, `tests/test_runner_cli.py::test_blind_run_exits_nonzero`, `tests/test_runner_cli.py::test_incomplete_teardown_fails_even_with_the_right_verdicts`, `tests/test_runner_cli.py::test_report_dir_writes_report_and_manifest`.
* **F-7** **Reproducible experiment reports**: `run_test_pipeline_report()` records input, environment, outcome, observations and timings, so a CI artifact is enough to reconstruct a run. Verified by `tests/test_experiment_report.py::test_json_is_stable_and_round_trips`.
* **F-8** **Managed application processes**: real servers and clients run in the sandbox with a verified UID, GID and capabilities, timeouts, and a namespace-wide process boundary. Verified by `tests/test_process.py::test_an_identity_mismatch_never_runs_the_application`, `tests/test_process.py::test_an_unsupported_capability_is_refused_before_starting`, `tests/test_process.py::test_timeout_stops_the_process_and_its_group`.
* **F-9** **Strict Quality Standards**: Full static type checking (`mypy --strict`), architectural boundary enforcement (`import-linter`), `ruff` formatting, and a coverage floor (`make coverage`, at least 90%). Verified by `ci.yml#lint`, `ci.yml#unit`.
* **F-10** **Stimuli and receivers**: real sockets run as a chosen user inside the sandbox, against controlled UDP/TCP echo, DNS and STUN receivers that log every arrival. `observe()` reports `on_wire`, `received` and `reply_on_wire` as `True`, `False` or `nse.UNKNOWN` when the instrument cannot vouch for an absence. `StimulusStream` repeats a numbered stimulus at a fixed rate through a change. See [Observing a stimulus](../how-to/observing-a-stimulus.md). Verified by `tests/test_observe.py::test_an_absence_in_a_complete_capture_is_false`, `tests/test_observe.py::test_an_absence_the_capture_cannot_vouch_for_is_unknown`, `tests/test_receivers.py::test_a_receiver_killed_from_outside_has_an_incomplete_log`, `tests/test_streams.py::test_a_counted_stream_numbers_every_attempt_and_ends_by_itself`.
* **F-11** **Captures outside the sandbox**: beacon frames bracket a window in any capture, and a stdlib agent marks another machine's clocks, so a PCAP from a host, bridge or VM NIC says whether it saw the whole window. See [Observing outside the sandbox](../how-to/observing-outside-the-sandbox.md). Verified by `tests/test_beacons.py::test_parse_ignores_anything_but_a_beacon`, `tests/test_remote_observation.py::test_the_agent_builds_exactly_the_frames_nse_decodes`.
* **F-12** **Ordering and declared exposure**: `nse.ordering()` fails when a frame left before an event in the machine under test, and `nse.exposure()` fails on any frame no declared `Allowance` covers. Both say inconclusive when the capture cannot vouch. See [Prove nothing escaped before X](../how-to/ordering.md). Verified by `tests/test_ordering.py::test_an_early_frame_fails`, `tests/test_exposure.py::test_a_frame_no_allowance_matches_escaped`, `tests/test_exposure.py::test_an_escape_fails_even_when_the_capture_cannot_vouch`.
* **F-13** **Virtual machines**: `nse.vm` boots a checksummed cloud image under QEMU, drives it over a control channel kept off the guest's network, and captures its NIC from outside the guest. Verified by `tests/test_vm.py::test_verify_image_refuses`, `tests/test_vm.py::test_the_command_line_keeps_control_off_the_network`, `vm.yml#guest`.

---

## What stays with you

NSE is qualified against two independent consumers. One is
[TransparentTorProxy](https://github.com/onyks-os/TransparentTorProxy) (TTP).
Its test suite drives NSE's controller, rule engine, trace harvester, mock
listeners and `PCAPAsserter` for rule and leak-containment tests. The other is
the [NAT gateway example](../tutorials/examples.md), which needs nothing from TTP. NSE guarantees the
measurement: an observed verdict, a confirmed capture, a verified process
identity, a clean teardown. Some decisions stay with the consumer:

* which verdicts are correct, and what counts as a leak;
* which positive control proves that a capture watches the path a stimulus
  takes;
* the topology and addresses, including a host whose routes collide with the
  defaults;
* retries, and what a failed run blocks in their pipeline.
