# KernelGuard – Test Plan

**Project:** KernelGuard – Linux Security Monitoring and Protection System

**Role:** Person 4 – Packaging and Security QA

**Prepared by:** Marimganti Lakshmi Sahana

**Original Date:** 14 December 2026

**Updated:** 28 December 2026

## 1. Objective

The objective of this test plan is to verify that KernelGuard correctly monitors process activities, detects unauthorized operations, applies security policies, and generates appropriate security events.

Testing also covers process isolation, performance, daemon lifecycle, regression behaviour, and systemd packaging.

## 2. Scope of Testing

The following functionalities are included:

1. Process execution monitoring (`execve`).
2. Network connection monitoring (`tcp_connect`).
3. Filesystem write monitoring (`vfs_write`).
4. Process ID (PID) filtering.
5. Cgroup-based process isolation.
6. JSON policy validation and loading.
7. Network and filesystem policy matching.
8. Unauthorized activity detection and enforcement.
9. Security event generation.
10. Daemon startup and shutdown.
11. Systemd service functionality.
12. Performance and regression testing.

**Note:** Detection, policy matching, and actual kernel-level enforcement are tested separately. A successful unit test does not establish that an operation is blocked by the running eBPF program.

## 3. Testing Environment

| Component | Configuration |
|---|---|
| Operating System | Ubuntu 24.04 LTS |
| Kernel Technology | eBPF |
| Python | 3.12.3 |
| GCC | 13.3.0 |
| Git | 2.43.0 |
| Testing Framework | pytest 7.4.4 |
| BCC | 0.37.0 |
| Virtual Machine | VirtualBox |
| RAM | 4 GB |
| CPU | 2 cores |

Root privileges are required for real-kernel eBPF testing.

## 4. Week-wise Testing Plan

### Week 1 – Environment and Test Planning

Activities:
- Prepare the Linux testing environment.
- Install required development tools.
- Prepare the testing directory.
- Document the testing strategy.
- Prepare environment setup and test-plan documentation.

**Status:** Initial environment setup and documentation completed.

### Week 2 – Functional and Performance Testing

Activities:
- Prepare file-write and network audit tests.
- Measure eBPF event-processing latency.
- Verify PID-based monitoring.
- Verify cgroup-based monitoring.
- Test policy validation and matching.
- Document Week 2 QA results.

**Status:**
- Latency benchmark captured all 202 expected events with zero losses in the recorded 23 December run.
- PID and cgroup isolation testing passed, including target-program logging on the VM.
- Policy unit testing completed with 52 passing tests.
- TCP audit runtime test passed on the Ubuntu VM.
- Network and filesystem ALLOW/DENY enforcement tests passed.
- Final full regression on 28 December: 128 passed, 0 failed, 0 skipped, with 69 warnings.

### Week 3 – Security Testing

Planned activities:
- Test unauthorized program execution.
- Test unauthorized network connections.
- Test filesystem write operations.
- Verify ALLOW and DENY policy behaviour.
- Verify whether unauthorized operations are blocked and logged.
- Document security limitations and findings.

**Status:** Planned. Runtime enforcement testing depends on successful integration of the required policy and eBPF components.

### Week 4 – Integration and Regression Testing

Planned activities:
- Test daemon startup and shutdown.
- Verify cgroup integration.
- Test systemd service functionality.
- Run the complete pytest suite.
- Retest fixed issues.
- Prepare the final security and QA reports.

**Status:** Pending integration and final verification.

## 5. Test Cases

| Test ID | Test Scenario | Expected Result | Current Status |
|---|---|---|---|
| TC01 | Execute a monitored program | Execution event is detected | PASS – target-program logging verified on the VM |
| TC02 | Write to a test file | WRITE event is detected | Separate `vfs_write` audit verification not confirmed |
| TC03 | Connect to a restricted IP | Connection is handled according to policy | PASS – network ALLOW/DENY enforcement verified |
| TC04 | Monitor a specific PID | Only target process events are reported | PASS – PID and cgroup isolation verified on the VM |
| TC05 | Execute an unauthorized program | Operation is denied according to policy | Requires separate verification |
| TC06 | Perform multiple file writes | File operation follows filesystem policy | PASS – filesystem ALLOW/DENY verified through `file_open`; separate WRITE-event audit verification remains open |
| TC07 | Stop the daemon | Kernel probes are detached | Requires verification |
| TC08 | Start the systemd service | Daemon starts successfully | Requires verification |
| TC09 | Validate JSON policy | Valid policies are accepted and invalid policies rejected | PASS – unit testing |
| TC10 | Test policy matching | ALLOW, DENY, and default behaviour are matched correctly | PASS – unit testing |
| TC11 | Generate a TCP connection | CONNECT event with destination port is captured | PASS – TCP audit test passed on Ubuntu VM |
| TC12 | Test cgroup isolation | Target process events are isolated correctly | PASS – target-program logging verified on the VM |

## 6. Event Delivery Delay Benchmarking

The benchmark is located at `benchmarks/latency.py`.

Run it from the repository root using:

`sudo python3 -m benchmarks.latency`

The benchmark launches 200 `/bin/true` processes and measures the delay from the kernel event timestamp to daemon reporting. This is **event delivery delay**, not execution time inside the eBPF hook.

### Latest Ubuntu VM Result – 23 December 2026

| Run | Expected Events | Events Captured | Lost Events | Median Delivery Delay | Maximum Delivery Delay |
|---|---:|---:|---:|---:|---:|
| 1 | ~202 | 202 | 0 | 0.507 ms | 2.388 ms |

**Observation:** All 202 expected events were captured, with zero lost events. The median event delivery delay was 0.507 ms.

## 7. Policy Testing

Policy testing was performed using Person 3's implementation in a separate Ubuntu QA worktree.

The following modules were executed:

- `tests/test_policy.py`
- `tests/test_policy_validation.py`
- `tests/test_policy_maps.py`
- `tests/test_week2_cli.py`
- `tests/test_policy_matching.py`

**Result: 52 passed in 0.215 seconds.**

Coverage included:
- IPv4 and IPv6 network rules.
- Filesystem path rules and directory boundaries.
- Policy validation.
- Policy-map key layout.
- CLI policy loading and validation.
- CIDR and directory matching.
- DENY priority over ALLOW.
- Default policy behaviour.

**Verified runtime results:**
- Network ALLOW and DENY enforcement tests passed.
- Filesystem ALLOW and DENY enforcement tests passed through the `file_open` LSM hook.

**Verified runtime results:**
- Policy-map insertion, replacement, and removal: PASS - `tests/test_daemon.py::test_policy_load_replace_unload` and `tests/test_kernel.py::test_reload_and_unload`.
- Network default-deny behaviour: PASS - `tests/test_kernel.py::test_network_policy`.
- Filesystem default-deny behaviour: PASS - `tests/test_kernel.py::test_path_policy`.
- Network ALLOW behaviour: PASS - `tests/test_policy_enforcement.py::test_network_allow_permits_connection`.

**Status:** Policy unit tests, policy-map lifecycle, default-deny behaviour, and tested network and filesystem enforcement cases passed.

## 8. Security Testing

All security tests will be performed in an isolated Ubuntu test environment using harmless test programs, localhost connections, and temporary files.

Each test will record:

- Attempted activity.
- Detection status.
- Blocking status.
- Alert or log evidence.
- Test result (PASS/FAIL).

Current security findings:
- PID and cgroup isolation tests passed, including target-program logging on the VM.
- Policy unit tests passed.
- Network ALLOW/DENY enforcement passed through the `socket_connect` LSM hook.
- Filesystem ALLOW/DENY enforcement passed through the `file_open` LSM hook.
- TCP audit runtime test passed on the Ubuntu VM.
- The `vfs_write` hook is audit-only; separate WRITE-event monitoring verification remains open.
- Policy-map insertion/removal and default-deny behaviour passed the runtime tests listed above.

## 9. Known Issues and Limitations

1. Runtime policy-map insertion and removal passed: `test_policy_load_replace_unload` and `test_reload_and_unload`.
2. Network and filesystem default-deny behaviour passed: `test_network_policy` and `test_path_policy`.
3. Separate `vfs_write` WRITE-event monitoring verification remains open; the hook is audit-only.
4. Event-decoder compatibility passed: `tests/test_events.py::test_layout_matches_kg_common_h`.
5. eBPF testing requires compatible Linux kernel headers, BCC, and root privileges.
6. Systemd packaging and lifecycle verification remain pending.

**Resolved:**
- Network and filesystem ALLOW/DENY enforcement tests passed.
- TCP audit runtime test passed on the Ubuntu VM.
- The 28 December full regression suite completed with 128 passed, 0 failed, and 0 skipped (69 warnings, 95.57 seconds).

## 10. Expected Outcome

KernelGuard should:

- Monitor the target process and capture relevant security events.
- Isolate target processes using PID and cgroup filtering.
- Detect unauthorized activities.
- Apply configured network and filesystem security policies.
- Block restricted operations where kernel enforcement is implemented.
- Generate appropriate security alerts and logs.
- Clean up resources when the daemon stops.
- Operate reliably through the systemd service.

All expected behaviours must be verified through appropriate unit, integration, and real-kernel tests before being reported as completed.

## 11. Overall QA Status – 22 December 2026 (Historical Snapshot)

| QA Activity | Status |
|---|---|
| Environment setup | Completed |
| Test planning documentation | Updated |
| Latency benchmarking | Completed; further investigation required |
| PID isolation | Tested; issue identified |
| Cgroup isolation | Tested; issue identified |
| Policy unit testing | 52 tests passed |
| Policy source inspection | Completed |
| Live policy enforcement | Pending |
| TCP audit test preparation | Completed |
| TCP audit runtime testing | Pending integration |
| File-write audit testing | Pending integration |
| Full regression testing | Pending rerun |
| Systemd packaging verification | Pending |
| Final security report | Pending |

**Historical conclusion (22 December):** At that time, integration, runtime enforcement, regression, and packaging checks were still pending.

## 12. Overall QA Status – 28 December 2026

| QA Activity | Latest Status |
|---|---|
| Environment setup | Completed |
| Test planning documentation | Updated |
| Latency benchmarking | Completed – 202 events captured, 0 lost |
| PID isolation | PASS |
| Cgroup isolation | PASS |
| Policy unit testing | PASS – 52 tests |
| Network ALLOW/DENY enforcement | PASS |
| Filesystem ALLOW/DENY enforcement through `file_open` | PASS |
| TCP audit runtime test | PASS |
| Separate `vfs_write` WRITE-event monitoring | Verification pending |
| Policy-map insertion/removal | PASS - `test_policy_load_replace_unload`; `test_reload_and_unload` |
| Default-deny runtime behaviour | PASS - `test_network_policy`; `test_path_policy`; `test_network_allow_permits_connection` |
| Event-decoder compatibility | PASS - `test_layout_matches_kg_common_h` |
| Full regression suite | PASS – 128 passed, 0 failed, 0 skipped |
| Systemd packaging and lifecycle | Pending |
| Final security report | QA results documented; further open checks remain |

**Current conclusion:** Core runtime enforcement and TCP audit tests passed, and the complete regression suite passed on the Ubuntu VM. Separate WRITE-event monitoring and systemd packaging still require verification before final project validation.