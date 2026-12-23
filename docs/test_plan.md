# KernelGuard – Test Plan

**Project:** KernelGuard – Linux Security Monitoring and Protection System

**Role:** Person 4 – Packaging and Security QA

**Prepared by:** Marimganti Lakshmi Sahana

**Original Date:** 14 December 2026

**Updated:** 22 December 2026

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
- Earlier latency benchmarking included four recorded runs; the latest post-fix VM verification captured all 202 expected events with zero losses.
- PID and cgroup isolation testing passed, including target-program logging on the VM.
- Policy unit testing completed with 52 passing tests.
- TCP audit test created and syntax-checked.
- File-write and network runtime testing pending hook integration.
- Full regression completed: 113 passed, 1 expected failure (xfail), 0 unexpected failures.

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
| TC02 | Write to a test file | WRITE event is detected | Pending integration |
| TC03 | Connect to a restricted IP | Connection is handled according to policy | Pending runtime enforcement |
| TC04 | Monitor a specific PID | Only target process events are reported | PASS – PID and cgroup isolation verified on the VM |
| TC05 | Execute an unauthorized program | Operation is denied according to policy | Pending enforcement verification |
| TC06 | Perform multiple file writes | File-write events are detected and policy is enforced | Pending integration |
| TC07 | Stop the daemon | Kernel probes are detached | Requires verification |
| TC08 | Start the systemd service | Daemon starts successfully | Requires verification |
| TC09 | Validate JSON policy | Valid policies are accepted and invalid policies rejected | PASS – unit testing |
| TC10 | Test policy matching | ALLOW, DENY, and default behaviour are matched correctly | PASS – unit testing |
| TC11 | Generate a TCP connection | CONNECT event with destination port is captured | Test prepared; runtime pending |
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

**Remaining verification:**
- Runtime insertion and removal of policy-map entries.
- Actual network ALLOW and DENY enforcement.
- Actual filesystem ALLOW and DENY enforcement.
- Default-deny behaviour in the running eBPF program.

**Status:** Policy unit tests passed. Live kernel-level enforcement remains pending verification.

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
- Live kernel-level policy enforcement has not been verified.
- Reviewed file-write monitoring implementation is audit-only.
- File-write blocking has not been verified.
- TCP audit runtime testing is pending integration.

## 9. Known Issues and Limitations

1. Live policy-map insertion and removal require runtime verification.
2. Actual network and filesystem policy enforcement remains unverified.
3. TCP and file-write audit hooks require integration into the Person 4 working branch.
4. Event-decoder compatibility with the updated eBPF event structure must be checked.
5. eBPF testing requires compatible Linux kernel headers, BCC, and root privileges.
6. Systemd packaging and lifecycle verification remain pending.

**Resolved:** The latest benchmark captured all 202 expected events with zero losses. Target-program logging passed on the VM. The full regression suite completed with 113 passed, 1 expected failure, and 0 unexpected failures.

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

## 11. Overall QA Status – 22 December 2026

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

**Conclusion:** Week 2 QA has produced benchmark results, identified process-isolation issues, and verified policy unit tests. Remaining integration, runtime enforcement, regression, and packaging checks must be completed before final project validation.