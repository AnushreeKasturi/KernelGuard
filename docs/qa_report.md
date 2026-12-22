# KernelGuard – Week 2 QA Report

## 1. Introduction

This report documents the quality assurance activities performed by Person 4 – Packaging & Security QA for the KernelGuard project.

The objective is to verify event monitoring, process isolation, latency, regression behaviour, policy integration, and preparation for file-write and network auditing.

## 2. Testing Environment

| Component | Configuration |
|---|---|
| Operating System | Ubuntu 24.04 LTS |
| Python | 3.12.3 |
| GCC | 13.3.0 |
| Git | 2.43.0 |
| Testing Framework | pytest 7.4.4 |
| Virtual Machine | VirtualBox |
| RAM | 4 GB |
| CPU | 2 cores |

## 3. Latency Benchmark Testing

The `latency.py` script was created to measure event-processing latency.

The benchmark executes multiple test processes and records captured events, median latency, maximum latency, and lost events.

### Observed Results

| Run | Events Captured | Median Latency | Maximum Latency |
|---|---:|---:|---:|
| 1 | 181 | 0.265 ms | 1.623 ms |
| 2 | 10 | 0.761 ms | 10.434 ms |
| 3 | 47 | 0.301 ms | 0.977 ms |
| 4 | 3 | 0.907 ms | 2.451 ms |

**Observation:** Event counts varied across runs. Further investigation is required to identify the cause.

## 4. PID and Cgroup Isolation Testing

The isolation demo was executed using:

```bash
sudo python3 demos/pid_scope.py
```

### Observed Results

| Test Case | Result |
|---|---|
| Target process ran normally | PASS |
| Background noise was running | PASS |
| No foreign events in target log | PASS |
| Every target program was logged | FAIL |
| No events lost | PASS |

Both PID and cgroup modes showed missing target EXEC events.

**Status:** Further investigation is required with the controller and eBPF team members.

## 5. Regression Testing

An earlier full pytest run produced the following results:

- Passed: 29
- Failed: 1
- Errors: 10
- Warnings: 13

The failures included missing EXEC events and BPF-related errors.

**Status:** Full regression testing must be repeated after integration and fixes.

## 6. Policy Testing

Person 3 implemented the initial policy and CLI functionality.

The QA activities covered:

- Network ALLOW and DENY rules.
- Filesystem ALLOW and DENY rules.
- Default policy behaviour.
- Policy configuration validation.
- CLI command execution.
- Policy map key generation and matching.

**Important:** Unit tests and source-level policy integration were verified, but actual kernel-level policy enforcement through eBPF maps has not yet been verified.

## 7. File-Write and Network Auditing

Person 1 shared updated eBPF source code containing file-write and TCP connection monitoring hooks.

The changes are available on the separate `person-1-kernel-hooks` branch. They have not yet been integrated into the Person 4 working branch.

- File-write monitoring is audit-only in the reviewed implementation.
- File-write blocking has not been verified.
- TCP connection monitoring requires integration and runtime testing.
- Event-decoder compatibility must be verified after integration.

**Status:** QA test preparation is in progress. Runtime testing is pending integration.

## 8. Known Issues

1. Inconsistent event counts in latency benchmark runs.
2. Some target EXEC events are missing in PID and cgroup isolation tests.
3. Full regression suite requires a successful rerun.
4. Live kernel-level policy enforcement is pending runtime verification.
5. File-write and network audit testing is pending hook integration.
6. Event-decoder compatibility with the updated eBPF event structure requires verification.

## 9. Policy Map Integration QA – 22 December 2026

Additional policy integration testing was performed using the latest Person 3 code (commit `bab60a3`) in a separate Ubuntu QA worktree.

### 9.1 Policy Test Results

The following test modules were executed:

- `tests/test_policy.py`
- `tests/test_policy_validation.py`
- `tests/test_policy_maps.py`
- `tests/test_week2_cli.py`
- `tests/test_policy_matching.py`

**Result: 52 passed in 0.215 seconds.**

The tests covered:

- Network IPv4 and IPv6 rule generation.
- Filesystem path rule generation and directory boundaries.
- Policy validation and invalid configurations.
- Kernel policy-map key layout.
- CLI policy loading and validation.
- CIDR and directory policy matching.
- Deny-rule priority over allow rules.
- Default policy behaviour.

The path-boundary test initially failed on Windows because of platform-specific path normalization. It passed successfully when rerun on Ubuntu.

### 9.2 Daemon and Policy Map Source Inspection

The following integration components were identified in Person 3's code:

- `kernelguard/policy_maps.py` contains `compile_policy()` and `make_key()`.
- `kernelguard/daemon.py` contains `load_policy()` and inserts rules into the corresponding kernel maps.
- The daemon configures network and filesystem default-deny flags and enables policy mode.
- `kernelguard/bpf/kg_common.h` declares IPv4, IPv6, and filesystem policy maps and contains verdict lookup functions.

Python syntax validation of `kernelguard/daemon.py` passed.

### 9.3 Remaining Integration Verification

The source-level integration is present, but live kernel enforcement has not yet been verified.

Further QA is required for:

- Runtime insertion and removal of policy-map entries.
- Network ALLOW and DENY enforcement.
- Filesystem ALLOW and DENY enforcement.
- Default-deny behaviour in the running eBPF program.
- Deny-rule priority during actual kernel operations.

**Status:** Policy unit tests passed. Source-level integration identified. Runtime eBPF enforcement testing pending.

## 10. Person 4 TCP Audit QA Preparation

The test file `tests/test_tcp_audit.py` has been created and committed to the Person 4 branch.

The test is designed to verify:

- Outgoing TCP connection monitoring.
- CONNECT event generation.
- Destination port reporting.
- Successful connection to a local test server.

Python syntax validation was completed successfully.

**Status:** Test preparation completed. Runtime execution is pending integration of the TCP hook into the Person 4 working branch.

## 11. Conclusion

Week 2 QA activities include latency benchmarking, PID and cgroup isolation testing, policy unit testing, source-level policy integration inspection, and preparation for TCP and file-write auditing.

The policy test modules completed successfully with 52 passing tests. However, live kernel-level policy enforcement, TCP and file-write event capture, and full regression testing still require verification.

The identified failures and integration dependencies have been reported to the respective team members. Further testing and report updates will be completed after the required fixes and integration are available.