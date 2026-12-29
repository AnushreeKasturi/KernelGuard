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

## 3. Event Delivery Delay Benchmark

The benchmark is located at `benchmarks/latency.py`.

Run it from the repository root using:

`sudo python3 -m benchmarks.latency`

The benchmark launches 200 `/bin/true` processes and measures the delay from kernel event timestamp to daemon reporting. This measures **event delivery delay**, not execution time inside the eBPF hook.

### Latest Ubuntu VM Result – 23 December 2026

| Run | Expected Events | Events Captured | Lost Events | Median Delivery Delay | Maximum Delivery Delay |
|---|---:|---:|---:|---:|---:|
| 1 | ~202 | 202 | 0 | 0.507 ms | 2.388 ms |

**Observation:** All 202 expected events were captured, with zero lost events. The median event delivery delay was 0.507 ms.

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
| Every target program was logged | PASS |
| No events lost | PASS |

Target-program logging passed in the latest VM verification.

**Status:** PID and cgroup isolation testing passed on the VM following the kernel hook fixes.

## 5. Regression Testing

Historical baseline — earlier full pytest run (before the BCC and kernel-hook fixes):

- Passed: 29
- Failed: 1
- Errors: 10
- Warnings: 13

The historical failures included missing EXEC events and BPF compilation errors. The compilation issue was subsequently resolved by upgrading BCC to 0.37.0.

**Latest full regression results – 23 December 2026:**

- Passed: 113
- Expected failures (xfail): 1
- Unexpected failures: 0
- Warnings: 50
- Execution time: 148.78 seconds (2 minutes 28 seconds)

**Status:** Full regression suite completed successfully with no unexpected failures.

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

1. Live kernel-level policy enforcement is pending runtime verification.
2. File-write and network audit testing is pending hook integration.
3. Event-decoder compatibility with the updated eBPF event structure requires verification.

**Resolved:** The latest latency benchmark captured all 202 expected events with zero losses. Target-program logging passed on the VM, and the full regression suite completed with 113 passed, 1 expected failure, and 0 unexpected failures.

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

## 12. Kernel Runtime Verification – 23 December 2026

Following Person 2's kernel test updates (commit `580697e`), additional runtime QA was performed on the Ubuntu 24.04 VM running kernel `7.0.0-44-generic`.

### 12.1 BTF Availability

Verified that the kernel BTF information required by fentry hooks is available:

```bash
ls -la /sys/kernel/btf/vmlinux
```

**Result:** BTF file present.

### 12.2 Repeated Path Policy Tests

Executed the following tests 10 consecutive times:

- `test_root_path_rule`
- `test_path_policy`

**Result:** 2 passed in each run (20 individual test executions passed).

### 12.3 Complete Kernel Test Module

Executed:

`sudo python3 -m pytest tests/test_kernel.py -q`

**Result:**
- Passed: 13
- Failed: 0
- Warnings: 46
- Execution time: 40.87 seconds

The tests covered eBPF program loading, process isolation, PID attachment and cleanup, IPv4 and IPv6 policy verdicts, filesystem path policies, and reload/unload behaviour.

Warnings included BCC deprecation warnings and a Python fork-related warning.

### 12.4 TCP Audit Test Status

The TCP audit test in `tests/test_tcp_audit.py` is marked as an expected failure (`xfail`) because it still depends on Person 1's production TCP/file hook integration.

### 12.5 QA Assessment

The updated kernel test module and repeated path-policy tests passed successfully on the project VM.

However, production kernel-level blocking and complete integration of Person 1's hooks remain separate verification tasks.

**Status:** Kernel test module passed. Repeated path-policy verification passed. Further integration QA remains pending.

### 12.6 Full Regression Test – 23 December 2026

Executed the complete project test suite:

`sudo python3 -m pytest tests/ -q`

**Results:**
- Passed: 113
- Expected failures (xfail): 1
- Unexpected failures: 0
- Warnings: 50
- Execution time: 148.78 seconds (2 minutes 28 seconds)

The expected failure is the TCP audit test, which remains dependent on Person 1's production hook integration.

**QA Assessment:** The complete test suite finished with 113 passing tests and no unexpected failures. TCP production integration and remaining packaging/security verification are still pending.

## 13. Independent Filesystem Enforcement QA – 24 December 2026

Person 4 independently tested the filesystem LSM enforcement implementation from Person 1's `person-1-kernel-hooks` branch.

**Implementation tested:** Commit `1d8004b` (includes filesystem enforcement commit `2156333`).

**Environment:** Ubuntu 24.04 VM, Linux kernel `7.0.0-44-generic`, Python 3.12.3, BCC 0.37.0.

### 13.1 Runtime Test Results

Executed:

- `test_file_allow_permits_write`
- `test_file_deny_blocks_write`

**Command:** `sudo python3 -m pytest tests/test_policy_enforcement.py::test_file_allow_permits_write tests/test_policy_enforcement.py::test_file_deny_blocks_write -v -s`

**Result: 2 xpassed, 0 failures, 9 warnings in 12.23 seconds.**

Both tests passed their assertions:
- Allowed-file test: writing to the allowed directory succeeded.
- Denied-file test: writing to the denied directory was blocked, and the test's denial assertions passed.

The tests remain marked `xfail`; XPASS indicates that the expected functionality is now passing.

### 13.2 QA Assessment

Independent Ubuntu VM testing confirms that filesystem ALLOW and DENY enforcement works through the `file_open` LSM hook and policy maps in the tested implementation.

The separate `vfs_write` hook remains audit-only.

TCP CONNECT enforcement testing remains pending further confirmation from Person 1. No network enforcement result is claimed in this report.

**Status:** Filesystem enforcement independently verified by Person 4. TCP CONNECT verification pending.

## 14. Final Full Regression – 28 December 2026

**Environment:** Ubuntu 24.04 VM, kernel 7.0.0-44-generic, Python 3.12.3, pytest 7.4.4, BCC 0.37.0.

**Source revision:** main – 317a30b (PR #6 merged).

**Command:** `sudo python3 -m pytest -rs -v`

**Final result:**
- Total tests: 128
- Passed: 128
- Failed: 0
- Skipped: 0
- Warnings: 69
- Execution time: 95.57 seconds

**Enforcement verification:**
All four policy enforcement tests (network DENY, network ALLOW, file DENY and file ALLOW) and the TCP audit test executed and passed. No BPF LSM-related tests were skipped.

**Conclusion:** The full regression suite passed successfully on the Ubuntu VM. KernelGuard policy enforcement and TCP audit QA verification completed successfully.
