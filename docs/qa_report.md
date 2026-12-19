
# KernelGuard – Week 2 QA Report

## 1. Introduction

This report documents the quality assurance activities performed by Person 4 – Packaging & Security QA for the KernelGuard project.

The objective is to verify event monitoring, process isolation, latency, regression behaviour, and policy integration.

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

Person 3 has implemented the initial policy and CLI functionality.

The planned QA checks include:

- Network ALLOW and DENY rules.
- Filesystem ALLOW and DENY rules.
- Default policy behaviour.
- Policy configuration validation.
- CLI command execution.

**Important:** Actual kernel-level policy enforcement through eBPF maps is still pending integration. The CLI block flags currently display a notice and do not enforce restrictions.

**Status:** Integration testing pending.

## 7. File-Write and Network Auditing

Person 1 has shared updated eBPF source code containing file-write and TCP connection monitoring hooks. Integration into the project is still pending.

- File-write monitoring is currently audit-only.
- File-write blocking is not implemented.
- Updated source integration and event-decoder compatibility must be verified.

**Status:** Testing pending the updated branch integration.

## 8. Known Issues

1. Inconsistent event counts in latency benchmark runs.
2. Some target EXEC events are missing in PID and cgroup isolation tests.
3. Full regression suite requires successful rerun.
4. Actual policy enforcement is pending integration.
5. File-write and network audit testing is pending integration.

## 9. Conclusion

Initial Week 2 QA activities include latency benchmarking, PID and cgroup isolation testing, and preparation for policy, file-write, and network auditing.

The observed failures and integration dependencies have been reported to the respective team members.

Further testing and report updates will be completed after the required fixes and integration are available.
