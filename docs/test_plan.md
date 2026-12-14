# KernelGuard – Test Plan

**Project:** KernelGuard – Linux Security Monitoring and Protection System

**Role:** Person 4 – Packaging and Security QA

**Prepared by:** Marimganti Lakshmi Sahana

**Date:** 14 December 2026

## 1. Objective

The objective of this test plan is to verify that KernelGuard correctly monitors suspicious process activities, detects unauthorized operations, blocks activities according to security policies, and generates appropriate security alerts.

## 2. Scope of Testing

The following functionalities will be tested:

1. Process execution monitoring (execve).
2. Network connection monitoring (tcp_connect).
3. Filesystem write monitoring (vfs_write).
4. Process ID (PID) filtering.
5. JSON policy enforcement.
6. Unauthorized activity blocking.
7. Security alert generation.
8. Daemon startup and shutdown.
9. Cgroup-based process isolation.

## 3. Testing Environment

- Operating System: Ubuntu Linux
- Programming Language: Python 3
- Kernel Technology: eBPF
- BCC: BPF Compiler Collection
- Compiler: GCC
- Testing Framework: pytest
- Version Control: Git and GitHub

Exact OS, kernel, and BCC versions will be recorded after environment setup.

## 4. Week-wise Testing Plan

### Week 1 – Environment and Test Planning
- Prepare the Linux testing environment.
- Install required development tools.
- Prepare the testing directory.
- Document the testing strategy.

### Week 2 – Functional Testing
- Test filesystem write interception.
- Measure eBPF hook latency.
- Verify PID-based monitoring.
- Prepare the Mid-Project test results.

### Week 3 – Security Testing
- Test unauthorized program execution.
- Test unauthorized network connections.
- Test mass file-writing activities.
- Verify whether unauthorized actions are blocked and logged.

### Week 4 – Integration and Regression Testing
- Test daemon startup and shutdown.
- Verify cgroup integration.
- Test systemd service functionality.
- Run all tests again and prepare the final security report.

## 5. Test Cases

| Test ID | Test Scenario | Expected Result |
|---|---|---|
| TC01 | Execute a monitored program | Execution event is detected |
| TC02 | Write to a test file | File-write event is detected |
| TC03 | Connect to a restricted IP | Connection is blocked according to policy |
| TC04 | Monitor a specific PID | Only target process events are reported |
| TC05 | Execute an unauthorized program | Operation is denied according to policy |
| TC06 | Perform multiple file writes | Unauthorized writes are detected and blocked |
| TC07 | Stop the daemon | Kernel probes are detached |
| TC08 | Start the systemd service | Daemon starts successfully |

## 6. Performance Testing

The performance benchmark will measure the overhead of eBPF hooks.

**Target:** Hook latency below 1 millisecond, as specified in the project requirements.

Actual measurements will be recorded during Week 2.

## 7. Security Testing

All security tests will be performed in an isolated Ubuntu test environment using harmless test scripts and temporary files.

Each test will record:
- Attempted activity.
- Detection status.
- Blocking status.
- Alert or log evidence.
- Test result (PASS/FAIL).

## 8. Expected Outcome

KernelGuard should monitor the target process, detect unauthorized activities, enforce configured security policies, generate alerts, and clean up resources when the daemon stops.

## 9. Known Limitations

- Testing depends on compatible Linux kernel and BCC versions.
- Some eBPF capabilities require root privileges.
- Blocking functionality depends on supported kernel enforcement mechanisms.
- Results may vary depending on kernel configuration.
