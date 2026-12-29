# KernelGuard – Testing Documentation

## 1. Introduction

This folder contains testing scripts, test cases, and validation
documents for the KernelGuard project.

The purpose of testing is to verify process monitoring, file-write
auditing, network connection monitoring, PID isolation, policy
handling, and performance in a Linux environment.

## 2. Testing Environment

Testing is performed using Ubuntu 24.04 LTS inside Oracle VirtualBox.

| Component | Version |
|---|---|
| Operating System | Ubuntu 24.04 LTS |
| Linux Kernel | 7.0.0-44-generic |
| Python | 3.12.3 |
| GCC | 13.3.0 |
| Clang | 18.1.3 |
| BCC | 0.37.0 |
| Pytest | 7.4.4 |

## 3. Testing Objectives

The testing activities focus on:

- Verifying process execution monitoring.
- Checking file-write audit events.
- Testing network connection audit events.
- Verifying PID-based process isolation.
- Measuring monitoring latency.
- Validating policy configuration and matching.
- Performing regression testing.

## 4. Test Cases

| Test ID | Test Description | Expected Result |
|---|---|---|
| TC01 | File-write monitoring | File-write activity should be detected and logged. |
| TC02 | Process execution monitoring | Process execution events should be monitored. |
| TC03 | Network connection monitoring | Outbound connection attempts should be detected. |
| TC04 | PID isolation | Events from unrelated processes should be filtered. |
| TC05 | Latency benchmark | Monitoring response time should be measured. |
| TC06 | Policy validation and enforcement | Policy rules should be validated and enforcement verified. |
| TC07 | Regression testing | Existing functionality should continue working correctly. |

## 5. Testing Approach

### Week 1 – Environment Setup

- Prepared the Ubuntu Linux environment.
- Installed and verified Python, GCC, Git, BCC, and kernel headers.
- Prepared environment and testing documentation.

### Week 2 – Functional and Performance QA

- Executed policy-related unit tests.
- Verified PID and cgroup isolation behaviour.
- Ran latency benchmarks and recorded event-loss information.
- Prepared TCP audit QA tests.
- Investigated eBPF compilation issues.

### Week 3 – Security Testing

Planned activities include:

- Verify process execution monitoring.
- Test TCP connection audit events.
- Test regular-file write audit events.
- Verify policy enforcement after integration.
- Perform safe temporary-file and localhost simulations.

### Week 4 – Final Validation

- Run the complete regression suite.
- Verify installation and service configuration.
- Complete remaining runtime QA.
- Prepare the final security testing report.

## 6. Safety Guidelines

- Perform tests inside the isolated Ubuntu virtual machine.
- Use harmless test files and temporary directories.
- Use localhost for network simulations.
- Do not test against external systems without authorization.
- Verify blocking behaviour only after the enforcement mechanism
  is integrated and available for testing.

## 7. Test Results and Current Status

| Test ID | Status | Notes |
|---|---|---|
| TC01 | Partially verified | Filesystem ALLOW/DENY passed through the `file_open` LSM hook; separate `vfs_write` WRITE-event monitoring remains unverified. |
| TC02 | PASS | Target-program execution logging passed on the VM. |
| TC03 | PASS | TCP audit runtime test passed on the Ubuntu VM. |
| TC04 | PASS | PID and cgroup isolation and target-program logging passed on the VM. |
| TC05 | PASS | Latency benchmark captured 202 expected events with zero losses. |
| TC06 | PASS | 52 policy unit tests, network/filesystem ALLOW/DENY enforcement, policy-map lifecycle, and default-deny checks passed. |
| TC07 | PASS | Full regression suite on 28 December: 128 passed, 0 failed, 0 skipped, 69 warnings (95.57 seconds). |

### Important QA Limitations

- The earlier BPF compilation issue caused by BCC 0.29.1 incompatibility
  with kernel 7.0 headers was resolved by upgrading to BCC 0.37.0.
- Network ALLOW/DENY enforcement passed through the `socket_connect` LSM hook.
- Filesystem ALLOW/DENY enforcement passed through the `file_open` LSM hook.
- The `vfs_write` hook is audit-only; separate WRITE-event monitoring
  verification remains open.
- Policy-map insertion/removal passed: `test_policy_load_replace_unload` and `test_reload_and_unload`.
- Network and filesystem default-deny checks passed: `test_network_policy` and `test_path_policy`.
- Event-decoder compatibility passed: `tests/test_events.py::test_layout_matches_kg_common_h`.
- Systemd packaging and lifecycle verification remain pending.
- Final regression validation completed on 28 December 2026:
  128 passed, 0 failed, 0 skipped, with 69 warnings in 95.57 seconds.

## 8. Conclusion

The tests folder contains the QA documentation and test preparation
for KernelGuard's monitoring, policy, and performance functionality.

Policy unit testing, PID and cgroup isolation, latency benchmarking,
TCP audit testing, network and filesystem ALLOW/DENY enforcement, and
full regression testing have been completed successfully.

Separate WRITE-event monitoring and systemd packaging checks remain open.

Test results will be updated as the remaining verification activities
are completed.
