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
| TC01 | Pending | File-write runtime verification awaits hook integration and successful BPF loading. |
| TC02 | Tested | Target-program execution logging passed on the VM. |
| TC03 | Pending | TCP audit runtime verification awaits hook integration and successful BPF loading. |
| TC04 | Tested | PID and cgroup isolation and target-program logging passed on the VM. |
| TC05 | Tested | Latency measurements completed; results documented in the QA report. |
| TC06 | Partially tested | 52 policy-related unit tests passed on Ubuntu; live kernel enforcement remains pending. |
| TC07 | Tested | Full regression suite: 113 passed, 1 expected failure (xfail), 0 unexpected failures. |

### Important QA Limitations

- The earlier BPF compilation failure caused by BCC 0.29.1 incompatibility
  with kernel 7.0 headers was resolved by upgrading to BCC 0.37.0.
- Person 1's reviewed TCP and file-write hook changes have not yet
  been integrated into the Person 4 branch.
- The file-write hook reviewed in Person 1's branch is audit-only;
  actual write blocking has not been verified.
- Runtime policy enforcement remains pending integration and testing.
- Full regression validation completed on 23 December 2026: 113 passed,
  1 expected failure (xfail), 0 unexpected failures.

## 8. Conclusion

The tests folder contains the QA documentation and test preparation
for KernelGuard's monitoring, policy, and performance functionality.

Policy unit testing, isolation checks, latency measurements, and full
regression testing have been performed. TCP and file-write runtime
verification and live policy enforcement remain pending.

Test results will be updated as the remaining integration and
runtime verification activities are completed.
