# KernelGuard – Week 2 Tasks and Progress
## Person 4: Packaging & Security QA

### 1. Overview

Week 2 focuses on testing, benchmarking, security validation, regression testing, policy integration, and packaging of the KernelGuard project.

The main responsibility of Person 4 is to verify system behaviour, identify issues, document test results, coordinate with team members, and prepare the project for demonstration.

### 2. File-Write Audit Testing

Planned activities:
- Prepare a test to verify file-write event monitoring.
- Verify the `vfs_write` hook.
- Create temporary files and perform safe write operations.
- Verify that KernelGuard captures WRITE events and corresponding file paths.

**Current status:**
- Person 1 shared an updated implementation containing a file-write monitoring hook.
- The reviewed implementation is audit-only.
- The `vfs_write` hook is audit-only; separate WRITE-event monitoring verification is not yet confirmed.
- Filesystem ALLOW/DENY enforcement was verified through the `file_open` LSM hook.

### 3. Network Audit Testing

Planned activities:
- Prepare a test to verify TCP connection monitoring.
- Verify the `tcp_connect` hook.
- Test safe localhost connections.
- Verify that KernelGuard captures CONNECT events and destination ports.

**Current status:**
- `tests/test_tcp_audit.py` has been created.
- Python syntax validation completed successfully.
- Runtime TCP audit testing completed successfully on the Ubuntu VM.

### 4. Event Delivery Delay Benchmarking

Activities completed:
- Moved the benchmark to `benchmarks/latency.py`.
- Measured event delivery delay from kernel timestamp to daemon reporting.
- Recorded captured events and lost events.
- Calculated median and maximum delivery delay.

Run from the repository root:

`sudo python3 -m benchmarks.latency`

#### Latest Ubuntu VM Result – 23 December 2026

| Run | Expected Events | Events Captured | Lost Events | Median Delivery Delay | Maximum Delivery Delay |
|---|---:|---:|---:|---:|---:|
| 1 | ~202 | 202 | 0 | 0.507 ms | 2.388 ms |

**Observation:** All 202 expected events were captured with zero lost events. This measures event delivery delay, not execution time inside the eBPF hook.

### 5. PID and Cgroup Isolation Testing

Activities performed:
- Executed `demos/pid_scope.py`.
- Checked PID-based process monitoring.
- Checked cgroup-based process monitoring.
- Verified exclusion of unrelated process events.

**Observed results:**
- Target process execution: PASS.
- Background noise generation: PASS.
- No foreign events in target log: PASS.
- Every target program logged: PASS.
- No events lost: PASS.

**Current status:** Target-program logging passed on the VM following the latest kernel hook fixes.

### 6. Regression Testing

Activities performed:
- Executed the complete regression test suite after the kernel and BCC fixes.
- Earlier regression run (23 December): 113 passed, 1 expected failure, and 0 unexpected failures.
- Verified successful target-program logging on the VM.

**Latest full regression results – 28 December 2026:**
- Passed: 128
- Failed: 0
- Skipped: 0
- Warnings: 69
- Execution time: 95.57 seconds

**Current status:** The complete regression suite passed successfully on the Ubuntu VM. The December 23 results are retained below as historical results.

### 7. Security Audit

Planned activities:
- Verify process isolation.
- Review event filtering and policy handling.
- Test safe and unauthorized operations where enforcement is implemented.
- Document security limitations and findings.

**Current findings:**
- PID and cgroup isolation testing passed, including target-program logging.
- Policy unit tests passed.
- Network ALLOW/DENY enforcement was verified successfully.
- Filesystem ALLOW/DENY enforcement was verified successfully through the `file_open` LSM hook.
- The TCP audit test passed on the Ubuntu VM.
- The `vfs_write` hook is audit-only; separate file-write event-monitoring verification remains distinct from filesystem blocking tests.

### 8. Policy Enforcement Testing

Coordination with Person 3 was carried out to review policy implementation and prepare QA.

#### Policy Test Results

The following test modules were executed in a separate Ubuntu QA worktree using Person 3's code (commit `bab60a3`):

- `tests/test_policy.py`
- `tests/test_policy_validation.py`
- `tests/test_policy_maps.py`
- `tests/test_week2_cli.py`
- `tests/test_policy_matching.py`

**Result: 52 passed in 0.215 seconds.**

Coverage included:
- IPv4 and IPv6 network rule generation.
- Filesystem path rules and directory boundaries.
- Policy validation.
- Kernel policy-map key layout.
- CLI policy loading and validation.
- CIDR and directory matching.
- DENY priority over ALLOW.
- Default policy behaviour.

#### Source Inspection

The following components were identified:
- `kernelguard/policy_maps.py`: `compile_policy()` and `make_key()`.
- `kernelguard/daemon.py`: `load_policy()` and policy-map insertion.
- `kernelguard/bpf/kg_common.h`: network and filesystem policy maps and verdict lookup functions.

**Current status:**
- Policy unit tests: PASS (52 tests).
- Source-level integration: reviewed.
- Network ALLOW/DENY enforcement: PASS.
- Filesystem ALLOW/DENY enforcement: PASS.
- Runtime policy-map insertion and removal: requires separate verification.

### 9. Systemd Packaging

Planned activities:
- Prepare and verify the systemd service configuration.
- Check service startup, shutdown, and status.
- Document installation and execution steps.

**Current status:** Packaging verification remains to be completed and documented.

### 10. Documentation and Test Files

Person 4 maintains the following QA documents and test files:

| File | Current status |
|---|---|
| `tests/test_tcp_audit.py` | Runtime test executed and passed |
| `tests/test_file_write_audit.py` | Dedicated audit test status still requires verification |
| `tests/regression_report.md` | Check whether the final 128-test result needs to be added |
| `docs/qa_report.md` | Final regression results documented and pushed to the `person-4` branch |
| `tests/policy_qa_report.md` | Contains the earlier 52 passing policy unit-test results |
| `docs/security_audit.md` | Review and update if security findings are maintained there |
| `benchmarks/latency.py` | Event delivery benchmark |

### 11. Team Coordination

- **Person 1:** eBPF hooks for file-write and network monitoring.
- **Person 2:** Daemon, event capture, and process isolation.
- **Person 3:** Policy implementation and CLI.
- **Person 4:** Testing, benchmarking, security QA, packaging, and documentation.

Testing that depends on unfinished modules will be performed after the responsible team members complete and integrate their implementations.

### 12. Expected Outcome

The objective is to:
- Complete planned QA activities.
- Verify event monitoring and process isolation.
- Validate policy behaviour and enforcement.
- Test file-write and network auditing.
- Complete regression and packaging verification.
- Document verified results, limitations, and remaining issues.
- Prepare KernelGuard for final review and demonstration.

**Overall status:** Core runtime QA and full regression testing have been completed successfully on the Ubuntu VM. Network and filesystem policy enforcement, TCP audit, PID/cgroup isolation, policy-map lifecycle, default-deny behaviour, and event-decoder compatibility passed. Separate WRITE-event monitoring and systemd packaging remain open.

### 13. Kernel Runtime Verification – 23 December 2026

Following Person 2's kernel test updates (commit `580697e`), additional runtime QA was completed on the Ubuntu 24.04 VM running kernel `7.0.0-44-generic`.

**BTF availability:**
- Verified `/sys/kernel/btf/vmlinux` exists.
- BTF information required for fentry hooks is available.

**Repeated path-policy testing:**
- Tests: `test_root_path_rule` and `test_path_policy`.
- Repeated 10 consecutive times.
- Result: 2 passed in every run (20 individual test executions passed).

**Complete kernel test module:**
- Command: `sudo python3 -m pytest tests/test_kernel.py -q`
- Passed: 13
- Failed: 0
- Warnings: 46
- Execution time: 40.87 seconds.

**Remaining work:**
- TCP audit runtime verification depends on Person 1's hook integration.
- File-write audit runtime verification remains pending.
- Production kernel-level blocking and full regression testing require separate verification.

**Status:** Kernel test module and repeated path-policy tests passed on the project VM.

### 14. Full Regression Test – 23 December 2026

Executed the complete project test suite:

`sudo python3 -m pytest tests/ -q`

**Results:**
- Passed: 113
- Expected failures (xfail): 1
- Unexpected failures: 0
- Warnings: 50
- Execution time: 148.78 seconds (2 minutes 28 seconds)

The expected failure is the TCP audit test, which remains dependent on Person 1's production hook integration.

**Status:** Full regression testing completed with no unexpected failures. TCP audit runtime testing passed. Separate `vfs_write` file-write audit QA and packaging verification remain pending.

### 15. Final Runtime QA and Regression Verification – 28 December 2026

**Environment:** Ubuntu 24.04 VM, kernel `7.0.0-44-generic`, Python 3.12.3, pytest 7.4.4, BCC 0.37.0.

**Source revision:** `main` – `317a30b` (PR #6 merged).

**Full regression command:**

`sudo python3 -m pytest -rs -v`

**Results:**
- Total tests: 128
- Passed: 128
- Failed: 0
- Skipped: 0
- Warnings: 69
- Execution time: 95.57 seconds

**Runtime enforcement verification:**
- Network DENY: PASS.
- Network ALLOW: PASS.
- Filesystem DENY: PASS.
- Filesystem ALLOW: PASS.
- TCP audit event test: PASS.

All five targeted network, filesystem, and TCP audit tests passed. No BPF LSM-related tests were skipped on the Ubuntu VM.

**Conclusion:** Core runtime enforcement QA and full regression testing passed successfully. Policy-map lifecycle, default-deny behaviour, and event-decoder compatibility are verified. Separate WRITE-event monitoring and systemd packaging remain to be completed.
