# KernelGuard – Week 2 Tasks and QA Report

## 1. Overview

This document records Person 4's Week 2 activities for the KernelGuard project, covering security QA, kernel-level testing, policy verification, performance benchmarking, systemd packaging, and documentation.

**Role:** Person 4 – Packaging and Security QA

**Environment:** Ubuntu 24.04 VM, kernel `7.0.0-44-generic`.

## 2. File-Write Audit Testing

**Planned activities:**
- Review the file-write monitoring implementation.
- Verify that regular-file writes generate WRITE events.
- Distinguish audit-event capture from filesystem policy enforcement.

**Current status:**
- Person 1 shared an updated implementation containing a file-write monitoring hook.
- The reviewed `vfs_write` implementation is audit-only.
- Separate real-kernel QA test `tests/test_write_audit.py` passed using the production BPF source.
- A regular-file write generated a WRITE event with the expected filename basename.
- The `vfs_write` hook does not block file writes.
- Recorded filesystem ALLOW/DENY tests used the `file_open` LSM hook; further integrated verification remains pending.

## 3. Network Audit Testing

**Planned activities:**
- Verify TCP connection monitoring.
- Check CONNECT event capture and destination ports.
- Verify network policy behaviour.

**Current status:**
- TCP audit runtime testing passed on the Ubuntu VM.
- Recorded network ALLOW/DENY tests used the `socket_connect` LSM hook; further integrated verification remains pending.
- TCP audit-event capture and network policy enforcement are treated as separate checks.

## 4. Performance Benchmarking

The benchmark is located at `benchmarks/latency.py`.

Run from the repository root:

`sudo python3 -m benchmarks.latency`

The benchmark launches 200 `/bin/true` processes and measures event delivery delay from the kernel event timestamp to daemon reporting. This measures event delivery delay, not execution time inside the eBPF hook.

**Latest recorded benchmark – 23 December 2026:**

| Expected Events | Events Captured | Lost Events | Median Delivery Delay | Maximum Delivery Delay |
|---:|---:|---:|---:|---:|
| ~202 | 202 | 0 | 0.507 ms | 2.388 ms |

**Observation:** All 202 expected events were captured with zero lost events.

Further performance investigation may be useful.

## 5. Process and Cgroup Isolation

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

**Current status:** PID and cgroup isolation testing passed. Target-program event logging was verified on the Ubuntu VM following the kernel hook fixes.

## 6. Regression Testing

Activities performed:
- Executed the complete regression test suite after the kernel and BCC fixes.
- Verified policy unit tests.
- Verified event-decoder compatibility.
- Checked target-program logging.

**Earlier full regression results – 28 December 2026:**
- Passed: 128
- Failed: 0
- Skipped: 0
- Warnings: 69
- Execution time: 95.57 seconds

**Current status:** The complete regression suite passed successfully on the Ubuntu VM. The 23 December results are retained below as historical results.

## 7. Security Audit

Security verification covered:
- Process execution monitoring.
- File-write audit-event capture.
- TCP connection monitoring.
- Network ALLOW/DENY enforcement.
- Filesystem ALLOW/DENY enforcement.
- Process isolation.
- Policy-map behaviour.
- Event-decoder compatibility.

**Current status:**
- Network ALLOW/DENY enforcement passed in recorded tests through the `socket_connect` LSM hook; further integrated verification remains pending.
- Filesystem ALLOW/DENY enforcement passed in recorded tests through the `file_open` LSM hook; further integrated verification remains pending.
- TCP audit testing passed on the Ubuntu VM.
- Separate real-kernel `vfs_write` audit-event capture passed using the production BPF source.

## 8. Policy Enforcement Testing

Coordination with Person 3 was carried out to review policy implementation and policy-related integration.

### Policy Test Results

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

### Source Inspection

The following components were reviewed:

- `kernelguard/policy_maps.py`: `compile_policy()` and `make_key()`.
- `kernelguard/daemon.py`: `load_policy()` and policy-map insertion.
- `kernelguard/bpf/kg_common.h`: network and filesystem policy maps and verdict lookup functions.

**Current status:**
- Policy unit tests: PASS (52 tests).
- Source-level integration: reviewed.
- Network ALLOW/DENY enforcement: PASS in recorded tests; further integrated verification pending.
- Filesystem ALLOW/DENY enforcement: PASS in recorded tests; further integrated verification pending.
- Policy-map insertion and removal: PASS in recorded runtime tests.
- Default-deny behaviour: PASS in recorded runtime tests.

## 9. Systemd Packaging

The systemd service file was created at `kernelguard.service` and installed at:

`/etc/systemd/system/kernelguard.service`

### Verification performed

- Validated the service configuration using `systemd-analyze verify`.
- Reloaded systemd configuration.
- Started the KernelGuard service successfully.
- Verified that the service reached the active state.
- Verified that the event log `/var/log/kernelguard.jsonl` was created.
- Verified graceful shutdown using SIGTERM; systemd reported successful deactivation.
- Restarted the service successfully.
- Confirmed that the repository service file and installed service file match.

**Current status:** Service configuration, startup, logging, shutdown, and restart: PASS on the Ubuntu 24.04 VM (kernel `7.0.0-44-generic`).

Automatic boot enablement and independent kernel-probe detachment verification remain pending.

## 10. File-Write Audit Runtime Test – 29 December 2026

**Test file:** `tests/test_write_audit.py`

**Test objective:** Verify that a regular-file write generates a WRITE audit event using the production BPF source.

**Command:** `sudo python3 -m pytest -v -s tests/test_write_audit.py`

**Result:**
- 1 passed, 0 failed.
- 3 warnings.
- Execution time: 4.19 seconds.

**Verification:**
- The test used the production BPF source.
- A regular-file write was performed by a target process.
- The expected WRITE audit event was captured.
- The written file content was verified.

**Conclusion:** The `vfs_write` hook successfully captures regular-file write audit events. This hook is audit-only and does not independently block file writes. Filesystem ALLOW/DENY enforcement is handled separately by the `file_open` LSM hook.

## 11. Latest Full Regression Results – 29 December 2026

**Command:** `sudo python3 -m pytest`

**Result:**
- Tests collected: 140.
- Passed: 140.
- Failed: 0.
- Skipped: 0.
- Warnings: 72.
- Execution time: 101.10 seconds.

**Conclusion:** The complete regression suite passed on the Ubuntu 24.04 VM running kernel `7.0.0-44-generic`. The warnings were non-fatal.

## 12. Remaining QA Work

The following items remain pending:

- Verify automatic startup after system reboot.
- Verify independent kernel-probe detachment during service shutdown.
- Complete any remaining integrated TCP monitoring checks.
