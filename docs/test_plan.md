# KernelGuard – Security QA Test Plan

## 1. Objective

The objective of this test plan is to verify KernelGuard's installation, systemd packaging, event monitoring, policy handling, process isolation, security behaviour, and runtime stability.

Testing is performed on a real Linux environment using eBPF and BCC wherever kernel-level verification is required.

**Testing note:** Detection, policy matching, and actual kernel-level enforcement are tested separately. A successful unit test alone does not establish that an operation is blocked by the running eBPF program.

## 2. Test Environment

| Component | Configuration |
|---|---|
| Operating System | Ubuntu 24.04 |
| Kernel | 7.0.0-44-generic |
| Python | 3.12.3 |
| BCC | 0.37.0 |
| GCC | 13.3.0 |
| Pytest | 7.4.4 |
| Privileges | Root required for eBPF tests |
| Project | KernelGuard |

## 3. Testing Scope

The testing scope includes:

- Installation and environment validation.
- Daemon startup and shutdown.
- eBPF event monitoring.
- Process execution monitoring.
- File-write audit event capture.
- Network connection monitoring.
- Policy matching and enforcement.
- PID and cgroup isolation.
- Event delivery performance.
- Systemd service packaging.
- Regression and security testing.

## 4. Testing Approach

The following testing approaches are used:

1. **Unit testing:** Verify individual Python functions and modules.
2. **Integration testing:** Verify communication between the daemon, eBPF program, and policy components.
3. **Kernel-level testing:** Verify actual event capture and enforcement on a running Linux kernel.
4. **Performance testing:** Measure event delivery delay and event loss.
5. **Regression testing:** Ensure existing functionality continues to work after changes.
6. **Packaging testing:** Verify systemd service configuration and lifecycle.

## 5. Test Cases

| Test ID | Test Case | Expected Result | Status |
|---|---|---|---|
| TC01 | Environment and dependency validation | Required dependencies and kernel headers are available | PASS |
| TC02 | File-write audit monitoring | Regular-file writes generate WRITE audit events | PASS |
| TC03 | Network connection monitoring | TCP connection events are captured | Integration pending |
| TC04 | Process execution monitoring | Process execution events are captured | Partial |
| TC05 | PID/cgroup isolation | Events are associated with the intended process or cgroup | PASS |
| TC06 | Filesystem policy testing | ALLOW/DENY decisions are applied through the file-open enforcement hook | PASS in recorded tests; further integration pending |
| TC07 | eBPF probe cleanup | Probes are independently verified as detached after shutdown | PENDING |
| TC08 | Systemd service startup | KernelGuard starts successfully through systemd | PASS |
| TC09 | Systemd service shutdown and restart | Service stops and restarts cleanly | PASS |
| TC10 | Performance benchmark | Event delivery delay and lost events are measured | PASS |
| TC11 | Regression testing | Existing test suite passes | PASS |

## 6. Performance and Benchmark Testing

The benchmark is located at `benchmarks/latency.py`.

Run it from the repository root:

`sudo python3 -m benchmarks.latency`

The benchmark launches 200 `/bin/true` processes and measures the delay from the kernel event timestamp to daemon reporting. This measures event delivery delay, not execution time inside the eBPF hook.

**Latest recorded benchmark – 23 December 2026:**

| Expected Events | Events Captured | Lost Events | Median Delivery Delay | Maximum Delivery Delay |
|---:|---:|---:|---:|---:|
| ~202 | 202 | 0 | 0.507 ms | 2.388 ms |

**Latest recorded event count:** 202 events captured, 0 lost.

Further performance investigation may be useful.

## 7. Runtime Integration Testing

Runtime integration testing verifies that the KernelGuard daemon loads the eBPF program and receives events from monitored kernel operations.

The following areas are covered:

- Daemon initialization and BPF program loading.
- Event polling and event decoding.
- Process execution monitoring.
- TCP connection monitoring.
- File-write audit monitoring.
- Event logging and cleanup.

Kernel-level tests require root privileges and a working BCC environment.

## 8. File-Write Audit Verification

A dedicated test is available at:

`tests/test_write_audit.py`

Run:

`sudo python3 -m pytest -v -s tests/test_write_audit.py`

The test:

- Loads the production eBPF source.
- Creates a regular file from a monitored child process.
- Performs a file-write operation.
- Checks that the expected WRITE event is captured.
- Verifies the resulting file contents.

**Latest result – 29 December 2026:**

- Tests passed: 1
- Tests failed: 0
- Warnings: 3
- Execution time: 4.19 seconds

**Status:** PASS. This verifies `vfs_write` audit-event capture. It does not establish write blocking or policy enforcement.

## 9. Systemd Packaging Verification

The systemd service file is available in the repository root:

`kernelguard.service`

Service configuration is installed at:

`/etc/systemd/system/kernelguard.service`

The following operations were tested:

| Operation | Expected Result | Status |
|---|---|---|
| Service configuration verification | No systemd configuration errors | PASS |
| Daemon reload | Service configuration is recognized | PASS |
| Service startup | Service becomes active | PASS |
| Log creation | `/var/log/kernelguard.jsonl` is created | PASS |
| Event logging | Events are written to the log | PASS |
| Service shutdown | Service becomes inactive cleanly | PASS |
| Service restart | Service becomes active again | PASS |
| Automatic boot enablement | Service starts automatically on boot | PENDING |
| Independent eBPF probe-detachment verification | No probes remain attached after shutdown | PENDING |

Commands used for verification:

`sudo systemd-analyze verify /etc/systemd/system/kernelguard.service`

`sudo systemctl daemon-reload`

`sudo systemctl start kernelguard.service`

`sudo systemctl status kernelguard.service`

`sudo journalctl -u kernelguard.service -n 30 --no-pager`

`sudo systemctl stop kernelguard.service`

## 10. Security Testing

Security testing focuses on:

- Root privilege requirements.
- Process isolation.
- Policy validation.
- Filesystem access decisions.
- Network monitoring.
- Correct event reporting.
- Daemon cleanup and shutdown.

**Important distinction:** Audit-event capture and enforcement are separate behaviours. A WRITE event confirms monitoring activity, while an actual DENY decision must be verified independently through the enforcement hook.

## 11. Known Issues and Pending Verification

The following items require further integration or verification:

1. TCP connection monitoring has passed audit testing; final integrated kernel-level verification remains pending.
2. Process execution monitoring needs additional verification for missing target EXEC events.
3. Unauthorized process execution verification remains open.
4. Independent eBPF probe-detachment verification remains pending.
5. Automatic systemd boot enablement has not yet been tested.
6. Network ALLOW/DENY enforcement through `socket_connect` and filesystem ALLOW/DENY enforcement through `file_open` have passed recorded tests. Further integrated verification remains pending.
7. File-write audit capture through `vfs_write` is verified, but this hook does not independently block file writes.

## 12. Historical and Latest QA Results

Previous QA runs are retained as historical evidence.

| Date | Testing Activity | Result |
|---|---|---|
| 22 December 2026 | Earlier kernel-level testing | Historical result |
| 23 December 2026 | Latency benchmark | 202 events captured, 0 lost |
| 28 December 2026 | Full regression testing | 128 passed, 0 failed, 0 skipped |
| 29 December 2026 | Dedicated file-write audit test | 1 passed, 0 failed, 3 warnings, 4.19 seconds |
| 29 December 2026 | Latest full regression testing | 140 passed, 0 failed, 0 skipped, 72 warnings, 101.10 seconds |

The 28 December result is retained as historical evidence. The 29 December result is the latest full regression run.

## 13. Overall QA Status – 29 December 2026

**Completed:**

- Environment and dependency validation.
- Full regression testing: 140 passed, 0 failed, 0 skipped.
- Dedicated `vfs_write` audit-event capture test.
- Recorded network ALLOW/DENY policy tests through the `socket_connect` enforcement hook.
- Recorded filesystem ALLOW/DENY policy tests through the `file_open` enforcement hook.
- Policy unit tests: 52 passed.
- Policy-map insertion, removal, and default-deny behaviour verification.
- PID/cgroup isolation testing.
- Performance benchmark and event-loss measurement.
- Systemd service configuration verification.
- Systemd startup, logging, shutdown, and restart testing.
- QA documentation updates.

**Pending:**

- Final integrated TCP monitoring verification.
- Additional process execution monitoring verification.
- Unauthorized process execution verification.
- Independent eBPF probe-detachment verification.
- Automatic systemd boot enablement testing.
- Further integrated kernel-level policy verification.

**Overall status:** Core Person 4 QA and systemd packaging work has been completed. The latest full regression suite passed. Remaining items are documented as pending integration or additional verification.
