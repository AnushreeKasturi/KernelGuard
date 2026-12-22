# KernelGuard – Week 2 Regression Test Report

## 1. Objective

This report records regression testing activities, observed results,
identified issues, and pending QA work before final integration.

## 2. Test Environment

- OS: Ubuntu 24.04 LTS
- Kernel: 7.0.0-44-generic
- Python: 3.12.3
- GCC: 13.3.0
- Pytest: 7.4.4
- BCC: 0.29.1

## 3. Previous Full Regression Test Results

The following results were recorded during an earlier privileged
regression run:

| Result | Count |
|---|---:|
| Passed | 29 |
| Failed | 1 |
| Errors | 10 |
| Warnings | 13 |

These are previously observed results, not a new test run.
A complete regression run is still required after integration.

## 4. Additional QA Results

### Policy-related tests

- 52 policy-related unit tests passed on Ubuntu.
- Coverage included policy validation, matching, map layout,
  CLI loading, IPv4/IPv6 rules, and filesystem path boundaries.
- Live kernel-level policy enforcement remains pending.

### PID and cgroup isolation

- PID and cgroup isolation testing was performed.
- Earlier testing identified missing expected EXEC events.
- Further runtime and regression verification is required.

### Latency testing

Latency measurements were recorded in multiple runs:

| Events Captured | Median Latency | Maximum Latency |
|---:|---:|---:|
| 181 | 0.265 ms | 1.623 ms |
| 10 | 0.761 ms | 10.434 ms |
| 47 | 0.301 ms | 0.977 ms |
| 3 | 0.907 ms | 2.451 ms |

These are individual benchmark runs, not a single combined
performance result. Event-loss tracking was included in the
updated benchmark.

## 5. Issues Identified

- Some expected EXEC events were missing in earlier testing.
- BPF-related compilation or loading errors occurred in kernel tests.
- The complete KernelGuard eBPF program has not yet been verified
  to load successfully.
- TCP and regular-file write runtime event capture remain pending.
- Policy unit tests do not establish live kernel enforcement.
- Full regression testing must be repeated after integration.

## 6. Integration Status

Person 1's reviewed branch contains proposed TCP connection and
regular-file write monitoring hooks.

These changes have not yet been integrated into the current
Person 4 branch.

The reviewed file-write hook is audit-only. Actual file-write
blocking has not been verified.

Person 3's policy-related Python implementation has been
unit-tested, but kernel-level enforcement remains pending.

## 7. Pending QA Activities

1. Coordinate with the team on integration of the latest changes.
2. Resolve the eBPF compilation and loading issues.
3. Verify process execution event capture.
4. Run TCP audit tests after hook integration.
5. Run regular-file write audit tests after hook integration.
6. Verify policy enforcement after kernel integration.
7. Rerun the complete privileged regression suite.
8. Record final verified results and unresolved issues.

## 8. Conclusion

Regression testing has identified kernel-related failures and
event-capture issues that require further investigation.

Policy-related unit testing, isolation checks, and latency
measurements have been performed. However, successful loading of
the complete eBPF program, TCP and file-write runtime verification,
live policy enforcement, and complete regression validation remain
pending.

The report will be updated when the remaining integration and
runtime QA activities are completed.
