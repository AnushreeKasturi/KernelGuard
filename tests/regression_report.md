# KernelGuard – Week 2 Regression Test Report

## 1. Objective

This report records regression testing activities, observed results,
resolved issues, and remaining QA work for KernelGuard.

## 2. Test Environment

- OS: Ubuntu 24.04 LTS
- Kernel: 7.0.0-44-generic
- Python: 3.12.3
- GCC: 13.3.0
- Pytest: 7.4.4
- BCC: 0.37.0

## 3. Historical Regression Baseline

The following results were recorded during an earlier privileged
regression run, before the BCC and kernel-hook fixes:

| Result | Count |
|---|---:|
| Passed | 29 |
| Failed | 1 |
| Errors | 10 |
| Warnings | 13 |

These results are retained as a historical baseline and do not
represent the latest regression status.

## 4. Latest Full Regression Results – 23 December 2026

The complete project test suite was executed using:

`sudo python3 -m pytest tests/ -q`

| Result | Count |
|---|---:|
| Passed | 113 |
| Expected failures (xfail) | 1 |
| Unexpected failures | 0 |
| Warnings | 50 |

- Execution time: 148.78 seconds (2 minutes 28 seconds).
- The expected failure is the TCP audit test, which depends on
  Person 1's production hook integration.

**Status:** Full regression suite completed successfully with
113 passed, 1 expected failure, and zero unexpected failures.

## 5. Additional QA Results

### Policy-related tests

- 52 policy-related unit tests passed on Ubuntu.
- Coverage included policy validation, matching, map layout,
  CLI loading, IPv4/IPv6 rules, and filesystem path boundaries.
- Source-level policy integration was inspected.
- Production kernel-level enforcement remains subject to
  integration verification.

### PID and cgroup isolation

The isolation demo was executed using:

`sudo python3 demos/pid_scope.py`

| Test Case | Result |
|---|---|
| Target process ran normally | PASS |
| Background noise was running | PASS |
| No foreign events in target log | PASS |
| Every target program was logged | PASS |
| No events lost | PASS |

**Status:** Target-program EXEC logging and PID/cgroup isolation
passed in the latest VM verification.

### Path auditing and kernel tests

- BTF availability was verified on the Ubuntu VM.
- `test_root_path_rule` and `test_path_policy` passed in
  10 consecutive runs (20 individual test executions).
- `sudo python3 -m pytest tests/test_kernel.py -q` completed
  with 13 passed and 0 failed.

**Status:** BPF program loading and path-policy auditing passed
the latest kernel runtime verification.

## 6. Event Delivery Delay Benchmark

The benchmark is located at `benchmarks/latency.py`.

Run it from the repository root using:

`sudo python3 -m benchmarks.latency`

The benchmark measures the delay from kernel event timestamp to
daemon reporting. It measures event delivery delay, not execution
time inside the eBPF hook.

### Latest Ubuntu VM Result – 23 December 2026

| Run | Expected Events | Events Captured | Lost Events | Median Delivery Delay | Maximum Delivery Delay |
|---|---:|---:|---:|---:|---:|
| 1 | ~202 | 202 | 0 | 0.507 ms | 2.388 ms |

**Observation:** All 202 expected events were captured with zero
lost events.

The older individual benchmark runs are retained in the earlier
QA history; the above is the latest verified VM result.

## 7. Issues and Resolution Status

### Resolved

- EXEC event capture and target-program logging verified.
- BCC upgraded from 0.29.1 to 0.37.0.
- BPF compilation and loading issues resolved and verified
  through the latest kernel test module.
- Filesystem path auditing and path-policy tests passed,
  including 20 repeated test executions.
- Full regression suite completed with zero unexpected failures.

### Pending – Person 1's Production Hooks

- TCP connection event capture requires production hook
  integration and runtime verification.
- Regular-file write event capture requires production hook
  integration and runtime verification.
- TCP and file-write policy enforcement require integration
  and runtime verification.
- File-write blocking is not verified; the reviewed hook
  implementation is audit-only.

## 8. Integration Status

Person 1's separate branch contains proposed TCP connection
and regular-file write monitoring hooks. These changes still
require integration into the current Person 4 working branch
and runtime QA.

Person 3's policy-related Python implementation has passed
unit testing, and source-level integration has been inspected.
Production enforcement must be verified with the integrated
kernel hooks.

## 9. Pending QA Activities

1. Verify TCP event capture after production hook integration.
2. Verify regular-file write event capture after hook integration.
3. Verify TCP and file-write enforcement after integration.
4. Check event-decoder compatibility with the integrated hooks.
5. Record final runtime QA results after integration.

## 10. Conclusion

The latest regression run on 23 December 2026 completed with
113 passing tests, 1 expected failure, and zero unexpected
failures.

EXEC event capture, BPF loading, PID/cgroup isolation, and
filesystem path auditing have passed the latest VM verification.
The latest latency benchmark captured all 202 expected events
with zero losses.

The remaining Person 4 integration QA depends on Person 1's
production TCP and file-write hooks, including runtime event
capture and enforcement verification.
