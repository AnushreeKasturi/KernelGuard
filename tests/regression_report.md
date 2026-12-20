# KernelGuard – Week 2 Regression Test Report

## 1. Objective
To record the regression testing results and identify issues that need to be resolved before final integration.

## 2. Test Environment
- OS: Ubuntu 24.04 LTS
- Kernel: 7.0.0-44-generic
- Python: 3.12.3
- Pytest: 7.4.4
- BCC: Installed

## 3. Previous Regression Test Results

The following results were recorded during an earlier test run:

| Result | Count |
|---|---:|
| Passed | 29 |
| Failed | 1 |
| Errors | 10 |
| Warnings | 13 |

These are previously observed results, not a new test run.

## 4. Issues Identified
- Some expected EXEC events were missing.
- BPF-related compilation or loading errors occurred in kernel tests.
- Full regression testing needs to be repeated after team integration.

## 5. Pending QA Activities
- Integrate the latest team changes.
- Rerun the complete pytest suite.
- Investigate and report failed tests and errors.
- Verify PID and cgroup isolation.
- Update this report with the latest test results.

## 6. Conclusion
Initial regression testing identified issues related to event capture and BPF testing. Further testing is required after integration to verify the stability and functionality of KernelGuard.