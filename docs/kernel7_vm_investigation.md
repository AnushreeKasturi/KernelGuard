# Kernel 7.0 VM Investigation

**Date:** 22 December 2026  
**QA Owner:** Person 4 – Packaging & Security QA  
**Scope:** Investigation of Person 1's kernel monitoring hooks

## 1. Objective

Investigate the eBPF compilation failure encountered while testing
Person 1's updated kernel monitoring hooks. Review the proposed
implementation without merging or modifying Person 1's source files.

## 2. Test Environment

- OS: Ubuntu 24.04.5
- Kernel: 7.0.0-44-generic
- Kernel headers: 7.0.0-44.44~24.04.1
- Python: 3.12.3
- GCC: 13.3.0
- Clang: 18.1.3
- BCC: 0.37.0

## 3. Branch Review

Reviewed branch: `origin/person-1-kernel-hooks`

Latest reviewed commit: `1c8c3a8`

The review compared Person 1's branch against the current
Person 4 branch.

The following files contained differences:

- `kernelguard/bpf/kernelguard.bpf.c`
- `kernelguard/bpf/kg_common.h`

No difference was found in `kernelguard/daemon.py` during this review.

Person 1's changes remain separate and have not been merged into
the Person 4 branch or main.

## 4. Test Results

### Python test suite without sudo

- Passed: 34
- Skipped: 1

### Kernel test execution

- The initial isolated kernel test failed while loading the eBPF program.
- Error reported: Failed to compile BPF module. This issue was later resolved by upgrading BCC to 0.37.0.
- The initial full privileged regression run also reported kernel-related
  failures and errors; the later regression suite passed with 113 passed
  and 1 expected failure.

### Basic BCC compilation

A minimal BCC program compiled successfully.

This confirms that basic BCC compilation works in the test
environment, but does not establish that the complete KernelGuard
program can compile.

## 5. Compiler Diagnostics Observed

The KernelGuard compilation output included diagnostics involving:

- Missing members in struct ns_common.
- A static assertion involving struct filename in linux/fs.h.
- Incomplete BPF-related structure types in linux/bpf.h.
- Undeclared BPF identifiers.

At the time of the initial investigation, the root cause had not yet been confirmed. It was later identified as BCC 0.29.1 incompatibility with kernel 7.0 headers and resolved by upgrading to BCC 0.37.0.

## 6. Hook Review Findings

### TCP connection monitoring

- Person 1's reviewed branch contains a `tcp_connect` monitoring hook.
- The hook is intended to emit connection audit events.
- Runtime event capture has not been independently verified.
- The hook is not yet present in the current Person 4 BPF source.

### Regular-file write monitoring

- Person 1's reviewed branch contains a `vfs_write` monitoring hook.
- The reviewed implementation is audit-only; actual write blocking
  has not been verified.
- The reported filename is a basename rather than a complete path.
- Runtime event capture has not been independently verified.
- The hook is not yet present in the current Person 4 BPF source.

### Policy and event handling

- IPv6 verdict handling and event reporting require further
  verification against the Python event decoder.
- Actual kernel-level policy enforcement remains pending integration
  and runtime verification.

## 7. Actions Completed

- Verified the Ubuntu kernel and installed kernel headers.
- Verified BPF-related kernel configuration.
- Verified Clang and BCC installation.
- Confirmed that a minimal BCC program compiles.
- Ran Python and privileged test suites.
- Investigated the KernelGuard BPF compilation diagnostics.
- Compared Person 1's branch with the Person 4 branch.
- Reviewed the TCP and regular-file write hook changes.
- Upgraded BCC to 0.37.0, resolving kernel 7.0 header compatibility.
- Submitted review comments on Person 1's pull request.

## 8. Pending QA Work

1. Wait for the reviewed changes to be integrated through the team
   workflow before testing them on the Person 4 branch.
2. Rerun kernel tests after the integration and compilation fix.
3. Verify TCP monitoring at runtime.
4. Verify regular-file write monitoring at runtime.
5. Coordinate with Person 3 on policy integration and enforcement.
6. Run the full regression suite.
7. Update the QA report with verified results.

## 9. Resolution

### BPF compilation

The earlier compilation errors were caused by BCC 0.29.1 being
incompatible with the kernel 7.0 headers in the Ubuntu VM. Upgrading
BCC to version 0.37.0 resolved the compilation failure. The earlier
diagnostics should therefore not be attributed to Person 1's BPF code.

### Path test reliability

The flaky path tests were caused by the `sys_enter_*` tracepoints
on kernel 7.0. The file-open monitoring implementation was updated
to use the `security_file_open` fentry hook. The two path tests
passed in 20 out of 20 repeated executions.

### Current QA status

The BCC compilation issue and path-test reliability issue are
resolved. TCP/file-write runtime verification and live kernel-level
policy enforcement remain separate integration and QA tasks.

## 10. Conclusion

The investigation initially identified BCC compatibility issues
with the kernel 7.0 headers. This compilation issue was resolved
by upgrading BCC to version 0.37.0.

The review of Person 1's separate branch identified proposed TCP
connection and regular-file write monitoring hooks. These changes
have not yet been integrated into the Person 4 branch.

The path-test reliability issue was resolved using the
`security_file_open` fentry hook. TCP and file-write runtime QA
and live kernel-level policy enforcement still require separate
integration and verification.
