# Person 1 BPF Compilation Investigation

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
- BCC: 0.29.1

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

- The isolated kernel test failed while loading the eBPF program.
- Error reported: Failed to compile BPF module.
- The full privileged regression run also reported kernel-related
  failures and errors.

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

The exact root cause has not yet been confirmed.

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
- Submitted review comments on Person 1's pull request.

## 8. Pending QA Work

1. Coordinate with Person 1 to resolve the BPF compilation failure.
2. Wait for the reviewed changes to be integrated through the team
   workflow before testing them on the Person 4 branch.
3. Rerun kernel tests after the integration and compilation fix.
4. Verify TCP monitoring at runtime.
5. Verify regular-file write monitoring at runtime.
6. Coordinate with Person 3 on policy integration and enforcement.
7. Run the full regression suite.
8. Update the QA report with verified results.

## 9. Conclusion

The investigation identified a difference between successful
minimal BCC compilation and failed compilation of the complete
KernelGuard eBPF program.

The review of Person 1's separate branch identified proposed TCP
connection and regular-file write monitoring hooks. These changes
have not yet been integrated into the Person 4 branch.

Further investigation, successful program compilation, and runtime
verification are required before TCP and file-write QA can be
completed.
