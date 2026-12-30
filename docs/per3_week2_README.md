

# Week 2 – Policy and CLI Integration

## Overview

During Week 2, I worked as **Person 3 – Policy and CLI Engineer** on the KernelGuard project. The main objective was to integrate security policies with the KernelGuard daemon and provide a command-line interface for executing scripts under runtime monitoring.

## Work Completed

### 1. Policy Integration
- Integrated JSON-based security policy loading.
- Added policy validation before execution.
- Supported network and filesystem policy rules.
- Connected policy loading with the KernelGuard daemon through `daemon.load_policy()`.
- Integrated policy-map conversion to prepare policy rules for eBPF maps.

### 2. Command-Line Interface

Implemented the `kernelguard run` command with the following options:

| Option | Description |
|---|---|
| `--policy` | Loads a custom JSON security policy. |
| `--block-network` | Automatically loads the default network-deny policy when no custom policy is provided. |
| `--block-filesystem` | Requests filesystem policy reporting. |
| `--isolation` | Supports `cgroup` and `pid` isolation modes. |

### 3. Policy Examples

Created example policy files:

- `policies/allow_only_localhost.json`
- `policies/block_all_network.json`

These demonstrate network access control using configurable policy rules.

### 4. Enforcement Status and Event Reporting

- Integrated daemon enforcement-status reporting into the CLI.
- Added an `[AUDIT-ONLY]` warning when a loaded policy cannot be enforced.
- Displayed the enforcement reason provided by the daemon.
- Avoided duplicate audit-only warnings.
- Added readable terminal output for BLOCK and ALLOW events.

### 5. Error Handling

Implemented handling for:
- Missing target scripts.
- Invalid or unreadable policy files.
- Daemon startup and execution errors.
- Non-zero script exit codes.

## Testing and Validation

Updated `tests/test_week2_cli.py` to cover CLI functionality and daemon integration.

The tests cover:
- CLI argument parsing.
- Script execution.
- PID and cgroup isolation selection.
- Policy loading and daemon integration.
- Invalid policy handling.
- Default network policy loading.
- Custom policy priority.
- Audit-only status reporting.
- Daemon error handling.
- BLOCK and ALLOW event display.

**Latest reported regression results:**
- 128 tests passed.
- 0 tests failed.
- 0 tests skipped.

The team lead also confirmed:
- Week 2 CLI tests: 14/14 passed.
- Full WSL test suite: 126 passed, 3 skipped, 0 failed.
- Plain script execution did not display an unnecessary AUDIT-ONLY warning.
- `--block-network` displayed one clear AUDIT-ONLY warning when enforcement was unavailable.

## Key Learning Outcomes

- Understood how JSON security policies are loaded and validated.
- Learned how the CLI communicates with the daemon.
- Gained practical experience integrating Python code with eBPF-based security components.
- Understood the difference between policy loading, policy evaluation and kernel-level enforcement.
- Improved Python testing, error handling and Git-based collaboration.
- Learned how to report enforcement limitations clearly instead of assuming that policy loading guarantees enforcement.

## Pending Verification

The following areas were identified for additional independent runtime QA:

- Policy-map insertion and removal.
- Default-deny behaviour.

The `--block-filesystem` option also remains a possible enhancement area because it does not yet load a dedicated default filesystem policy.

## Conclusion

Week 2 focused on connecting the policy engine with the KernelGuard daemon and developing a functional CLI. The implementation was integrated with the main branch and passed the reported CLI and regression tests. This work established the policy-management and command-execution interface required for the KernelGuard runtime security sandbox.

