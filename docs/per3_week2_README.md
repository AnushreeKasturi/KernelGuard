# Week 2 – Policy Engine and CLI Integration

## Project: KernelGuard – eBPF-Powered Runtime Security Sandbox

**Role:** Person 3 – Policy & CLI Engineer  
**Week:** 2

## 1. Overview

During Week 2, I focused on developing the Python policy engine and extending the command-line interface (CLI) for KernelGuard.

The main objective was to implement JSON-based security policies that define which network connections and filesystem paths should be allowed or denied.

## 2. Work Completed

### Policy Engine (`kernelguard/policy.py`)

- Implemented JSON policy loading.
- Added policy structure validation.
- Implemented IPv4 and IPv6 address validation.
- Added CIDR-based network policy matching.
- Implemented filesystem path matching.
- Added ALLOW and DENY rule evaluation.
- Ensured that DENY rules take priority over ALLOW rules.
- Implemented default policy behaviour when no rule matches.

### Policy Map Integration (`kernelguard/policy_maps.py`)

- Converted network rules into IPv4 and IPv6 LPM trie keys.
- Converted filesystem rules into path-prefix keys.
- Separated allow and deny rules into their respective kernel maps.
- Prepared policy data for integration with the Python daemon and eBPF maps.

### CLI Integration (`kernelguard/cli.py`)

- Developed the command-line interface structure.
- Added argument parsing for KernelGuard commands.
- Connected CLI functionality with the policy and daemon modules.
- Added user-friendly status and event messages.

### Example Policy Files

Created example JSON policy configurations:

- `allow-only-localhost.json`
- `block-all-network.json`

These demonstrate how network and filesystem access rules can be configured.

## 3. Testing

Implemented and executed policy and CLI tests.

Test command:

```bash
py -m pytest tests/test_policy.py -v
```

The original policy test suite completed successfully with 15 passing tests.

Additional validation and matching test files were prepared for further testing.

## 4. Technologies and Concepts Used

- Python
- JSON
- Argparse
- IP Address Handling (`ipaddress`)
- Filesystem Path Handling (`os.path`)
- ctypes
- eBPF Policy Maps
- Longest Prefix Match (LPM) Tries
- Pytest
- Git and GitHub

## 5. Integration Status

The Python policy engine and JSON-to-kernel map conversion have been implemented.

The daemon contains the integration logic for loading policy rules into eBPF maps. Full kernel-level enforcement and end-to-end integration still require verification with the eBPF hooks.

## 6. Outcome

Successfully developed the core Python policy and CLI components for KernelGuard.

The implementation provides a structured foundation for configurable network and filesystem security policies and prepares the project for further daemon and eBPF integration testing.

## 7. Next Steps

- Verify policy integration with the eBPF kernel hooks.
- Perform end-to-end testing with the daemon.
- Validate network and filesystem policy behaviour at runtime.
- Address integration issues identified during team review.
