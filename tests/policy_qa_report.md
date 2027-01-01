# Policy QA Review Report – Week 2

## 1. Objective

Review and independently test the policy engine and policy-related features developed by Person 3, including policy-map insertion, stale-rule removal, and network default-deny enforcement.

## 2. Files Reviewed

The following files were reviewed:

- `kernelguard/policy.py`
- `kernelguard/cli.py`
- `kernelguard/policy_maps.py`
- `kernelguard/daemon.py`
- `tests/test_policy.py`
- `tests/test_policy_validation.py`
- `tests/test_policy_matching.py`
- `policies/block_all_network.json`

## 3. Test Coverage Reviewed

Initially, 36 test cases were identified across the policy test files.

The test scenarios cover:

- IPv4 and IPv6 address matching.
- CIDR network matching.
- ALLOW and DENY rule handling.
- DENY rule priority.
- Default policy behaviour.
- Filesystem path matching.
- Invalid policy configurations.
- JSON policy loading and validation.

## 4. Additional Policy Testing

Additional policy-related testing was performed using five test files:

- `tests/test_policy.py`
- `tests/test_policy_validation.py`
- `tests/test_policy_maps.py`
- `tests/test_week2_cli.py`
- `tests/test_policy_matching.py`

**Execution result: 52 tests passed.**

The tests covered:

- IPv4 and IPv6 network rules.
- Filesystem path boundaries.
- Policy configuration validation.
- Policy map key layout.
- CLI policy loading.
- CIDR and directory matching.
- DENY rule priority.
- Default policy behaviour.

## 5. Independent Runtime Verification

Three additional runtime checks were performed using the actual `KernelGuardDaemon` and CLI in the Ubuntu VM.

### 5.1 Policy-map insertion

- Loaded Policy A containing the IPv4 allow rule `127.0.0.1`.
- Inspected the actual `kg_net4_allow` map.
- Confirmed that the expected rule was inserted.

**Result: PASS**

### 5.2 Stale policy-rule removal

- Replaced Policy A with Policy B containing the IPv4 allow rule `127.0.0.2`.
- Inspected the actual kernel map after replacement.
- Confirmed that the new rule was inserted.
- Confirmed that the old rule was removed.

**Result: PASS**

### 5.3 Network default-deny enforcement

- Executed the actual KernelGuard CLI using `--block-network`.
- The CLI loaded and validated the default network policy.
- Started a local TCP server on `127.0.0.1` and attempted a connection from the monitored target process.
- The connection was denied with `PermissionError: [Errno 1] Operation not permitted`.
- KernelGuard recorded a `BLOCK CONNECT` event.
- The CLI completed successfully with exit code `0`.

**Result: PASS**

The `block_all_network.json` policy sets the network default to `deny` and the filesystem default to `allow`. Filesystem default-deny enforcement was not tested as part of these runtime checks.

## 6. QA Observations

- Policy validation and matching logic passed the additional unit tests.
- Runtime policy-map insertion was independently verified.
- Runtime stale-rule removal after policy replacement was independently verified.
- Network default-deny enforcement was confirmed through a real localhost connection attempt.
- The CLI successfully loaded the default network policy when invoked with `--block-network`.
- A Windows-specific path boundary test encountered a platform-related issue; the corresponding Ubuntu test passed.
- Filesystem default-deny enforcement remains outside the scope of the completed runtime checks.

## 7. Testing Status

| QA Activity | Status |
|---|---|
| Source code review | Completed |
| Initial test case review | Completed |
| Initial test cases identified | 36 |
| Additional policy tests executed | 52 passed |
| Policy validation testing | Passed |
| Policy map preparation testing | Passed |
| CLI policy testing | Passed |
| Runtime policy-map insertion | Passed |
| Runtime stale-rule removal | Passed |
| Live network default-deny enforcement | Passed |
| Filesystem default-deny runtime verification | Not tested |

## 8. Conclusion

The policy code review and additional unit testing have been completed successfully, with 52 policy-related tests passing.

Independent runtime testing also confirmed actual policy-map insertion, stale-rule removal after policy replacement, and network default-deny enforcement through the KernelGuard CLI.

The network default-deny test produced a `BLOCK CONNECT` event and denied a real localhost connection.

Filesystem default-deny enforcement has not yet been independently verified.

**Prepared by:** Person 4 – Packaging & Security QA
