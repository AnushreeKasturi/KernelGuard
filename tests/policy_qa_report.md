# KernelGuard – Policy, Packaging and Lifecycle QA Report

**Prepared by:** Person 4 – Packaging & Security QA
**Date:** 2 January 2027

## 1. Objective

This report documents independent QA verification of KernelGuard policy enforcement, eBPF probe lifecycle, systemd service packaging, automatic startup, logging, and regression testing.

Testing was performed on the Ubuntu 24.04 VM using the KernelGuard development environment.

## 2. Test Environment

| Component | Environment |
|---|---|
| Operating System | Ubuntu 24.04 |
| Kernel | 7.0.0-44-generic |
| Python | 3.12.3 |
| BCC | 0.37.0 |
| Pytest | 7.4.4 |
| Repository | KernelGuard |
| Service installation path | `/opt/KernelGuard` |
| Log file | `/var/log/kernelguard.jsonl` |

## 3. Policy Verification

### 3.1 Policy-map insertion

**Result: PASS**

The policy was loaded using the actual `KernelGuardDaemon` implementation.

The `kg_net4_allow` map was inspected to verify that the expected network rule was inserted.

### 3.2 Stale-rule removal after policy replacement

**Result: PASS**

Two policies were loaded successively.

- Policy A contained the allow rule for `127.0.0.1`.
- Policy B contained the allow rule for `127.0.0.2`.

The actual BPF map was inspected after policy replacement.

| Verification | Result |
|---|---|
| Old rule inserted | PASS |
| New rule inserted | PASS |
| Old rule removed | PASS |

This confirms that the previous rule was removed and the replacement rule was inserted.

### 3.3 Network default-deny enforcement

**Result: PASS**

A localhost TCP server was started, and a target process attempted to connect to it.

The target was executed through the KernelGuard CLI with `--block-network`.

Observed result:

```text
[OK] Policy loaded and validated
RESULT=BLOCKED PermissionError [Errno 1] Operation not permitted
[BLOCK] ... BLOCK CONNECT ... 127.0.0.1:<port>
[OK] Script completed
```

The connection was blocked with `EPERM` (`Operation not permitted`), confirming actual network enforcement.

## 4. Automated Test Results

### 4.1 Policy tests

**Result: PASS**

- 52 policy-related tests passed.
- No policy test failures were reported.

### 4.2 Run-summary and event-log tests

**Result: PASS**

Command:

```bash
python3 -m pytest -v tests/test_summary.py tests/test_eventlog.py
```

Result:

```text
21 passed, 2 warnings
```

### 4.3 Full regression suite

**Result: PASS**

The full regression suite was executed after merging the latest main-branch changes, including the daemon run-summary functionality.

Command:

```bash
sudo python3 -m pytest -rs -v
```

Result:

```text
149 passed, 72 warnings in 72.51s
```

- Total tests: 149
- Passed: 149
- Failed: 0
- Skipped: 0
- Warnings: 72

The warnings were non-fatal. No test failures or skipped tests were reported.

## 5. eBPF Probe Detachment Verification

**Result: PASS**

The eBPF program count was checked before starting the daemon, while running, and after stopping it.

The initially suggested command:

```bash
sudo bpftool prog show | grep -c kg_
```

did not identify the loaded programs because their actual names do not contain `kg_`.

The following command was therefore used to count the KernelGuard programs by their actual names:

```bash
sudo bpftool prog show | grep -E 'name (tcp_connect|vfs_write|file_open|socket_connect|tracepoint__sched__sched_process_(exec|exit|fork))' | wc -l
```

### Verification results

| Test stage | KernelGuard program count |
|---|---:|
| Before starting daemon | 0 |
| Manual daemon running | 7 |
| After manual daemon stopped using Ctrl+C | 0 |
| systemd service running | 7 |
| After `systemctl stop kernelguard` | 0 |

The count returned to zero after both manual daemon shutdown and systemd service shutdown.

This confirms that the seven KernelGuard eBPF programs were detached cleanly in both shutdown scenarios.

## 6. systemd Service Packaging and Lifecycle

**Result: PASS**

The `kernelguard.service` file was configured to use the neutral installation directory:

```ini
[Unit]
Description=KernelGuard eBPF Security Monitoring Service
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/KernelGuard
ExecStart=/usr/bin/python3 -m kernelguard.daemon --all --log-file /var/log/kernelguard.jsonl -q
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

### 6.1 Service configuration verification

The service file was checked using:

```bash
sudo systemd-analyze verify /etc/systemd/system/kernelguard.service
```

The repository service file was compared with both the installed and packaged copies.

```bash
cmp ~/KernelGuard/kernelguard.service /etc/systemd/system/kernelguard.service
cmp ~/KernelGuard/kernelguard.service /opt/KernelGuard/kernelguard.service
```

Both comparisons succeeded.

### 6.2 Service lifecycle verification

The following operations were verified:

| Operation | Result |
|---|---|
| Service start | PASS |
| Service active status | PASS |
| Log-file creation | PASS |
| Service stop | PASS |
| Service restart | PASS |
| Run summary at daemon exit | PASS |

The daemon generated events in:

```text
/var/log/kernelguard.jsonl
```

The latest daemon changes also produced an exit summary containing event counts, blocked counts, and most-blocked targets.

## 7. Automatic Boot Verification

**Result: PASS**

The service was enabled:

```bash
sudo systemctl enable kernelguard
```

The Ubuntu VM was rebooted.

After reboot, the following command was executed:

```bash
sudo systemctl status kernelguard --no-pager
```

Observed result:

```text
Loaded: loaded (/etc/systemd/system/kernelguard.service; enabled)
Active: active (running)
```

The service was also verified to use the neutral installation directory:

```bash
sudo systemctl show -p WorkingDirectory kernelguard
```

Output:

```text
WorkingDirectory=/opt/KernelGuard
```

The log file was checked after reboot:

```bash
sudo tail -n 5 /var/log/kernelguard.jsonl
```

Recent EXEC and WRITE events were present, confirming that the service started automatically and continued generating log events after reboot.

## 8. Neutral Installation Path

**Result: PASS**

The application was copied to:

```text
/opt/KernelGuard
```

The README installation instructions were updated to use the neutral directory.

The installation command documented in the README is:

```bash
sudo mkdir -p /opt/KernelGuard
sudo cp -r . /opt/KernelGuard/
```

The systemd service now uses:

```ini
WorkingDirectory=/opt/KernelGuard
```

The updated README and service file were copied into the packaged directory.

The installed service file and packaged service file were verified to match the repository version.

## 9. Filesystem Default-Deny Limitation

**Status: NOT TESTED**

Filesystem default-deny was intentionally not tested independently.

A blanket filesystem default-deny policy would prevent the Python interpreter from reading its own required libraries. As a result, the target Python process could fail to start before the intended enforcement behavior could be tested.

Specific-path filesystem deny-rule tests already cover filesystem blocking behavior.

Therefore, filesystem default-deny remains marked as **Not Tested**, rather than being reported as verified.

## 10. Final QA Summary

| QA Area | Result |
|---|---|
| Policy-map insertion | PASS |
| Stale-rule removal after policy replacement | PASS |
| Network default-deny enforcement | PASS |
| Policy-related automated tests | PASS – 52 tests |
| Run-summary and event-log tests | PASS – 21 passed, 2 warnings |
| Full regression suite | PASS – 149 passed, 0 failed, 0 skipped |
| eBPF probe detachment after Ctrl+C | PASS |
| eBPF probe detachment after systemd stop | PASS |
| systemd service startup and shutdown | PASS |
| Service restart | PASS |
| Automatic boot startup | PASS |
| Log-file generation after reboot | PASS |
| Neutral installation path | PASS – `/opt/KernelGuard` |
| Filesystem default-deny | NOT TESTED – documented limitation |

## 11. Conclusion

The independent QA verification confirms that the tested KernelGuard policy operations, network default-deny enforcement, eBPF probe detachment, systemd service lifecycle, automatic boot startup, logging, and neutral installation path work as expected in the Ubuntu 24.04 test environment.

The latest full regression suite completed successfully with **149 passed, 0 failed, and 0 skipped tests**.

Filesystem default-deny remains explicitly untested because blanket denial would prevent the Python target from loading its required libraries. Specific-path filesystem deny tests provide coverage for filesystem blocking.

**Prepared by:** Person 4 – Packaging & Security QA
**Project:** KernelGuard
