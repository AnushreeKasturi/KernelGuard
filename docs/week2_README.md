# KernelGuard – Week 2 Tasks
## Person 4: Packaging & Security QA

### 1. Overview
Week 2 focuses on testing, benchmarking, security validation, regression testing, and packaging of the KernelGuard project.

The main responsibility of Person 4 is to verify the system's behavior, identify issues, document test results, and ensure that the project is ready for demonstration.

### 2. File Write Audit Testing
- Prepare a test to verify file-write event monitoring.
- Use the `vfs_write` hook.
- Create temporary files and perform safe write operations.
- Verify that KernelGuard captures WRITE events and the corresponding file paths.

### 3. Network Audit Testing
- Prepare a test to verify TCP connection monitoring.
- Use the `tcp_connect` hook.
- Test safe localhost connections.
- Verify that KernelGuard captures CONNECT events.

### 4. Latency Benchmarking
- Measure the delay between event generation and event reception.
- Record the number of captured events.
- Track lost events.
- Calculate median and maximum event delays.

### 5. PID and Cgroup Isolation Testing
- Verify PID-based process monitoring.
- Verify cgroup-based process monitoring.
- Check whether child processes are tracked.
- Ensure unrelated processes are excluded from target logs.

### 6. Regression Testing
- Run the complete pytest test suite.
- Verify existing functionality after code changes.
- Identify and report test failures.
- Retest after issues are fixed.

### 7. Security Audit
- Verify process isolation.
- Review event filtering and policy handling.
- Test safe and unauthorized operations where enforcement is implemented.
- Document security limitations and findings.

### 8. Policy Enforcement Testing
- Coordinate with Person 3.
- Test filesystem and network policies.
- Verify allowed and denied operations.
- Record actual enforcement results.

### 9. Systemd Packaging
- Prepare and verify the systemd service configuration.
- Check service startup, shutdown, and status.
- Document installation and execution steps.

### 10. Documentation and Final Reports
Prepare and update:
- `tests/file_write_audit.py`
- `tests/network_audit.py`
- `tests/regression_report.md`
- `docs/qa_report.md`
- `docs/security_audit.md`

### 11. Team Coordination
- Person 1: eBPF hooks for file-write and network monitoring.
- Person 2: Daemon, event capture, and process isolation.
- Person 3: Policy implementation and CLI.
- Person 4: Testing, benchmarking, security QA, packaging, and documentation.

### 12. Expected Outcome
Complete the planned QA activities, document verified results, identify remaining issues, and prepare KernelGuard for final review and demonstration.

**Note:** Testing activities that depend on unfinished modules will be performed after the responsible team members complete and push their implementations.