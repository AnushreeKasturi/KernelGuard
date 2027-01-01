# KernelGuard

KernelGuard is a Linux runtime security monitor and policy enforcement tool built using eBPF and BCC. It monitors system activity, detects suspicious behaviour (IDS), and can deny unauthorized operations (IPS).

## Layout

| Path | Owner | What |
|---|---|---|
| `kernelguard/bpf/kernelguard.bpf.c` | Person 1 | eBPF hooks and blocking |
| `kernelguard/bpf/kg_common.h` | Person 2 | Kernel-daemon contract, PID/cgroup filter |
| `kernelguard/daemon.py` | Person 2 | BCC loader, event reader, lifecycle |
| `kernelguard/cgroup.py` | Person 2 | cgroup v2 isolation |
| `kernelguard/events.py` | Person 2 | Event decoding |
| `kernelguard/policy_maps.py` | Person 2 | Loads a policy into kernel maps |
| `kernelguard/policy.py`, `cli.py` | Person 3 | Policy engine and `kernelguard` CLI |
| `tests/`, `kernelguard.service` | Person 4 | Audits, attack simulations, packaging |

## Requirements

- Linux 5.8+ with cgroup v2 (the unified hierarchy).
- Root privileges.
- BCC with Python bindings and compatible kernel headers.

Install the required packages:

```bash
sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

## Quick Start (Controller Only)

Check whether the machine can run KernelGuard:

```bash
sudo python3 -m kernelguard.daemon --check
```

Run KernelGuard with a monitored Python program:

```bash
sudo python3 -m kernelguard.daemon -- python3 untrusted.py
```

Monitor a specific process:

```bash
sudo python3 -m kernelguard.daemon --pid 1234
```

Monitor all processes:

```bash
sudo python3 -m kernelguard.daemon --all --json
```

Save monitoring events to a JSONL file:

```bash
sudo python3 -m kernelguard.daemon --log-file run.jsonl -- ./script.sh
```

When the run ends, KernelGuard prints a summary to stderr: events per type, how many were blocked, and which targets were blocked most. Add `--no-summary` to turn it off.

`sudo python3 demos/pid_scope.py` demonstrates PID and cgroup filtering. See the `demos/` directory for additional examples.

## Testing

The unit tests replace BCC with a fake implementation, so they do not require root privileges or BCC.

Run the unit tests:

```bash
python3 -m pytest
```

Run the complete test suite, including kernel-level tests:

```bash
sudo python3 -m pytest
```

`tests/test_kernel.py` loads real eBPF programs and requires root privileges and a working BCC environment.

On WSL, run `sudo modprobe kheaders` first instead of installing `linux-headers`.

## Systemd Service (Ubuntu/Linux)

KernelGuard can run as a background systemd service.

### 1. Configure the service

Check the repository path:

```bash
pwd
```

Before installing the service, update the `WorkingDirectory` value in `kernelguard.service` to match the absolute path of your KernelGuard repository.

**Important:** The service file provided in this repository uses a sample working directory. Update it before installation if your repository is located elsewhere.

### 2. Install the service

Copy the service file into the systemd directory and reload systemd:

```bash
sudo cp kernelguard.service /etc/systemd/system/kernelguard.service
sudo systemctl daemon-reload
```

### 3. Enable and start the service

```bash
sudo systemctl enable --now kernelguard.service
```

**Note:** This command enables automatic startup at boot and starts the service immediately. Automatic boot behaviour should be verified separately on the target system.

### 4. Check service status and logs

Check the service status:

```bash
sudo systemctl status kernelguard.service
```

View live service logs:

```bash
sudo journalctl -u kernelguard.service -f
```

KernelGuard writes event logs to:

`/var/log/kernelguard.jsonl`

### 5. Stop or restart the service

Stop the service:

```bash
sudo systemctl stop kernelguard.service
```

Restart the service:

```bash
sudo systemctl restart kernelguard.service
```

### 6. Uninstall the service

Disable and stop the service:

```bash
sudo systemctl disable --now kernelguard.service
```

Remove the service file:

```bash
sudo rm /etc/systemd/system/kernelguard.service
sudo systemctl daemon-reload
```

**Requirements:** The systemd service requires root privileges, systemd, BCC, and compatible Linux kernel headers.

## Controller Documentation

See [docs/controller.md](docs/controller.md) for the controller design, kernel-daemon contract, and library API.

## Latest QA Verification – 29 December 2026

The latest verification was performed on Ubuntu 24.04 with kernel `7.0.0-44-generic`.

| Verification | Result |
|---|---|
| Environment readiness (`--check`) | PASS – all 6 checks |
| Full regression suite | 140 passed, 0 failed, 0 skipped |
| File-write audit test | 1 passed |
| Policy unit tests | 52 passed |
| Network ALLOW/DENY enforcement | PASS in recorded tests; further integration pending |
| Filesystem ALLOW/DENY enforcement | PASS in recorded tests; further integration pending |
| Systemd startup, logging, shutdown, and restart | PASS |

**Note:** Automatic systemd boot verification and independent eBPF probe-detachment verification remain pending.
