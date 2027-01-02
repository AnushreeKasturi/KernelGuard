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

### 1. Install KernelGuard

From the repository root, copy the project into the standard installation directory:

```bash
sudo mkdir -p /opt/KernelGuard
sudo cp -r . /opt/KernelGuard/
```

The service uses `/opt/KernelGuard` as its working directory. The original development repository can remain in your home directory.

### 2. Install the service

Copy the service file into the systemd directory and reload systemd:

```bash
sudo cp /opt/KernelGuard/kernelguard.service /etc/systemd/system/kernelguard.service
sudo systemctl daemon-reload
```

### 3. Enable and start the service

```bash
sudo systemctl enable --now kernelguard.service
```

This enables automatic startup at boot and starts the service immediately.

### 4. Check service status and working directory

Check the service status:

```bash
sudo systemctl status kernelguard.service
```

Verify its working directory:

```bash
sudo systemctl show -p WorkingDirectory kernelguard.service
```

Expected working directory:

```text
/opt/KernelGuard
```

### 5. View service logs

View live service logs:

```bash
sudo journalctl -u kernelguard.service -f
```

KernelGuard writes event logs to:

`/var/log/kernelguard.jsonl`

View recent events:

```bash
sudo tail -n 20 /var/log/kernelguard.jsonl
```

### 6. Stop or restart the service

Stop the service:

```bash
sudo systemctl stop kernelguard.service
```

Restart the service:

```bash
sudo systemctl restart kernelguard.service
```

### 7. Uninstall the service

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

## Latest QA Verification – 2 January 2027

Verification was performed on an Ubuntu 24.04 VM running kernel `7.0.0-44-generic`, Python 3.12.3, and BCC 0.37.0.

| Verification | Result |
|---|---|
| Environment readiness (`--check`) | PASS – all 6 checks |
| Full regression suite | 149 passed, 0 failed, 0 skipped |
| File-write audit test | 1 passed |
| Policy unit tests | 52 passed |
| Network ALLOW/DENY enforcement | PASS in recorded runtime tests |
| Filesystem specific-path ALLOW/DENY enforcement | PASS in recorded tests |
| Run-summary and event-log tests | 21 passed, 0 failed, 2 warnings |
| Systemd startup, logging, shutdown, and restart | PASS |
| Systemd automatic startup after reboot | PASS |
| Neutral service installation path | PASS – `/opt/KernelGuard` |
| eBPF probe detachment after Ctrl+C | PASS |
| eBPF probe detachment after systemd stop | PASS |

### eBPF Probe Detachment Verification

The actual loaded KernelGuard program count was checked before startup, while running, and after shutdown.

| Verification stage | KernelGuard program count |
|---|---:|
| Before daemon startup | 0 |
| Manual daemon running | 7 |
| After Ctrl+C | 0 |
| Systemd service running | 7 |
| After `systemctl stop` | 0 |

The program names were checked explicitly using `bpftool`. The suggested `grep -c kg_` pattern did not match the actual loaded program names, so the exact KernelGuard program names were used for verification.

### Systemd Boot and Packaging Verification

- The service was enabled using `systemctl enable`.
- The VM was rebooted.
- KernelGuard automatically started after reboot.
- Service status was verified as `active (running)`.
- The configured working directory was verified as `/opt/KernelGuard`.
- Event records were confirmed in `/var/log/kernelguard.jsonl`.
- Service shutdown and restart were also verified.

### Filesystem Default-Deny Limitation

Standalone filesystem default-deny testing was intentionally not performed. Blocking all filesystem access would prevent Python from reading its own required libraries, so the target process could not start.

Specific-path filesystem deny-rule tests already cover filesystem blocking behaviour.

**Overall status:** The recorded environment checks, regression tests, policy verification, event monitoring, run-summary tests, systemd packaging, automatic boot startup, and eBPF probe-detachment checks passed on the Ubuntu VM. Filesystem default-deny as a standalone scenario remains intentionally untested for the reason documented above.
