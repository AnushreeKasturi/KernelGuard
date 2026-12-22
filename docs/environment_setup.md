# KernelGuard – Linux Environment Setup Guide

## 1. Introduction

This document describes the Linux development and testing environment prepared for the KernelGuard project.

KernelGuard is a Linux-based security monitoring and protection tool that uses eBPF and BCC to monitor process activities, file operations, and network connections.

The testing environment is configured using Ubuntu running inside Oracle VirtualBox.

## 2. System Environment

| Component | Installed Version |
|---|---|
| Operating System | Ubuntu 24.04 LTS |
| Linux Kernel | 7.0.0-44-generic |
| Python | 3.12.3 |
| GCC | 13.3.0 |
| Git | 2.43.0 |
| Pytest | 7.4.4 |
| BCC | 0.29.1 |
| Linux Kernel Headers | Installed and verified |

## 3. Virtual Machine Configuration

The Linux environment was created using Oracle VirtualBox.

| Configuration | Value |
|---|---|
| Virtual Machine Name | KernelGuard-Ubuntu |
| Operating System | Ubuntu 24.04 LTS |
| RAM | 4 GB |
| CPU Cores | 2 |
| Virtual Disk | 40 GB |

## 4. Required Dependencies

The following tools and packages were installed:

- Python 3
- Python pip
- Python virtual environment
- GCC compiler
- Make
- Git
- Linux kernel headers
- BCC tools
- Python BCC bindings
- Pytest

## 5. Installation Steps

### Step 1: Update Ubuntu packages

```bash
sudo apt update
```

### Step 2: Install development tools

```bash
sudo apt install -y python3 python3-pip python3-venv gcc make git linux-headers-$(uname -r)
```

### Step 3: Install BCC dependencies

```bash
sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

### Step 4: Install Pytest

```bash
sudo apt install -y python3-pytest
```

## 6. Verify Installed Tools

The following commands were used to verify the environment.

### Check Python

```bash
python3 --version
```

### Check GCC

```bash
gcc --version
```

### Check Git

```bash
git --version
```

### Check BCC

```bash
python3 -c "from bcc import BPF; print('BCC installed successfully')"
```

### Check Pytest

```bash
python3 -m pytest --version
```

### Check Linux Kernel

```bash
uname -r
```

### Check BCC package version

```bash
dpkg -l | grep -E 'bpfcc|libbpfcc'
```

### Check Kernel Headers

```bash
python3 -c "import os; print(os.path.exists('/lib/modules/' + os.uname().release + '/build'))"
```

The kernel headers build path was verified successfully.

## 7. Environment Verification Results

The following results were obtained during environment setup:

| Verification | Result |
|---|---|
| Python installation | Successful |
| GCC installation | Successful |
| Git installation | Successful |
| BCC Python import | Successful |
| Pytest installation | Successful |
| Kernel headers | Available |
| Kernel headers build path | Available |

## 8. Purpose of This Environment

This Ubuntu environment is used for:

- Testing KernelGuard Linux monitoring functionality.
- Performing file-write monitoring tests.
- Testing process and PID isolation.
- Performing safe network connection simulations.
- Measuring event-processing latency.
- Running regression and security tests.
- Testing policy integration and kernel-level enforcement.

All security testing is performed inside the isolated virtual machine using harmless test activities.

## 9. Environment Limitations and Testing Notes

- Ubuntu runs inside VirtualBox, keeping the Linux testing environment separate from the Windows host.
- The installed development tools, BCC bindings, and kernel headers have been verified.
- Root privileges are required for real-kernel eBPF testing.
- Successful dependency installation does not guarantee successful compilation or attachment of every eBPF program.
- Previous KernelGuard regression testing identified BPF compilation/loading errors that require further investigation.
- Actual eBPF program compilation, attachment, and runtime behaviour must be verified after integration of the kernel hooks and controller modules.
- Runtime results may depend on kernel configuration, available kernel symbols, and BCC compatibility.

## 10. Conclusion

The Ubuntu development and testing environment has been prepared for the KernelGuard project.

Python, GCC, Git, Pytest, BCC bindings, and matching Linux kernel headers have been installed and verified.

The environment provides the required foundation for Week 2 functional testing, Week 3 security testing, and Week 4 integration and regression testing.

Successful eBPF compilation, attachment, and runtime enforcement remain separate verification activities.