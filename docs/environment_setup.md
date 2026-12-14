# KernelGuard – Environment Setup Guide

## 1. Project Information

- Project: KernelGuard
- Role: Person 4 – Packaging and Security QA
- Purpose: Prepare a reproducible Linux testing environment.

## 2. Required Software

| Software | Purpose |
|---|---|
| Ubuntu Linux | Testing operating system |
| Python 3 | Test script development |
| pip | Python package installation |
| GCC | C compilation |
| Git | Version control |
| BCC | eBPF development and monitoring |
| Linux Headers | Kernel development support |
| pytest | Automated testing |

## 3. System Requirements

- Linux operating system with a compatible kernel.
- Administrator/root access.
- Internet connection for package installation.
- Sufficient disk space for development tools and testing.

## 4. Installation Commands

Update Ubuntu:

```bash
sudo apt update
sudo apt upgrade -y
```

Install Python and development tools:

```bash
sudo apt install python3 python3-pip python3-venv -y
sudo apt install build-essential git -y
```

Install kernel headers:

```bash
sudo apt install linux-headers-$(uname -r)
```

Install pytest:

```bash
python3 -m pip install pytest
```

BCC installation will be selected according to the Ubuntu version and kernel compatibility.

## 5. Environment Verification

```bash
python3 --version
gcc --version
git --version
uname -r
```

Verify BCC after installation:

```bash
sudo python3 -c "from bcc import BPF; print('BCC is working')"
```

## 6. Environment Details

The following information will be recorded after setup:

- Ubuntu version:
- Linux kernel version:
- Python version:
- GCC version:
- BCC version:
- pytest version:

## 7. Setup Status

Installation and verification results will be updated as the environment setup progresses.
