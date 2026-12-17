
# KernelGuard CLI Reference

## Overview

KernelGuard provides a command-line interface for running
untrusted Python scripts under runtime monitoring.

## Usage

```bash
python -m kernelguard.cli run untrusted.py
```

## Available Options

| Option | Description |
|---|---|
| --help | Display help information |
| --policy FILE | Load a JSON security policy |
| --block-network | Request network blocking |
| --block-filesystem | Request filesystem blocking |
| --isolation MODE | Select cgroup or pid isolation |

## Examples

Run a Python script:

```bash
python -m kernelguard.cli run untrusted.py
```

Run with a security policy:

```bash
python -m kernelguard.cli run untrusted.py \
    --policy policies/allow-only-localhost.json
```

Request network blocking:

```bash
python -m kernelguard.cli run untrusted.py --block-network
```

Use PID isolation:

```bash
python -m kernelguard.cli run untrusted.py --isolation pid
```

## Important

The blocking flags are CLI options awaiting integration
with the kernel policy maps. They do not independently
enforce restrictions.
