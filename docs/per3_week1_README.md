# KernelGuard – Week 1

## Policy & CLI Engineering

**Project:** KernelGuard – eBPF-Powered Runtime Security Sandbox  
**Role:** Person 3 – Policy & CLI Engineer  
**Technology:** Python, Argparse, JSON, Linux

### 1. Week 1 Overview

The objective of Week 1 was to establish the foundation for the KernelGuard command-line interface and security policy system.

The work focused on designing a structured CLI using Python's `argparse` module and defining a JSON-based policy format that will later be used to control network and filesystem access.

### 2. Objectives

- Design the initial CLI command structure.
- Create an argument parser using Python `argparse`.
- Define the JSON security policy schema.
- Identify network and filesystem policy requirements.
- Coordinate the policy structure with Person 1.
- Prepare the foundation for future daemon integration.

### 3. Planned CLI Structure

The proposed command structure is:

```bash
python -m kernelguard.cli --help

python -m kernelguard.cli run untrusted.py

python -m kernelguard.cli run untrusted.py --block-network

python -m kernelguard.cli run untrusted.py --policy policies/allow-only-localhost.json
```

### 4. Security Policy Structure

The policy system uses JSON to define network and filesystem permissions.

Example:

```json
{
  "network": {
    "default": "deny",
    "allow": [
      "127.0.0.1",
      "::1"
    ],
    "deny": []
  },
  "filesystem": {
    "default": "allow",
    "allow": [],
    "deny": [
      "/etc/shadow"
    ]
  }
}
```

### 5. Technologies Used

- **Python:** CLI and policy implementation.
- **Argparse:** Command-line argument parsing.
- **JSON:** Security policy configuration.
- **Git & GitHub:** Version control and collaboration.
- **Linux:** Target environment for runtime security.

### 6. Expected Deliverables

- Initial CLI structure.
- JSON policy schema.
- Example security policy.
- CLI documentation.
- Policy format documentation.

### 7. Next Steps

- Implement the policy loader and validator.
- Develop network and filesystem matching logic.
- Integrate the CLI with the KernelGuard daemon.
- Test policy behavior using sample untrusted scripts.

**Note:** This document describes the Week 1 design and objectives. Update the implementation status as each component is completed and tested.
