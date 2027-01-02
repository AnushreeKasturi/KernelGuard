

# Week 1 – Policy Engine and CLI Foundation

## Overview

During Week 1, I worked as **Person 3 – Policy & CLI Engineer** on the KernelGuard project.

The main objective was to develop the initial security policy module and establish the command-line interface structure for managing runtime security policies.

## Work Completed

### 1. Security Policy Module

Developed `kernelguard/policy.py` to handle security policy management.

Implemented:
- JSON-based policy loading.
- Policy format validation.
- Network rule validation.
- Filesystem path rule validation.
- Support for IPv4, IPv6 and CIDR network ranges.
- Filesystem path matching.
- Allow and deny decision handling.
- Policy default-action handling.

### 2. Policy Matching Logic

Implemented policy matching functionality to determine whether network addresses and filesystem paths match configured security rules.

Key features:
- IP address matching.
- CIDR range matching.
- Filesystem path matching.
- Deny-rule priority.
- Configurable default allow or deny behaviour.

### 3. Policy Structure

Established a JSON-based policy structure so security rules could be configured without modifying Python source code.

The policy structure supports:
- Network security rules.
- Filesystem security rules.
- Allow and deny actions.
- Default policy behaviour.

### 4. Command-Line Interface Foundation

Worked on the CLI structure in `kernelguard/cli.py`.

Implemented the initial command-line argument handling using Python's `argparse` module.

Prepared the interface for:
- Running target Python scripts.
- Selecting security policies.
- Configuring isolation options.
- Enabling network and filesystem monitoring options.

### 5. Policy Examples

Created example policy configurations:

- `policies/allow_only_localhost.json`
- `policies/block_all_network.json`

These examples demonstrate how network access can be controlled through JSON policy configurations.

## Testing and Validation

Worked on validating the policy module and its matching behaviour.

Testing areas included:
- Valid and invalid JSON policy files.
- Policy structure validation.
- IPv4 and IPv6 address matching.
- CIDR network matching.
- Filesystem path matching.
- Allow and deny rule decisions.
- Default policy behaviour.

## Key Learning Outcomes

- Improved understanding of Python modules and object-oriented programming.
- Learned how to load and validate JSON configuration files.
- Understood IP addresses, CIDR notation and filesystem path matching.
- Learned how security policies can be represented through configurable rules.
- Gained practical experience with Python command-line argument parsing.
- Improved unit testing and debugging skills.
- Understood the role of a policy engine in a runtime security system.

## Conclusion

Week 1 focused on establishing the foundation of KernelGuard's policy management system and command-line interface.

The policy module provided the initial logic for validating and matching network and filesystem security rules. This foundation was subsequently used during Week 2 to integrate policy loading with the KernelGuard daemon and extend CLI functionality.

