
# KernelGuard Policy Format Guide

## Overview

KernelGuard uses JSON files to define network and
filesystem security policies.

## Structure

A policy contains two main sections:

1. network
2. filesystem

Each section contains:

- default: Default decision (allow or deny).
- allow: List of permitted resources.
- deny: List of restricted resources.

## Example

```json
{
    "network": {
        "default": "deny",
        "allow": ["127.0.0.1", "::1"],
        "deny": []
    },
    "filesystem": {
        "default": "allow",
        "allow": ["/tmp/safe"],
        "deny": ["/etc/shadow"]
    }
}
```

## Network Rules

Network policies support individual IPv4 addresses,
IPv6 addresses and CIDR network ranges.

Example:

```json
"allow": [
    "127.0.0.1",
    "192.168.1.0/24"
]
```

## Filesystem Rules

Filesystem policies support absolute paths and
directory-prefix matching.

Example:

```json
"deny": [
    "/etc/shadow",
    "/root"
]
```

## Rule Priority

1. Explicit deny rules take priority.
2. Explicit allow rules are checked next.
3. If no rule matches, the default decision is returned.

## Validation

KernelGuard validates:

- JSON syntax.
- Required policy sections.
- Required fields.
- Valid default decisions.
- Valid IP addresses and CIDR ranges.
- Non-empty string entries.

## Security Note

The Python policy engine evaluates rules.
Actual system-level enforcement requires integration
with the eBPF kernel policy maps.
