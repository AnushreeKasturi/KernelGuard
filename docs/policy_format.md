
# KernelGuard - Policy Format Guide

## 1. Overview

KernelGuard uses JSON-based security policies to control network
and filesystem access for monitored applications.

A policy defines:
- Which IP addresses are allowed or denied.
- Which filesystem paths are allowed or denied.
- What action should be taken when no rule matches.

The policy engine loads and validates these rules before evaluating
access requests.

## 2. Policy Structure

A KernelGuard policy contains two main sections:

- `network`: Controls network access.
- `filesystem`: Controls filesystem access.

Example:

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

## 3. Network Rules

The network section controls which IP addresses can be accessed.

### Fields

| Field | Description |
|---|---|
| default | Action for IP addresses without a matching rule |
| allow | IP addresses or CIDR ranges permitted |
| deny | IP addresses or CIDR ranges blocked |

### Example

```json
"network": {
    "default": "deny",
    "allow": [
        "127.0.0.1",
        "::1",
        "192.168.1.0/24"
    ],
    "deny": [
        "192.168.1.100"
    ]
}
```

Explanation:

- Localhost IPv4 is allowed.
- Localhost IPv6 is allowed.
- The 192.168.1.0/24 network range is allowed.
- 192.168.1.100 is denied.
- All unmatched IP addresses are denied.

### Supported IP formats

- IPv4: `127.0.0.1`
- IPv6: `::1`
- IPv4 CIDR: `192.168.1.0/24`
- IPv6 CIDR: `2001:db8::/32`

## 4. Filesystem Rules

The filesystem section controls access to specified paths.

### Fields

| Field | Description |
|---|---|
| default | Action for paths without a matching rule |
| allow | Paths permitted |
| deny | Paths blocked |

### Example

```json
"filesystem": {
    "default": "allow",
    "allow": [
        "/tmp/safe"
    ],
    "deny": [
        "/etc/shadow"
    ]
}
```

Explanation:

- `/tmp/safe` and its descendants are allowed.
- `/etc/shadow` and its descendants are denied.
- Other paths are allowed by default.

## 5. Default Actions

Two actions are supported:

| Action | Meaning |
|---|---|
| allow | Permit the requested access |
| deny | Reject the requested access |

The default action is applied when no matching rule is found.

## 6. Rule Priority

KernelGuard follows deny-first evaluation.

Evaluation order:

1. Check whether the requested IP or path matches a deny rule.
2. If it matches, return `deny`.
3. Otherwise, check whether it matches an allow rule.
4. If it matches, return `allow`.
5. If neither matches, apply the default action.

A deny rule therefore takes priority over an allow rule.

## 7. Example Policy Files

### allow-only-localhost.json

Allows localhost network access and denies other network
access by default.

### block-all-network.json

Denies all network access by default while allowing
filesystem access.

## 8. Policy Validation

KernelGuard validates policy files before using them.

Validation includes:

- Required network and filesystem sections.
- Valid default actions.
- Valid IP addresses and CIDR ranges.
- Correct allow and deny list structures.
- Valid filesystem path entries.
- Valid JSON syntax.

Invalid policies should raise a `PolicyError`.

## 9. Important Notes

- Policy files must contain valid JSON.
- IP addresses and CIDR ranges must use valid formats.
- Filesystem paths must be strings.
- Deny rules take priority over allow rules.
- Policy matching alone does not enforce operating-system restrictions.

Actual enforcement requires integration with the KernelGuard
daemon and its eBPF security components.

## 10. Summary

The KernelGuard policy engine provides a structured way to
define network and filesystem access rules.

Its JSON-based configuration makes policies easy to create,
read, validate, maintain, and extend.
