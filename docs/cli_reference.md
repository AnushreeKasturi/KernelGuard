
# KernelGuard - CLI Reference

## 1. Overview

KernelGuard provides a command-line interface to execute applications under runtime security monitoring.

The CLI allows users to:
- Run Python scripts under monitoring.
- Load JSON security policies.
- Configure network and filesystem policy reporting.
- View security events and policy decisions.

## 2. Setup

Run commands from the repository root.

Install the required dependencies according to the project requirements.

## 3. General Help

```bash
python3 -m kernelguard.cli --help
python3 -m kernelguard.cli run --help
```

## 4. Run Command

Basic syntax:

```bash
python3 -m kernelguard.cli run <script>
```

Example:

```bash
python3 -m kernelguard.cli run untrusted.py
```

### Network policy reporting

```bash
python3 -m kernelguard.cli run untrusted.py --block-network
```

When no custom policy is supplied, this flag loads the default network-deny policy:

`policies/block_all_network.json`

The CLI reports policy decisions. It does not guarantee that network operations are actually blocked.

### Run with a custom policy

```bash
python3 -m kernelguard.cli run untrusted.py --policy policies/allow_only_localhost.json
```

### Filesystem policy reporting

```bash
python3 -m kernelguard.cli run untrusted.py --policy policies/allow_only_localhost.json --block-filesystem
```

Filesystem decisions depend on the supplied policy.

## 5. Policy Files

| Policy file | Purpose |
|---|---|
| `allow_only_localhost.json` | Allows localhost and denies other network access by default |
| `block_all_network.json` | Denies network access by default |

Policies support network and filesystem rules.

## 6. Security Events

KernelGuard reports runtime events and policy decisions.

The CLI uses colored terminal output:
- `BLOCK`: A policy decision indicates that an operation should be denied.
- `EVENT`: A monitored event was detected.

**Important:** A reported `BLOCK` decision does not necessarily mean the operation was prevented. Actual kernel-level enforcement requires support in the eBPF hooks.

## 7. Error Handling

The CLI handles errors such as:
- Missing script files.
- Missing policy files.
- Invalid JSON policies.
- Policy validation failures.
- Daemon startup failures.

## 8. Command Summary

| Command | Description |
|---|---|
| `--help` | Display CLI help |
| `run <script>` | Run a script under monitoring |
| `--policy <file>` | Load a JSON security policy |
| `--block-network` | Enable default network-deny policy reporting |
| `--block-filesystem` | Request filesystem policy reporting |
| `--isolation cgroup` | Use cgroup isolation |
| `--isolation pid` | Use PID isolation |

## 9. Important Notes

- Run commands from the repository root.
- Use valid Python scripts.
- Provide valid JSON policy files.
- Ensure Linux and required eBPF dependencies are available.
- Policy decisions are reported; actual blocking requires kernel enforcement support.

