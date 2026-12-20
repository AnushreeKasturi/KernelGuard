
# KernelGuard - CLI Reference

## 1. Overview

KernelGuard provides a command-line interface (CLI) to interact
with the runtime security sandbox.

The CLI allows users to:
- Start monitoring an application.
- Apply security policies.
- Configure network restrictions.
- Configure filesystem restrictions.
- View security events and alerts.

## 2. Installation and Setup

Clone the KernelGuard repository:

```bash
git clone <repository-url>
cd KernelGuard
```

Install the required dependencies according to the project
requirements.

Run commands from the project root.

## 3. General Help

Display the available commands:

```bash
py -m kernelguard.cli --help
```

Display help for a specific command:

```bash
py -m kernelguard.cli run --help
```

## 4. Run Command

The `run` command is used to execute an application under
KernelGuard monitoring.

### Basic syntax

```bash
py -m kernelguard.cli run <script>
```

Example:

```bash
py -m kernelguard.cli run untrusted.py
```

### Run with network restrictions

```bash
py -m kernelguard.cli run untrusted.py --block-network
```

This requests network restrictions for the monitored application.

### Run with a security policy

```bash
py -m kernelguard.cli run untrusted.py --policy policies/allow-only-localhost.json
```

This loads the specified JSON policy file.

## 5. Policy Files

KernelGuard supports JSON-based security policies.

Available examples:

| Policy file | Purpose |
|---|---|
| `allow-only-localhost.json` | Allows localhost and denies other network access by default |
| `block-all-network.json` | Denies network access by default |

Example:

```bash
py -m kernelguard.cli run untrusted.py --policy policies/block-all-network.json
```

## 6. Security Events

During monitoring, KernelGuard can report security events.

Event statuses may include:

- `BLOCKED`: An operation was blocked.
- `EVENT`: A security-related event was detected.

The CLI uses colored terminal output to improve readability.

## 7. Error Handling

The CLI should handle errors such as:

- Missing script files.
- Invalid command-line arguments.
- Missing policy files.
- Invalid JSON policies.
- Policy validation failures.
- Daemon startup failures.

Error messages should explain the problem clearly.

## 8. Command Summary

| Command | Description |
|---|---|
| `--help` | Display CLI help |
| `run <script>` | Run a script under monitoring |
| `run --policy <file>` | Apply a JSON security policy |
| `run --block-network` | Request network restrictions |

## 9. Important Notes

- Run commands from the repository root.
- Use valid Python scripts as input.
- Provide the correct policy file path.
- Ensure required daemon dependencies are installed.
- Actual security enforcement depends on successful integration
  with the daemon and eBPF components.

## 10. Summary

The KernelGuard CLI provides an interface for launching
applications under runtime security monitoring and configuring
security policies.

It connects policy configuration with the runtime monitoring
components of the KernelGuard project.
