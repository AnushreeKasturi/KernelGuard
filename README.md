# KernelGuard

eBPF-based sandbox for untrusted scripts. KernelGuard hooks `execve`,
`tcp_connect` and `vfs_write` in the kernel. It logs what a target process
does (IDS) and can deny unauthorized calls with `-EPERM` (IPS).

> Work in progress. The controller daemon (Person 2) can load the eBPF
> programs, filter by PID or cgroup, and stream events. The kernel program
> currently has a placeholder `execve` hook until Person 1's hooks land.

## Layout

| Path                            | Owner    | What                                        |
|---------------------------------|----------|---------------------------------------------|
| `kernelguard/bpf/kernelguard.bpf.c` | Person 1 | eBPF hooks and blocking                 |
| `kernelguard/bpf/kg_common.h`   | Person 2 | kernel ↔ daemon contract, PID/cgroup filter |
| `kernelguard/daemon.py`         | Person 2 | bcc loader, event reader, lifecycle         |
| `kernelguard/cgroup.py`         | Person 2 | cgroup v2 isolation                         |
| `kernelguard/events.py`         | Person 2 | event decoding                              |
| `kernelguard/policy_maps.py`    | Person 2 | loads a policy into the kernel maps         |
| `kernelguard/policy.py`, `cli.py` | Person 3 | policy engine and `kernelguard` CLI       |
| `tests/`, `kernelguard.service` | Person 4 | audits, attack simulations, packaging       |

## Requirements

- Linux 5.8+ with cgroup v2 (the unified hierarchy)
- root
- bcc with Python bindings, and kernel headers:
  `sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)`

## Quick start (controller only)

```
sudo python3 -m kernelguard.daemon --check      # can this machine run it?
sudo python3 -m kernelguard.daemon -- python3 untrusted.py
sudo python3 -m kernelguard.daemon --pid 1234
sudo python3 -m kernelguard.daemon --all --json
sudo python3 -m kernelguard.daemon --log-file run.jsonl -- ./script.sh   # save events
```

`sudo python3 demos/pid_scope.py` demonstrates PID and cgroup filtering; see
[docs/mid_project_demo.md](docs/mid_project_demo.md) for a recorded run.

See [docs/controller.md](docs/controller.md) for the design, the kernel
contract and the library API.

## Tests

The unit tests replace bcc with a fake, so they need neither root nor bcc.
`tests/test_kernel.py` loads the real eBPF programs and is skipped without
both:

```
python3 -m pytest          # unit tests
sudo python3 -m pytest     # everything (needs bcc, takes a few minutes)
```

On WSL, run `sudo modprobe kheaders` first instead of installing
`linux-headers`.
