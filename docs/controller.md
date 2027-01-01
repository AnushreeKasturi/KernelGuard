# Controller (daemon) design

Owner: Person 2. Code: `kernelguard/daemon.py`, `kernelguard/cgroup.py`,
`kernelguard/events.py`, `kernelguard/policy_maps.py`,
`kernelguard/bpf/kg_common.h`.

## What the daemon does

1. Compiles `kernelguard/bpf/kernelguard.bpf.c` with bcc and attaches its probes.
2. Writes its own PID into the kernel config so it never traces itself.
   Without this, logging a `vfs_write` event would itself be a `vfs_write`.
3. Tells the kernel which processes to watch (see *Filter modes*).
4. Reads events from the `kg_events` perf buffer, decodes them into `Event`
   objects and hands each one to a callback.
5. On exit, including Ctrl-C, SIGTERM or an exception, it kills the
   target, removes the cgroup and calls `BPF.cleanup()` to detach every probe.

## Filter modes

| Mode     | Set by                         | Kernel check                                    |
|----------|--------------------------------|-------------------------------------------------|
| `all`    | default after `load()`         | everything except the daemon                    |
| `pid`    | `watch_pid(pid)`               | tgid is in `kg_target_pids`                     |
| `cgroup` | `watch_cgroup(cg)`             | `bpf_get_current_cgroup_id()` == configured id  |

**cgroup mode (default for launched commands).** The target runs in a fresh
leaf cgroup, `/sys/fs/cgroup/kernelguard/run-<daemonpid>-<rand>`. Children
inherit the cgroup, so the whole process tree is covered and nothing has to
track forks. The cgroup is killed (`cgroup.kill`) and removed on exit, so
leftover background processes cannot outlive the run.

**pid mode.** The controller writes the target PID into `kg_target_pids`. A
`sched_process_fork` tracepoint adds each descendant to `kg_child_pids`, and
`sched_process_exit` removes a process once its last thread exits. Use this
mode with `--pid` to attach to something that is already running, or on
machines without cgroup v2.

**PID namespaces.** In WSL and containers the kernel's PIDs differ from the
ones Python sees. The daemon passes its namespace to the kernel, so
`watch_pid()` takes the PID you see in `ps`. `pid` and `ppid` in events are the
kernel's numbers, which match `ps` on a normal VM but not in WSL.

### No startup race

`spawn()` forks the child and holds it on a pipe *before* `exec`. The parent
puts the child in the cgroup (or PID map) and only then releases it. That way
the target's very first `execve` is already traced.

## Kernel ↔ controller contract (`kg_common.h`)

Person 1's hooks should include `kg_common.h` and follow this pattern:

```c
if (!kg_should_trace())
    return 0;
struct kg_event *ev = kg_event_init(KG_EV_WRITE);
if (!ev)
    return 0;
/* fill ev->path, or ev->daddr / ev->dport; set ev->action = KG_ACT_BLOCK when denying */
kg_events.perf_submit(ctx, ev, sizeof(*ev));
```

Maps:

| Map              | Type                      | Written by | Meaning                                   |
|------------------|---------------------------|------------|-------------------------------------------|
| `kg_config`      | array[u64], 9 slots       | daemon     | filter mode, daemon pid, policy defaults  |
| `kg_target_pids` | hash u32 → u8             | daemon     | PIDs passed to `watch_pid()`              |
| `kg_child_pids`  | hash u32 → u8             | kernel     | their descendants                         |
| `kg_net4_deny`, `kg_net4_allow`, `kg_net6_deny`, `kg_net6_allow` | LPM trie | daemon | IP rules  |
| `kg_path_deny`, `kg_path_allow` | LPM trie   | daemon     | path rules                                |
| `kg_events`      | perf buffer               | kernel     | `struct kg_event`, 320 bytes              |
| `kg_scratch`     | per-CPU array             | kernel     | builds events off the 512-byte stack      |

`struct kg_event` is mirrored by `RawEvent` in `kernelguard/events.py`, and
`tests/test_events.py::test_layout_matches_kg_common_h` checks its size and
offsets. Changing one without the other breaks that test, so update both
files together.

The daemon pastes `kg_common.h` into the `.bpf.c` source before compiling,
because bcc only expands `TRACEPOINT_PROBE` and map calls in the main file.
Put hooks in `kernelguard.bpf.c`, not in another header.

### Policy

`load_policy()` takes Person 3's `SecurityPolicy` and fills the rule maps. The
rules match `check_ip()` and `check_path()`: deny wins over allow, then the
section's default applies. With no policy loaded, everything is allowed.

Hooks ask for a verdict and do not read the maps themselves:

```c
ev->action = kg_net4_verdict(daddr);   /* u32, network byte order       */
ev->action = kg_net6_verdict(&daddr6); /* kernel pointer to 16 bytes    */
ev->action = kg_path_verdict(ev->path);/* absolute, symlinks resolved   */
```

Each returns `KG_ACT_ALLOW` or `KG_ACT_BLOCK`. Returning `-EPERM` is up to the
hook. `tests/kernel/verdict_hooks.bpf.c` is a working, log-only example.

Notes for Person 1:

- A kprobe or tracepoint cannot deny a call by returning `-EPERM`. Blocking
  needs a BPF LSM hook (`bpf` must be listed in `/sys/kernel/security/lsm`),
  a cgroup connect hook, or `bpf_override_return` on a kernel that allows it.
- The path a program passes to a syscall can be relative, a symlink, or
  unreadable at syscall entry (an empty `ev->path`). Do not base blocking on
  it; resolve the path from the `struct file`.
- `struct kg_event` has no IPv6 address field yet, so IPv6 connects are
  reported with `daddr` 0.0.0.0.

## Library API (for the CLI)

```python
from kernelguard.daemon import KernelGuardDaemon

with KernelGuardDaemon(on_event=handle) as kg:      # loads + installs signal handlers
    kg.load_policy(SecurityPolicy.load("policy.json"))   # optional, before run_target
    exit_code = kg.run_target(["python3", "untrusted.py"], isolation="cgroup")
```

`handle(ev)` receives an `Event` object with these fields: `type` (`EXEC`,
`CONNECT`, `WRITE`), `action` (`ALLOW`, `BLOCK`), `pid`, `ppid`, `comm`,
`path`, `daddr`, `dport`, `cgroup_id`, `ts`. It also has `ev.to_json()` and
`str(ev)`.

Other calls: `watch_pid`, `unwatch_pid`, `watched_pids`, `watch_cgroup`,
`new_cgroup`, `load_policy`, `unload_policy`, `spawn`, `wait_target`, `follow_pid`, `run_forever`, `stop`,
`cleanup`.

## Checking a machine

Run `sudo python3 -m kernelguard.daemon --check` before anything else. It
checks root, bcc, kernel headers (or the kheaders module), cgroup v2, BTF and
BPF LSM. It prints one `[ OK ]`, `[WARN]` or `[FAIL]` line for each, and
exits with 1 if KernelGuard cannot run. On stock WSL2 the only warning is
BPF LSM, so policies are audit-only there.

## Standalone use

```
sudo python3 -m kernelguard.daemon -- python3 untrusted.py      # cgroup-isolated
sudo python3 -m kernelguard.daemon --policy policy.json -- python3 untrusted.py
sudo python3 -m kernelguard.daemon --isolation pid -- ./script.sh
sudo python3 -m kernelguard.daemon --pid 1234                   # attach
sudo python3 -m kernelguard.daemon --all --json                 # everything, JSON lines
sudo python3 -m kernelguard.daemon --log-file run.jsonl -- ./script.sh
sudo python3 -m kernelguard.daemon -q --log-file run.jsonl --pid 1234   # file only
```

### Saving events to a file

`--log-file FILE` appends every event to FILE as JSON lines, one
`Event.to_json()` object per line, while events still print to the
terminal. Add `-q` to stop the terminal output. To read the file back:

```python
import json
events = [json.loads(line) for line in open("run.jsonl")]
blocked = [e for e in events if e["action"] == "BLOCK"]
```

The daemon runs as root, so the file is opened carefully (`kernelguard/eventlog.py`):

- A new file is created with mode 0600, because events contain paths and command names.
- The daemon won't write through a symlink, so a user can't point the log at a file such as `/etc/shadow`.
- Only regular files are accepted, not FIFOs or devices.
- An existing file is appended to, never overwritten.
- Each event is flushed as soon as it's written, so killing the daemon leaves only complete lines.

If the file can't be opened, the daemon exits with status 1 before it loads any eBPF programs.

Library users get the same behaviour by passing an `EventLog` as the event callback:

```python
from kernelguard.eventlog import EventLog
with EventLog("run.jsonl") as log, KernelGuardDaemon(on_event=log) as kg:
    kg.run_target(["python3", "untrusted.py"])
```

### Run summary

When a run ends (the target exits, or you press Ctrl+C), the daemon prints a
short summary to stderr. This is a real run of a Python script that tries to
connect to 127.0.0.1:9 under `policies/block_all_network.json`:

```
kernelguard: summary: 2 events, 1 blocked, 0 lost, in 0.9s
kernelguard:   CONNECT  ALLOW 0  BLOCK 1
kernelguard:   EXEC     ALLOW 1  BLOCK 0
kernelguard:   most blocked:
kernelguard:         1  CONNECT 127.0.0.1:9
```

It goes to stderr so that `--json` output on stdout stays clean for pipes.
The time counts from when the hooks were attached, not from the start of
compiling. If the kernel dropped events (the perf buffer was full), the
summary says how many and warns that the counts are a lower bound.
`--no-summary` turns it off. Library users can read `kg.summary` (a
`RunSummary` from `kernelguard/summary.py`): `total`, `blocked`, `lost`,
`to_dict()` and `lines()`.

## Is the policy actually enforced?

Blocking needs two things: LSM hooks (`LSM_PROBE`) in the loaded program, and
a kernel that runs BPF LSM programs. A kernel built with `CONFIG_BPF_LSM=y`
but booted without `bpf` in its `lsm=` list still loads and attaches LSM
programs without any error, but never calls them. Stock WSL2 is like this.
On such a kernel, deny rules are logged as `BLOCK` but nothing is stopped.

`load()` checks this and sets `kg.enforcing` (True/False) and
`kg.enforcement_problem` (the reason, or None). To check, it reads
`/sys/kernel/security/lsm`. If securityfs isn't mounted, it reads `lsm=` from
`/proc/cmdline` instead, or `CONFIG_LSM` from the kernel config.
`load_policy()` logs a warning when the policy is audit-only:

```
kernelguard: policy is AUDIT-ONLY, BLOCK verdicts are logged but not enforced:
the kernel does not run BPF LSM programs ("bpf" is not in its active LSM list);
boot with lsm=...,bpf to enable blocking
```

On WSL2, add `kernelCommandLine = lsm=landlock,lockdown,yama,integrity,apparmor,bpf`
under `[wsl2]` in `%UserProfile%\.wslconfig`, then run `wsl --shutdown`.

## Known limitations

- A PID-mode target can escape tracing by asking another process (for
  example over D-Bus or `at`) to run code for it. cgroup mode limits this,
  but a root target can still move itself out of the cgroup.
- `kg_child_pids` holds 10240 entries. A fork bomb in PID mode can fill it,
  and children beyond that limit are not traced. cgroup mode has no such
  limit.
- `kg_events` is a per-CPU perf buffer (64 pages per CPU). In bursts,
  events can be dropped, and the `on_lost` callback reports how many.
- The cgroup id match is exact. If the target creates its own child cgroups,
  processes in them are not traced.
- Policies hold up to 1024 kernel keys per map (a path rule uses two), and a
  path rule can be at most 254 bytes long.
- Path rules are resolved when the policy loads. A symlink changed later is
  not followed.
- The policy format has no rules for which programs may be executed.
- `EXEC` events come from `sched_process_exec`, so only programs that started
  are logged. A failed `execve` (missing file, no permission) is not.
