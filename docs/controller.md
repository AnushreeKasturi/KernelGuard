# Controller (daemon) design

Owner: Person 2. Code: `kernelguard/daemon.py`, `kernelguard/cgroup.py`,
`kernelguard/events.py`, `kernelguard/bpf/kg_common.h`.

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

**pid mode.** In this mode the controller writes the target PID into
`kg_target_pids`. A `sched_process_fork` tracepoint adds each child of a
watched process, and `sched_process_exit` removes a process when it exits.
Use this mode with `--pid` to attach to something that is already running,
or on machines without cgroup v2.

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
| `kg_config`      | array[u64], 4 slots       | daemon     | mode, cgroup id, daemon pid, follow-forks |
| `kg_target_pids` | hash u32 → u8             | daemon + fork tracepoint | watched tgids               |
| `kg_events`      | perf buffer               | kernel     | `struct kg_event`, 320 bytes              |
| `kg_scratch`     | per-CPU array             | kernel     | builds events off the 512-byte stack      |

`struct kg_event` is mirrored by `RawEvent` in `kernelguard/events.py`, and
`tests/test_events.py::test_layout_matches_kg_common_h` checks its size and
offsets. Changing one without the other breaks that test, so update both
files together.

### Week 3: policy maps (still to do, with Persons 1 and 3)

The daemon will load the parsed policy into kernel maps, for example
`kg_deny_ipv4` (hash u32 → u8) and `kg_deny_path` (hash of path prefix
hashes). Map names and key layouts are agreed with Person 1 before any code
is written.

## Library API (for the CLI)

```python
from kernelguard.daemon import KernelGuardDaemon

with KernelGuardDaemon(on_event=handle) as kg:      # loads + installs signal handlers
    exit_code = kg.run_target(["python3", "untrusted.py"], isolation="cgroup")
```

`handle(ev)` receives an `Event` object with these fields: `type` (`EXEC`,
`CONNECT`, `WRITE`), `action` (`ALLOW`, `BLOCK`), `pid`, `ppid`, `comm`,
`path`, `daddr`, `dport`, `cgroup_id`, `ts`. It also has `ev.to_json()` and
`str(ev)`.

Other calls: `watch_pid`, `unwatch_pid`, `watched_pids`, `watch_cgroup`,
`new_cgroup`, `spawn`, `wait_target`, `follow_pid`, `run_forever`, `stop`,
`cleanup`.

## Standalone use

```
sudo python3 -m kernelguard.daemon -- python3 untrusted.py      # cgroup-isolated
sudo python3 -m kernelguard.daemon --isolation pid -- ./script.sh
sudo python3 -m kernelguard.daemon --pid 1234                   # attach
sudo python3 -m kernelguard.daemon --all --json                 # everything, JSON lines
```

## Known limitations

- A PID-mode target can escape tracing by asking another process (for
  example over D-Bus or `at`) to run code for it. cgroup mode limits this,
  but a root target can still move itself out of the cgroup.
- `kg_target_pids` holds 10240 entries. A fork bomb in PID mode can fill it,
  and children beyond that limit are not traced. cgroup mode has no such
  limit.
- `kg_events` is a per-CPU perf buffer (64 pages per CPU). In bursts,
  events can be dropped, and the `on_lost` callback reports how many.
- The cgroup id match is exact. If the target creates its own child cgroups,
  processes in them are not traced.
