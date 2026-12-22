# Mid-Project demo: PID-scoped logging

Owner: Person 2. Shows that KernelGuard logs the target process and its
children, and nothing else.

```
sudo python3 demos/pid_scope.py
```

A target script and its child shell start several programs while two
unrelated background processes keep starting others. The demo records the same
moment twice, once system-wide and once scoped to the target, then compares
them. It does this in PID mode and in cgroup mode, and exits with 1 if any
check fails. With the filter disabled, "no foreign events" fails as expected.

`EXEC` lines record programs that started successfully. They come from the
`sched_process_exec` tracepoint, which reads the program path from kernel
memory. An earlier version read it at `sys_enter_execve`, where the read can
fail and leave the path empty. If "every event has a program path" fails,
that problem is back.

The hook is still the placeholder exec hook, so file writes and network
connections are not covered here.

## Recorded run

2026-12-22, WSL2, compiler warnings left out. Still to be repeated on the
project VM (kernel 7.0), where the previous version missed some programs.

```
Kernel 6.6.87.2-microsoft-standard-WSL2

=== pid isolation ===
System-wide: 95 programs started, 42 of them by the background noise
KernelGuard log for the target: 9 events
  13:29:25.507 ALLOW EXEC    pid=1350 ppid=1330 comm=target-main /tmp/kg-demo-2e5lmrun/target-main
  13:29:25.510 ALLOW EXEC    pid=1352 ppid=1350 comm=target-step /tmp/kg-demo-2e5lmrun/target-step
  13:29:25.513 ALLOW EXEC    pid=1353 ppid=1350 comm=sleep /usr/bin/sleep
  13:29:25.816 ALLOW EXEC    pid=1374 ppid=1350 comm=target-step /tmp/kg-demo-2e5lmrun/target-step
  13:29:25.820 ALLOW EXEC    pid=1377 ppid=1350 comm=sleep /usr/bin/sleep
  13:29:26.123 ALLOW EXEC    pid=1396 ppid=1350 comm=target-step /tmp/kg-demo-2e5lmrun/target-step
  13:29:26.126 ALLOW EXEC    pid=1397 ppid=1350 comm=sleep /usr/bin/sleep
  13:29:26.429 ALLOW EXEC    pid=1422 ppid=1350 comm=sh /bin/sh
  13:29:26.432 ALLOW EXEC    pid=1423 ppid=1422 comm=target-grandchi /tmp/kg-demo-2e5lmrun/target-grandchild
  [PASS] target ran normally
  [PASS] every event has a program path
  [PASS] background noise really was running
  [PASS] no foreign events in the target's log
  [PASS] every program the target ran was logged
  [PASS] no events lost

=== cgroup isolation ===
System-wide: 99 programs started, 44 of them by the background noise
KernelGuard log for the target: 9 events
  13:29:33.120 ALLOW EXEC    pid=1459 ppid=1330 comm=target-main /tmp/kg-demo-2e5lmrun/target-main
  13:29:33.123 ALLOW EXEC    pid=1461 ppid=1459 comm=target-step /tmp/kg-demo-2e5lmrun/target-step
  13:29:33.125 ALLOW EXEC    pid=1462 ppid=1459 comm=sleep /usr/bin/sleep
  13:29:33.427 ALLOW EXEC    pid=1487 ppid=1459 comm=target-step /tmp/kg-demo-2e5lmrun/target-step
  13:29:33.429 ALLOW EXEC    pid=1488 ppid=1459 comm=sleep /usr/bin/sleep
  13:29:33.732 ALLOW EXEC    pid=1509 ppid=1459 comm=target-step /tmp/kg-demo-2e5lmrun/target-step
  13:29:33.735 ALLOW EXEC    pid=1510 ppid=1459 comm=sleep /usr/bin/sleep
  13:29:34.037 ALLOW EXEC    pid=1534 ppid=1459 comm=sh /bin/sh
  13:29:34.040 ALLOW EXEC    pid=1536 ppid=1534 comm=target-grandchi /tmp/kg-demo-2e5lmrun/target-grandchild
  [PASS] target ran normally
  [PASS] every event has a program path
  [PASS] background noise really was running
  [PASS] no foreign events in the target's log
  [PASS] every program the target ran was logged
  [PASS] no events lost

Result: PASS
```
