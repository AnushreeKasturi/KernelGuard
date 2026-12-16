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

`EXEC` lines record attempts to start a program, so one that does not exist is
logged too. The hook is still the placeholder `execve` hook, so file writes
and network connections are not covered here.

## Recorded run

2026-12-16, WSL2, compiler warnings left out. Still to be repeated on the
project VM.

```
Kernel 6.6.87.2-microsoft-standard-WSL2

=== pid isolation ===
System-wide: 95 programs started, 42 of them by the background noise
KernelGuard log for the target: 9 events
  04:42:13.302 ALLOW EXEC    pid=1416 ppid=1387 comm=python3 /tmp/kg-demo-6jj60wg_/target-main
  04:42:13.307 ALLOW EXEC    pid=1419 ppid=1416 comm=target-main /tmp/kg-demo-6jj60wg_/target-step
  04:42:13.310 ALLOW EXEC    pid=1420 ppid=1416 comm=target-main /usr/bin/sleep
  04:42:13.613 ALLOW EXEC    pid=1441 ppid=1416 comm=target-main /tmp/kg-demo-6jj60wg_/target-step
  04:42:13.616 ALLOW EXEC    pid=1442 ppid=1416 comm=target-main /usr/bin/sleep
  04:42:13.921 ALLOW EXEC    pid=1465 ppid=1416 comm=target-main /tmp/kg-demo-6jj60wg_/target-step
  04:42:13.925 ALLOW EXEC    pid=1468 ppid=1416 comm=target-main /usr/bin/sleep
  04:42:14.228 ALLOW EXEC    pid=1489 ppid=1416 comm=target-main /bin/sh
  04:42:14.230 ALLOW EXEC    pid=1490 ppid=1489 comm=sh /tmp/kg-demo-6jj60wg_/target-grandchild
  [PASS] target ran normally
  [PASS] background noise really was running
  [PASS] no foreign events in the target's log
  [PASS] every program the target ran was logged
  [PASS] no events lost

=== cgroup isolation ===
System-wide: 103 programs started, 46 of them by the background noise
KernelGuard log for the target: 9 events
  04:42:22.476 ALLOW EXEC    pid=1536 ppid=1387 comm=python3 /tmp/kg-demo-6jj60wg_/target-main
  04:42:22.483 ALLOW EXEC    pid=1541 ppid=1536 comm=target-main /tmp/kg-demo-6jj60wg_/target-step
  04:42:22.487 ALLOW EXEC    pid=1542 ppid=1536 comm=target-main /usr/bin/sleep
  04:42:22.789 ALLOW EXEC    pid=1563 ppid=1536 comm=target-main /tmp/kg-demo-6jj60wg_/target-step
  04:42:22.792 ALLOW EXEC    pid=1564 ppid=1536 comm=target-main /usr/bin/sleep
  04:42:23.095 ALLOW EXEC    pid=1589 ppid=1536 comm=target-main /tmp/kg-demo-6jj60wg_/target-step
  04:42:23.098 ALLOW EXEC    pid=1590 ppid=1536 comm=target-main /usr/bin/sleep
  04:42:23.401 ALLOW EXEC    pid=1611 ppid=1536 comm=target-main /bin/sh
  04:42:23.405 ALLOW EXEC    pid=1612 ppid=1611 comm=sh /tmp/kg-demo-6jj60wg_/target-grandchild
  [PASS] target ran normally
  [PASS] background noise really was running
  [PASS] no foreign events in the target's log
  [PASS] every program the target ran was logged
  [PASS] no events lost

Result: PASS
```
