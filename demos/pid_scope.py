"""Mid-project demo: the log contains the target process and nothing else.

    sudo python3 demos/pid_scope.py

Runs a target script while two unrelated processes keep starting programs, and
records the same moment twice: once system-wide (what really happened) and once
scoped to the target (what KernelGuard logs). Exits with 1 if the scoped log
contains anything foreign or misses anything the target ran.
"""

import os
import subprocess
import sys
import tempfile
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from kernelguard.daemon import DaemonError, KernelGuardDaemon  # noqa: E402

# The last program is started by a child shell, so it is the target's grandchild.
TARGET = """#!/bin/sh
set -e
for step in 1 2 3; do {dir}/target-step; sleep 0.3; done
/bin/sh -c '{dir}/target-grandchild || exit 1; exit 0'
"""
NOISE = "while :; do {dir}/noise-{name}; sleep 0.05; done"


def make_program(folder, name, body="#!/bin/sh\n"):
    path = os.path.join(folder, name)
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, 0o755)
    return path


def run(folder, isolation):
    everything, scoped, lost = [], [], []
    target = make_program(folder, "target-main", TARGET.format(dir=folder))
    for name in ("target-step", "target-grandchild"):
        make_program(folder, name)
    noise = []
    # The system-wide observer only exists to show what the filter left out.
    with KernelGuardDaemon(on_event=everything.append, on_lost=lost.append,
                           page_cnt=256) as observer, \
            KernelGuardDaemon(on_event=scoped.append, on_lost=lost.append) as kg:
        observer.open_events()
        try:
            for name in ("a", "b"):
                make_program(folder, f"noise-{name}")
                noise.append(subprocess.Popen(
                    ["/bin/sh", "-c", NOISE.format(dir=folder, name=name)]))
            code = kg.run_target([target], isolation=isolation)
        finally:
            for p in noise:
                p.kill()
                p.wait()
        for _ in range(5):
            observer.poll(50)

    def ours(events, kind):
        prefix = os.path.join(folder, kind)
        return Counter(os.path.basename(e.path) for e in events
                       if (e.path or "").startswith(prefix))

    print(f"\n=== {isolation} isolation ===")
    print(f"System-wide: {len(everything)} programs started, "
          f"{sum(ours(everything, 'noise').values())} of them by the background noise")
    print(f"KernelGuard log for the target: {len(scoped)} events")
    for ev in scoped:
        print(f"  {ev}")

    wanted = Counter({"target-main": 1, "target-step": 3, "target-grandchild": 1})
    allowed = {"/bin/sh", "sleep"}
    foreign = [ev for ev in scoped
               if not (ev.path or "").startswith(os.path.join(folder, "target"))
               and (ev.path or "") not in allowed
               and os.path.basename(ev.path or "") not in allowed]
    nameless = sum(1 for ev in everything + scoped if not ev.path)
    checks = {
        "target ran normally": code == 0,
        "every event has a program path": nameless == 0,
        "background noise really was running": bool(ours(everything, "noise")),
        "no foreign events in the target's log": not foreign,
        "every program the target ran was logged": ours(scoped, "target") == wanted,
        "no events lost": not lost,
    }
    for name, ok in checks.items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    return all(checks.values())


def main():
    if os.geteuid() != 0:
        print("run this as root: sudo python3 demos/pid_scope.py", file=sys.stderr)
        return 1
    print(f"Kernel {os.uname().release}")
    try:
        with tempfile.TemporaryDirectory(prefix="kg-demo-") as folder:
            results = [run(folder, mode) for mode in ("pid", "cgroup")]
    except DaemonError as e:
        print(f"kernelguard: {e}", file=sys.stderr)
        return 1
    print(f"\nResult: {'PASS' if all(results) else 'FAIL'}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
