
import statistics
import time

from kernelguard.daemon import KernelGuardDaemon

delays = []


def on_event(ev):
    delays.append((time.time() - ev.ts) * 1000)


with KernelGuardDaemon(on_event=on_event) as kg:
    kg.run_target([
        "/bin/bash",
        "-c",
        "for i in $(seq 200); do /bin/true; done"
    ])

if delays:
    delays.sort()
    print(f"Events captured: {len(delays)}")
    print(f"Median delay: {statistics.median(delays):.3f} ms")
    print(f"Maximum delay: {delays[-1]:.3f} ms")
else:
    print("No events captured. Check the KernelGuard daemon and eBPF hooks.")
