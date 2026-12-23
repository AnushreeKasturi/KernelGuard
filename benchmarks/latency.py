# Run with: sudo python3 -m benchmarks.latency


import statistics
import time

from kernelguard.daemon import KernelGuardDaemon

delays = []
lost_events = 0


def on_event(ev):
    delays.append((time.time() - ev.ts) * 1000)


def on_lost(count):
    global lost_events
    lost_events += count


with KernelGuardDaemon(
    on_event=on_event,
    on_lost=on_lost
) as kg:
    kg.run_target([
        "/bin/bash",
        "-c",
        "for i in $(seq 200); do /bin/true; done"
    ])

print("\n--- KernelGuard Latency Benchmark ---")

if delays:
    delays.sort()
    print(f"Events captured: {len(delays)} (expected ~202)")
    print(f"Lost events: {lost_events}")
    print(f"Median delay: {statistics.median(delays):.3f} ms")
    print(f"Maximum delay: {delays[-1]:.3f} ms")
else:
    print("No events captured. Check the KernelGuard daemon and eBPF hooks.")

print(f"Total lost events: {lost_events}")
