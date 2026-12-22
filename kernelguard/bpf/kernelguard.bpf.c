/*
 * kernelguard.bpf.c - KernelGuard kernel programs.
 *
 * OWNER: Person 1 (kernel engineer).
 *
 * This is a Week 1 placeholder so the controller daemon has something to
 * load: a single exec hook. Person 1 replaces/extends it with the
 * tcp_connect and vfs_write hooks and the -EPERM blocking path.
 * Keep using kg_should_trace() / kg_event_init() from kg_common.h so PID and
 * cgroup filtering keep working.
 */
#include "kg_common.h"

/*
 * Log successful execs. sched_process_exec fires once the new program is
 * loaded, and its filename is in kernel memory, so it can always be read.
 * Reading the user-space filename at sys_enter_execve can fail when that page
 * is not in memory yet, which drops the path from the event.
 */
TRACEPOINT_PROBE(sched, sched_process_exec)
{
    if (!kg_should_trace())
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_EXEC);
    if (!ev)
        return 0;

    TP_DATA_LOC_READ_STR(&ev->path, filename, sizeof(ev->path));
    kg_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}
