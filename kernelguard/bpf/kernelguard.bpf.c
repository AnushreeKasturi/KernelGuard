/*
 * kernelguard.bpf.c - KernelGuard kernel programs.
 *
 * OWNER: Person 1 (kernel engineer).
 *
 * This is a Week 1 placeholder so the controller daemon has something to
 * load: a single execve hook. Person 1 replaces/extends it with the
 * tcp_connect and vfs_write hooks and the -EPERM blocking path.
 * Keep using kg_should_trace() / kg_event_init() from kg_common.h so PID and
 * cgroup filtering keep working.
 */
#include "kg_common.h"

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    if (!kg_should_trace())
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_EXEC);
    if (!ev)
        return 0;

    bpf_probe_read_user_str(&ev->path, sizeof(ev->path), args->filename);
    kg_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}
