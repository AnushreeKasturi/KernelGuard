/*
 * Audit-only hooks for tests/test_kernel.py. They report what the loaded
 * policy says about each connect and open, and block nothing.
 */
#include "kg_common.h"
#include <net/sock.h>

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

/*
 * Log every successful open with the policy's verdict on its path.
 *
 * fentry on security_file_open, so bpf_d_path() gives the full absolute path
 * with symlinks and ".." resolved, which is what kg_path_verdict() expects.
 * Opens that fail before this point (no such file) are not logged.
 *
 * Earlier versions used sys_enter_openat, which missed every open in about
 * half the runs on the project VM (kernel 7.0), and then do_filp_open, which
 * that kernel does not expose to kprobes.
 */
KFUNC_PROBE(security_file_open, struct file *file)
{
    if (!kg_should_trace())
        return 0;
    struct kg_event *ev = kg_event_init(KG_EV_WRITE);
    if (!ev)
        return 0;
    if (bpf_d_path(&file->f_path, ev->path, sizeof(ev->path)) < 0)
        ev->path[0] = 0;
    ev->action = kg_path_verdict(ev->path);
    kg_events.perf_submit(ctx, ev, sizeof(*ev));
    return 0;
}

int kprobe__tcp_connect(struct pt_regs *ctx, struct sock *sk)
{
    if (!kg_should_trace())
        return 0;
    struct kg_event *ev = kg_event_init(KG_EV_CONNECT);
    if (!ev)
        return 0;
    /* Read explicitly: bcc does not rewrite sk-> after the inlined helpers. */
    struct sock_common sc = {};
    bpf_probe_read_kernel(&sc, offsetof(struct sock_common, skc_flags), sk);
    ev->dport = ntohs(sc.skc_dport);
    if (sc.skc_family == AF_INET6) {
        ev->action = kg_net6_verdict(&sk->__sk_common.skc_v6_daddr);
    } else {
        ev->daddr = sc.skc_daddr;
        ev->action = kg_net4_verdict(ev->daddr);
    }
    kg_events.perf_submit(ctx, ev, sizeof(*ev));
    return 0;
}
