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
 * Log every open with the policy's verdict on its path. Hooked at
 * do_filp_open, after getname() has copied the filename into the kernel, so
 * the read cannot fail. The path is as the program passed it (relative paths
 * stay relative), so tests open absolute paths.
 *
 * Not sys_enter_openat: on the project VM (kernel 7.0) that tracepoint missed
 * every open in about half the runs while exec and tcp_connect still fired.
 */
int kprobe__do_filp_open(struct pt_regs *ctx, int dfd, struct filename *pathname)
{
    if (!kg_should_trace())
        return 0;
    struct kg_event *ev = kg_event_init(KG_EV_WRITE);
    if (!ev)
        return 0;
    /* struct filename starts with `const char *name`; read it explicitly. */
    const char *name = NULL;
    bpf_probe_read_kernel(&name, sizeof(name), (void *)pathname);
    bpf_probe_read_kernel_str(&ev->path, sizeof(ev->path), name);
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
