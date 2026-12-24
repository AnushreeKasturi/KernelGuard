
/*
 * kernelguard.bpf.c - KernelGuard kernel programs.
 * OWNER: Person 1 (Kernel Engineer).
 *
 * Week 1: execve monitoring.
 * Week 2: tcp_connect and vfs_write monitoring.
 *
 * TCP hook: monitoring and policy verdict reporting.
 * It does not block TCP connections.
 *
 * File-write hook: audit-only.
 * It does not block file writes.
 * The event contains the basename, not the absolute path.
 *
 * Keep using kg_should_trace() / kg_event_init() from kg_common.h so PID and
 * cgroup filtering keep working.
 */

#include "kg_common.h"
#include <net/sock.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/fs.h>
#include <linux/dcache.h>

/* Monitor program execution */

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

/* Monitor outgoing TCP connections */

int kprobe__tcp_connect(struct pt_regs *ctx, struct sock *sk)
{
    if (!kg_should_trace())
        return 0;

    if (!sk)
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_CONNECT);

    if (!ev)
        return 0;

    unsigned short family = 0;
    __be16 dport = 0;

    if (bpf_probe_read_kernel(
            &family,
            sizeof(family),
            &sk->__sk_common.skc_family) < 0)
        return 0;

    if (bpf_probe_read_kernel(
            &dport,
            sizeof(dport),
            &sk->__sk_common.skc_dport) < 0)
        return 0;

    ev->dport = ntohs(dport);

    if (family == AF_INET6) {

        int verdict = kg_net6_verdict(
            &sk->__sk_common.skc_v6_daddr
        );

        if (verdict < 0)
            return 0;

        ev->action = verdict;

    } else if (family == AF_INET) {

        __be32 daddr = 0;

        if (bpf_probe_read_kernel(
                &daddr,
                sizeof(daddr),
                &sk->__sk_common.skc_daddr) < 0)
            return 0;

        ev->daddr = daddr;
        ev->action = kg_net4_verdict(daddr);

    } else {
        return 0;
    }

    kg_events.perf_submit(ctx, ev, sizeof(*ev));

    return 0;
}

/* Monitor regular-file writes: audit only */

int kprobe__vfs_write(
    struct pt_regs *ctx,
    struct file *file,
    const char __user *buf,
    size_t count,
    loff_t *pos
)
{
    if (!kg_should_trace())
        return 0;

    if (!file || !file->f_inode)
        return 0;

    /* Ignore pipes, sockets and other special files. */
    if ((file->f_inode->i_mode & S_IFMT) != S_IFREG)
        return 0;

    struct dentry *dentry = NULL;
    const unsigned char *name = NULL;

    if (bpf_probe_read_kernel(
            &dentry,
            sizeof(dentry),
            &file->f_path.dentry) < 0)
        return 0;

    if (!dentry)
        return 0;

    if (bpf_probe_read_kernel(
            &name,
            sizeof(name),
            &dentry->d_name.name) < 0)
        return 0;

    if (!name)
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_WRITE);

    if (!ev)
        return 0;

    if (bpf_probe_read_kernel_str(
            &ev->path,
            sizeof(ev->path),
            name) < 0)
        return 0;

    kg_events.perf_submit(ctx, ev, sizeof(*ev));

    return 0;
}

/* Enforce filesystem policy when a file is opened. */
LSM_PROBE(file_open, struct file *file, int ret)
{
    /* Preserve a denial from an earlier LSM. */
    if (ret)
        return ret;

    if (!file || !kg_should_trace())
        return 0;

    char path[KG_PATH_LEN] = {};

    long len = bpf_d_path(
        (struct path *)&file->f_path,
        path,
        sizeof(path)
    );

    if (len < 0)
        return 0;

    int verdict = kg_path_verdict(path);

    struct kg_event *ev = kg_event_init(KG_EV_WRITE);

    if (ev) {
        ev->action = verdict;

        bpf_probe_read_kernel_str(
            ev->path,
            sizeof(ev->path),
            path
        );

        kg_events.perf_submit(ctx, ev, sizeof(*ev));
    }

    if (verdict == KG_ACT_BLOCK)
        return -1; /* -EPERM */

    return 0;
}

/* Enforce network policy before an outgoing connection is established. */
LSM_PROBE(socket_connect,
          struct socket *sock,
          struct sockaddr *address,
          int addrlen,
          int ret)
{
    /* Never override a denial from an earlier LSM. */
    if (ret)
        return ret;

    if (!kg_should_trace())
        return 0;

    if (!address)
        return 0;

    unsigned short family = 0;

    if (bpf_probe_read_kernel(
            &family,
            sizeof(family),
            &address->sa_family) < 0)
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_CONNECT);

    if (!ev)
        return 0;

    int verdict = KG_ACT_ALLOW;

    if (family == AF_INET) {
        struct sockaddr_in sin = {};

        if (addrlen < sizeof(sin))
            return 0;

        if (bpf_probe_read_kernel(
                &sin, sizeof(sin), address) < 0)
            return 0;

        ev->daddr = sin.sin_addr.s_addr;
        ev->dport = ntohs(sin.sin_port);

        verdict = kg_net4_verdict(sin.sin_addr.s_addr);

    } else if (family == AF_INET6) {
        struct sockaddr_in6 sin6 = {};

        if (addrlen < sizeof(sin6))
            return 0;

        if (bpf_probe_read_kernel(
                &sin6, sizeof(sin6), address) < 0)
            return 0;

        ev->dport = ntohs(sin6.sin6_port);

        verdict = kg_net6_verdict(
            (char *)address +
            __builtin_offsetof(struct sockaddr_in6, sin6_addr)
        );

        if (verdict < 0)
            return 0;

    } else {
        return 0;
    }

    ev->action = verdict;

    /* Log the decision before enforcing it. */
    kg_events.perf_submit(ctx, ev, sizeof(*ev));

    if (verdict == KG_ACT_BLOCK)
        return -1; /* -EPERM */

    return 0;
}
