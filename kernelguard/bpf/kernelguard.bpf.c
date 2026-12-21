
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
 */

#include "kg_common.h"
#include <net/sock.h>
#include <linux/fs.h>
#include <linux/dcache.h>

/* Monitor program execution */

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    if (!kg_should_trace())
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_EXEC);

    if (!ev)
        return 0;

    if (bpf_probe_read_user_str(
            &ev->path,
            sizeof(ev->path),
            args->filename) < 0)
        return 0;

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
