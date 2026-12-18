
/*
 * kernelguard.bpf.c - KernelGuard kernel programs.
 * OWNER: Person 1 (Kernel Engineer).
 *
 * Week 1: execve monitoring.
 * Week 2: tcp_connect and vfs_write monitoring.
 *
 * File-write monitoring is audit-only.
 * It does not currently block file writes.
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

    bpf_probe_read_user_str(
        &ev->path,
        sizeof(ev->path),
        args->filename
    );

    kg_events.perf_submit(args, ev, sizeof(*ev));
    return 0;
}

/* Monitor outgoing TCP connections */
int kprobe__tcp_connect(struct pt_regs *ctx, struct sock *sk)
{
    if (!kg_should_trace())
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_CONNECT);
    if (!ev)
        return 0;

    struct sock_common sc = {};

    bpf_probe_read_kernel(
        &sc,
        offsetof(struct sock_common, skc_flags),
        sk
    );

    ev->dport = ntohs(sc.skc_dport);

    if (sc.skc_family == AF_INET6) {
        ev->action = kg_net6_verdict(
            &sk->__sk_common.skc_v6_daddr
        );
    } else {
        ev->daddr = sc.skc_daddr;
        ev->action = kg_net4_verdict(ev->daddr);
    }

    kg_events.perf_submit(ctx, ev, sizeof(*ev));
    return 0;
}

/*
 * Monitor regular-file writes.
 * Audit only: this hook does not block writes.
 * The event contains the basename, not the absolute path.
 */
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

    bpf_probe_read_kernel(
        &dentry,
        sizeof(dentry),
        &file->f_path.dentry
    );

    if (!dentry)
        return 0;

    bpf_probe_read_kernel(
        &name,
        sizeof(name),
        &dentry->d_name.name
    );

    if (!name)
        return 0;

    struct kg_event *ev = kg_event_init(KG_EV_WRITE);
    if (!ev)
        return 0;

    bpf_probe_read_kernel_str(
        &ev->path,
        sizeof(ev->path),
        name
    );

    kg_events.perf_submit(ctx, ev, sizeof(*ev));

    return 0;
}
