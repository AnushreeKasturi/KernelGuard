/*
 * kg_common.h - shared contract between the KernelGuard kernel programs
 * (Person 1) and the Python controller daemon (Person 2).
 *
 * Owned by the controller. Every hook in kernelguard.bpf.c should:
 *
 *     if (!kg_should_trace())
 *         return 0;
 *     struct kg_event *ev = kg_event_init(KG_EV_xxx);
 *     if (!ev)
 *         return 0;
 *     ... fill ev->path / ev->daddr / ev->dport / ev->action ...
 *     kg_events.perf_submit(ctx, ev, sizeof(*ev));
 *
 * The layout of struct kg_event is mirrored in kernelguard/events.py.
 * Change both together, or the daemon will decode garbage.
 */
#ifndef KG_COMMON_H
#define KG_COMMON_H

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

/* ---- filter modes (kg_config[KG_CFG_MODE]) ---------------------------- */
#define KG_MODE_ALL    0  /* trace every process except the daemon       */
#define KG_MODE_PID    1  /* trace tgids in kg_target_pids                */
#define KG_MODE_CGROUP 2  /* trace tasks whose cgroup id == KG_CFG_CGROUP */

/* ---- kg_config indexes ------------------------------------------------- */
#define KG_CFG_MODE         0
#define KG_CFG_CGROUP       1  /* cgroup v2 id (inode of the cgroup dir) */
#define KG_CFG_SELF         2  /* daemon tgid, never traced              */
#define KG_CFG_FOLLOW_FORKS 3  /* PID mode: add children of targets      */
#define KG_CFG_MAX          4

/* ---- event types / actions -------------------------------------------- */
#define KG_EV_EXEC    1
#define KG_EV_CONNECT 2
#define KG_EV_WRITE   3

#define KG_ACT_ALLOW 0
#define KG_ACT_BLOCK 1

#define KG_COMM_LEN 16
#define KG_PATH_LEN 256

struct kg_event {
    u64 ts_ns;      /* bpf_ktime_get_ns()                 */
    u64 cgroup_id;  /* bpf_get_current_cgroup_id()       */
    u32 pid;        /* tgid (what userspace calls a pid)  */
    u32 tid;
    u32 ppid;       /* tgid of real_parent                */
    u32 uid;
    u32 type;       /* KG_EV_*                            */
    s32 action;     /* KG_ACT_*                           */
    u32 daddr;      /* IPv4, network byte order (CONNECT) */
    u16 dport;      /* host byte order (CONNECT)          */
    u16 _pad;
    char comm[KG_COMM_LEN];
    char path[KG_PATH_LEN]; /* exec filename / written file name */
};

BPF_ARRAY(kg_config, u64, KG_CFG_MAX);
BPF_HASH(kg_target_pids, u32, u8, 10240);
BPF_PERF_OUTPUT(kg_events);
/* struct kg_event is too big to build on the 512-byte BPF stack. */
BPF_PERCPU_ARRAY(kg_scratch, struct kg_event, 1);

static __always_inline u64 kg_cfg(int key)
{
    u64 *v = kg_config.lookup(&key);
    return v ? *v : 0;
}

static __always_inline int kg_should_trace(void)
{
    u32 tgid = bpf_get_current_pid_tgid() >> 32;

    if (tgid == (u32)kg_cfg(KG_CFG_SELF))
        return 0;

    switch (kg_cfg(KG_CFG_MODE)) {
    case KG_MODE_ALL:
        return 1;
    case KG_MODE_PID:
        return kg_target_pids.lookup(&tgid) != NULL;
    case KG_MODE_CGROUP:
        return bpf_get_current_cgroup_id() == kg_cfg(KG_CFG_CGROUP);
    }
    return 0;
}

static __always_inline struct kg_event *kg_event_init(u32 type)
{
    int zero = 0;
    struct kg_event *ev = kg_scratch.lookup(&zero);
    if (!ev)
        return NULL;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u64 id = bpf_get_current_pid_tgid();

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->ts_ns = bpf_ktime_get_ns();
    ev->cgroup_id = bpf_get_current_cgroup_id();
    ev->pid = id >> 32;
    ev->tid = (u32)id;
    ev->ppid = task->real_parent->tgid;
    ev->uid = (u32)bpf_get_current_uid_gid();
    ev->type = type;
    ev->action = KG_ACT_ALLOW;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
    return ev;
}

/* ---- PID mode: follow the target's descendants ------------------------ */
TRACEPOINT_PROBE(sched, sched_process_fork)
{
    if (kg_cfg(KG_CFG_MODE) != KG_MODE_PID || !kg_cfg(KG_CFG_FOLLOW_FORKS))
        return 0;

    u32 parent = bpf_get_current_pid_tgid() >> 32;
    if (!kg_target_pids.lookup(&parent))
        return 0;

    u32 child = args->child_pid;
    u8 one = 1;
    kg_target_pids.update(&child, &one);
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_exit)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;

    /* Only drop the entry when the whole thread group goes away. */
    if (tgid == (u32)id)
        kg_target_pids.delete(&tgid);
    return 0;
}

#endif /* KG_COMMON_H */
