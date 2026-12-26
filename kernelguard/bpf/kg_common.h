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
 * Set ev->action from kg_net4_verdict(), kg_net6_verdict() or
 * kg_path_verdict(), which check the loaded policy.
 *
 * The daemon pastes this file into the .bpf.c source before compiling, because
 * bcc only expands TRACEPOINT_PROBE and map calls in the main source file.
 *
 * The layout of struct kg_event is mirrored in kernelguard/events.py.
 * Change both together, or the daemon will decode garbage.
 */
#ifndef KG_COMMON_H
#define KG_COMMON_H

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>

/* ---- filter modes (kg_config[KG_CFG_MODE]) ---------------------------- */
#define KG_MODE_ALL    0  /* trace every process except the daemon       */
#define KG_MODE_PID    1  /* trace kg_target_pids and their descendants   */
#define KG_MODE_CGROUP 2  /* trace tasks whose cgroup id == KG_CFG_CGROUP */

/* ---- kg_config indexes ------------------------------------------------- */
#define KG_CFG_MODE         0
#define KG_CFG_CGROUP       1  /* cgroup v2 id (inode of the cgroup dir) */
#define KG_CFG_SELF         2  /* daemon pid, never traced               */
#define KG_CFG_FOLLOW_FORKS 3  /* PID mode: add children of targets      */
#define KG_CFG_PIDNS_DEV    4  /* the daemon's PID namespace, which is   */
#define KG_CFG_PIDNS_INO    5  /* not the kernel's in WSL or containers  */
#define KG_CFG_POLICY       6  /* 1 once a policy is loaded              */
#define KG_CFG_NET_DENY     7  /* network default is deny                */
#define KG_CFG_FS_DENY      8  /* filesystem default is deny             */
#define KG_CFG_MAX          9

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
    u32 pid;        /* tgid, in the initial PID namespace */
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
/* PIDs given by the daemon, numbered in the daemon's PID namespace. */
BPF_HASH(kg_target_pids, u32, u8, 1024);
/* Their descendants, added on fork, numbered in the initial namespace. */
BPF_HASH(kg_child_pids, u32, u8, 10240);
BPF_PERF_OUTPUT(kg_events);
/* struct kg_event is too big to build on the 512-byte BPF stack. */
BPF_PERCPU_ARRAY(kg_scratch, struct kg_event, 1);

static __always_inline u64 kg_cfg(int key)
{
    u64 *v = kg_config.lookup(&key);
    return v ? *v : 0;
}

/* Current tgid as the daemon sees it, or 0 if it is in another namespace. */
static __always_inline u32 kg_ns_tgid(void)
{
    struct bpf_pidns_info ns = {};

    if (bpf_get_ns_current_pid_tgid(kg_cfg(KG_CFG_PIDNS_DEV),
                                    kg_cfg(KG_CFG_PIDNS_INO), &ns, sizeof(ns)))
        return 0;
    return ns.tgid;
}

static __always_inline int kg_is_target(void)
{
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    u32 ns_tgid;

    if (kg_child_pids.lookup(&tgid))
        return 1;
    ns_tgid = kg_ns_tgid();
    return ns_tgid && kg_target_pids.lookup(&ns_tgid) != NULL;
}

static __always_inline int kg_should_trace(void)
{
    u64 mode = kg_cfg(KG_CFG_MODE);

    if (mode == KG_MODE_CGROUP)
        return bpf_get_current_cgroup_id() == kg_cfg(KG_CFG_CGROUP);
    if (mode == KG_MODE_PID)
        return kg_is_target();
    return kg_ns_tgid() != (u32)kg_cfg(KG_CFG_SELF);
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

/* ---- policy ----------------------------------------------------------- */
/* Deny rules win over allow rules; the default applies if neither matches. */
struct kg_net4_key {
    u32 prefixlen;
    u32 addr;       /* network byte order */
};

struct kg_net6_key {
    u32 prefixlen;
    u8 addr[16];
};

/* A rule for /tmp is stored as "/tmp\0" and "/tmp/", so that it does not
 * match /tmpfoo. */
struct kg_path_key {
    u32 prefixlen;
    char path[KG_PATH_LEN];
};

BPF_LPM_TRIE(kg_net4_deny, struct kg_net4_key, u8, 1024);
BPF_LPM_TRIE(kg_net4_allow, struct kg_net4_key, u8, 1024);
BPF_LPM_TRIE(kg_net6_deny, struct kg_net6_key, u8, 1024);
BPF_LPM_TRIE(kg_net6_allow, struct kg_net6_key, u8, 1024);
BPF_LPM_TRIE(kg_path_deny, struct kg_path_key, u8, 1024);
BPF_LPM_TRIE(kg_path_allow, struct kg_path_key, u8, 1024);
BPF_PERCPU_ARRAY(kg_path_scratch, struct kg_path_key, 1);

/* daddr: IPv4 address in network byte order. Returns KG_ACT_*. */
static __always_inline int kg_net4_verdict(u32 daddr)
{
    struct kg_net4_key key = { .prefixlen = 32, .addr = daddr };

    if (!kg_cfg(KG_CFG_POLICY))
        return KG_ACT_ALLOW;
    if (kg_net4_deny.lookup(&key))
        return KG_ACT_BLOCK;
    if (kg_net4_allow.lookup(&key))
        return KG_ACT_ALLOW;
    return kg_cfg(KG_CFG_NET_DENY) ? KG_ACT_BLOCK : KG_ACT_ALLOW;
}

/* daddr: kernel pointer to the 16 address bytes. Returns KG_ACT_*, or -1 if
 * the address cannot be read. */
static __always_inline int kg_net6_verdict(const void *daddr)
{
    struct kg_net6_key key = { .prefixlen = 128 };

    if (!kg_cfg(KG_CFG_POLICY))
        return KG_ACT_ALLOW;
    if (bpf_probe_read_kernel(&key.addr, sizeof(key.addr), daddr) < 0)
        return -1;  /* unreadable address: callers treat < 0 as no verdict */
    if (kg_net6_deny.lookup(&key))
        return KG_ACT_BLOCK;
    if (kg_net6_allow.lookup(&key))
        return KG_ACT_ALLOW;
    return kg_cfg(KG_CFG_NET_DENY) ? KG_ACT_BLOCK : KG_ACT_ALLOW;
}

/* path: kernel pointer (ev->path is fine) to an absolute path with symlinks
 * and ".." already resolved. Returns KG_ACT_*. */
static __always_inline int kg_path_verdict(const char *path)
{
    int zero = 0;
    struct kg_path_key *key;

    if (!kg_cfg(KG_CFG_POLICY))
        return KG_ACT_ALLOW;
    key = kg_path_scratch.lookup(&zero);
    if (!key)
        return KG_ACT_BLOCK;
    __builtin_memset(key, 0, sizeof(*key));
    key->prefixlen = KG_PATH_LEN * 8;
    if (bpf_probe_read_kernel_str(&key->path, sizeof(key->path), path) < 0)
        return KG_ACT_BLOCK;  /* unreadable path: fail closed */
    if (kg_path_deny.lookup(key))
        return KG_ACT_BLOCK;
    if (kg_path_allow.lookup(key))
        return KG_ACT_ALLOW;
    return kg_cfg(KG_CFG_FS_DENY) ? KG_ACT_BLOCK : KG_ACT_ALLOW;
}

/* ---- PID mode: follow the target's descendants ------------------------ */
TRACEPOINT_PROBE(sched, sched_process_fork)
{
    if (kg_cfg(KG_CFG_MODE) != KG_MODE_PID || !kg_cfg(KG_CFG_FOLLOW_FORKS))
        return 0;

    if (!kg_is_target())
        return 0;

    u32 child = args->child_pid;
    u8 one = 1;
    kg_child_pids.update(&child, &one);
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_exit)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32, tid = (u32)id, ns_tgid;

    if (kg_cfg(KG_CFG_MODE) != KG_MODE_PID)
        return 0;

    /* The fork probe also adds threads. Drop those as they exit, but keep the
     * process until its last thread is gone: the main thread can exit first. */
    if (tid != tgid)
        kg_child_pids.delete(&tid);
    if (task->signal->live.counter == 0) {
        kg_child_pids.delete(&tgid);
        ns_tgid = kg_ns_tgid();
        if (ns_tgid)
            kg_target_pids.delete(&ns_tgid);
    }
    return 0;
}

#endif /* KG_COMMON_H */
