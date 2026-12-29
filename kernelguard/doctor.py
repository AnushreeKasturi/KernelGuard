"""Environment checks: can KernelGuard monitor and block on this machine?

    sudo python3 -m kernelguard.daemon --check

Each check returns a Check(name, status, detail). Status is "ok", "fail"
(monitoring cannot work) or "warn" (monitoring works, but something is
missing, usually blocking). Paths are parameters so the checks can be tested
against fake files.
"""

import glob
import os
from collections import namedtuple

from .cgroup import CGROUP_ROOT, is_cgroup_v2

Check = namedtuple("Check", "name status detail")

OK, WARN, FAIL = "ok", "warn", "fail"


def check_root():
    if not hasattr(os, "geteuid"):
        return Check("root", FAIL, "not a Linux system")
    if os.geteuid() != 0:
        return Check("root", FAIL, "run with sudo: loading eBPF needs root")
    return Check("root", OK, "running as root")


def check_bcc():
    try:
        import bcc
    except ImportError:
        return Check("bcc", FAIL,
                     "python3 cannot import bcc (apt install python3-bpfcc)")
    version = getattr(bcc, "__version__", "unknown version")
    return Check("bcc", OK, f"bcc {version}")


def check_cgroup(root=CGROUP_ROOT):
    if is_cgroup_v2(root):
        return Check("cgroup v2", OK, f"mounted at {root}")
    return Check("cgroup v2", WARN,
                 f"no cgroup v2 at {root}; use --isolation pid")


def check_kernel_headers(release=None, modules="/lib/modules",
                         kheaders="/sys/kernel/kheaders.tar.xz", tmp="/tmp"):
    """bcc compiles against kernel headers: the headers package, or the
    kheaders module (CONFIG_IKHEADERS, what WSL2 has). bcc loads kheaders by
    itself and unpacks it to /tmp/kheaders-<release>, so the module being
    installed is enough."""
    release = release or os.uname().release
    build = os.path.join(modules, release, "build")
    if os.path.isdir(build):
        return Check("kernel headers", OK, build)
    if os.path.exists(kheaders):
        return Check("kernel headers", OK, f"{kheaders} (kheaders loaded)")
    cached = os.path.join(tmp, f"kheaders-{release}")
    if os.path.isdir(cached):
        return Check("kernel headers", OK, f"{cached} (unpacked by bcc)")
    found = glob.glob(os.path.join(modules, release, "kernel", "kernel",
                                   "kheaders.ko*"))
    if found:
        return Check("kernel headers", OK,
                     f"{found[0]} (bcc loads it when needed)")
    return Check("kernel headers", FAIL,
                 f"none for {release}: apt install linux-headers-{release}, "
                 "or a kernel with CONFIG_IKHEADERS")


def check_btf(path="/sys/kernel/btf/vmlinux"):
    if os.path.exists(path):
        return Check("BTF", OK, path)
    return Check("BTF", WARN,
                 f"{path} missing: fentry/LSM programs cannot load, so no "
                 "blocking")


def check_bpf_lsm(**probe):
    from .daemon import bpf_lsm_active
    active = bpf_lsm_active(**probe)
    if active:
        return Check("BPF LSM", OK, "bpf is an active LSM: blocking works")
    if active is False:
        return Check("BPF LSM", WARN,
                     "bpf is not in the active LSM list: policies are "
                     "audit-only; boot with lsm=...,bpf to enable blocking")
    return Check("BPF LSM", WARN,
                 "cannot tell whether bpf is an active LSM")


def run_checks():
    return [check_root(), check_bcc(), check_kernel_headers(), check_cgroup(),
            check_btf(), check_bpf_lsm()]


def report(checks, out=print):
    """Print the checks; return the exit code: 1 if any check failed."""
    marks = {OK: "[ OK ]", WARN: "[WARN]", FAIL: "[FAIL]"}
    for c in checks:
        out(f"{marks[c.status]} {c.name:<15} {c.detail}")
    failed = [c for c in checks if c.status == FAIL]
    warned = [c for c in checks if c.status == WARN]
    if failed:
        out("KernelGuard cannot run here: fix the [FAIL] lines above.")
    elif warned:
        out("KernelGuard can monitor here; see [WARN] for what is limited.")
    else:
        out("KernelGuard can monitor and block here.")
    return 1 if failed else 0
