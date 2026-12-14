"""Minimal cgroup v2 management for isolating a traced target.

Every target runs in its own leaf cgroup under /sys/fs/cgroup/kernelguard/.
The kernel filter compares bpf_get_current_cgroup_id() against the leaf's id,
which on cgroup v2 is the inode number of the cgroup directory. Children
inherit the cgroup, so the whole process tree is traced with no fork tracking.
"""

import errno
import os
import signal
import time

CGROUP_ROOT = "/sys/fs/cgroup"
PARENT = "kernelguard"


class CgroupError(RuntimeError):
    pass


def is_cgroup_v2(root=CGROUP_ROOT):
    return os.path.exists(os.path.join(root, "cgroup.controllers"))


class Cgroup:
    def __init__(self, name, root=CGROUP_ROOT, parent=PARENT):
        if not name or "/" in name or name in (".", ".."):
            raise ValueError(f"bad cgroup name: {name!r}")
        self.root = root
        self.parent_path = os.path.join(root, parent)
        self.path = os.path.join(self.parent_path, name)
        self.created = False

    # -- lifecycle --------------------------------------------------------
    def create(self):
        if not is_cgroup_v2(self.root):
            raise CgroupError(
                f"{self.root} is not a cgroup v2 mount; "
                "cgroup isolation needs the unified hierarchy")
        try:
            os.makedirs(self.parent_path, exist_ok=True)
            os.mkdir(self.path)
        except FileExistsError:
            raise CgroupError(f"cgroup already exists: {self.path}")
        except PermissionError as e:
            raise CgroupError(f"cannot create {self.path}: {e} (run as root)")
        self.created = True
        return self

    def destroy(self, timeout=2.0):
        """Kill anything left in the cgroup, then remove it (and the parent
        directory if no other KernelGuard cgroup is using it)."""
        if not self.created:
            return
        self.kill()
        deadline = time.monotonic() + timeout
        while True:
            try:
                os.rmdir(self.path)
                break
            except FileNotFoundError:
                break
            except OSError as e:
                if e.errno != errno.EBUSY or time.monotonic() > deadline:
                    raise CgroupError(f"cannot remove {self.path}: {e}")
                time.sleep(0.05)
        self.created = False
        try:
            os.rmdir(self.parent_path)
        except OSError:
            pass  # other cgroups still live there, or it is gone already

    def __enter__(self):
        return self.create()

    def __exit__(self, *exc):
        self.destroy()

    # -- membership -------------------------------------------------------
    @property
    def id(self):
        """cgroup v2 id, as returned by bpf_get_current_cgroup_id()."""
        return os.stat(self.path).st_ino

    def add_pid(self, pid):
        with open(os.path.join(self.path, "cgroup.procs"), "w") as f:
            f.write(str(pid))

    def pids(self):
        try:
            with open(os.path.join(self.path, "cgroup.procs")) as f:
                return [int(line) for line in f if line.strip()]
        except FileNotFoundError:
            return []

    def kill(self):
        """Kill every process in the cgroup. Uses cgroup.kill (Linux 5.14+)
        and falls back to signalling each pid."""
        kill_file = os.path.join(self.path, "cgroup.kill")
        if os.path.exists(kill_file):
            try:
                with open(kill_file, "w") as f:
                    f.write("1")
                return
            except OSError:
                pass
        for pid in self.pids():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
