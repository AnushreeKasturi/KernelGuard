import os

import pytest

from kernelguard.cgroup import Cgroup, CgroupError


@pytest.fixture
def root(tmp_path):
    (tmp_path / "cgroup.controllers").write_text("cpu memory pids\n")
    return str(tmp_path)


def test_create_add_and_destroy(root):
    cg = Cgroup("t1", root=root).create()
    assert os.path.isdir(cg.path)
    assert cg.id == os.stat(cg.path).st_ino
    cg.add_pid(1234)
    assert cg.pids() == [1234]
    os.remove(os.path.join(cg.path, "cgroup.procs"))  # a real cgroup has no files to rmdir
    cg.destroy()
    assert not os.path.exists(cg.path)
    assert not os.path.exists(os.path.join(root, "kernelguard"))


def test_destroy_keeps_shared_parent(root):
    a = Cgroup("a", root=root).create()
    b = Cgroup("b", root=root).create()
    a.destroy()
    assert os.path.isdir(b.path)
    b.destroy()


def test_refuses_cgroup_v1(tmp_path):
    with pytest.raises(CgroupError, match="cgroup v2"):
        Cgroup("x", root=str(tmp_path)).create()


def test_refuses_existing(root):
    Cgroup("dup", root=root).create()
    with pytest.raises(CgroupError, match="already exists"):
        Cgroup("dup", root=root).create()


@pytest.mark.parametrize("name", ["", "a/b", "..", "."])
def test_rejects_bad_names(name):
    with pytest.raises(ValueError):
        Cgroup(name)


def test_destroy_without_create_is_noop(root):
    Cgroup("never", root=root).destroy()
