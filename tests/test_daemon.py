import os
import sys

import pytest

from kernelguard import daemon as d
from kernelguard import events
from kernelguard.cgroup import Cgroup
from kernelguard.events import RawEvent
from tests.fakebpf import FakeBPF

posix_only = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork()")


@pytest.fixture
def cgroot(tmp_path, monkeypatch):
    """A fake cgroup v2 root. Membership is kept in memory so cleanup never
    signals a real (possibly reused) pid number from a plain file."""
    (tmp_path / "cgroup.controllers").write_text("")
    members = {}
    monkeypatch.setattr(Cgroup, "add_pid",
                        lambda self, pid: members.setdefault(self.path, []).append(pid))
    monkeypatch.setattr(Cgroup, "pids", lambda self: members.get(self.path, []))
    monkeypatch.setattr(Cgroup, "kill", lambda self: None)
    return str(tmp_path)


@pytest.fixture
def kg(cgroot):
    seen = []
    k = d.KernelGuardDaemon(on_event=seen.append, bpf_factory=FakeBPF,
                            cgroup_root=cgroot)
    k.seen = seen
    k.load()
    yield k
    k.cleanup()


def cfg(kg, key):
    return kg.bpf["kg_config"][key]


def test_load_sets_defaults(kg):
    assert "sys_enter_execve" in kg.bpf.text
    assert "struct kg_event {" in kg.bpf.text  # kg_common.h pasted in
    assert '#include "kg_common.h"' not in kg.bpf.text
    assert f"-I{d.BPF_DIR}" in kg.bpf.cflags
    assert cfg(kg, d.CFG_SELF) == os.getpid()
    assert cfg(kg, d.CFG_MODE) == d.MODE_ALL
    assert cfg(kg, d.CFG_FOLLOW_FORKS) == 1


def test_missing_source(tmp_path):
    k = d.KernelGuardDaemon(source=str(tmp_path / "nope.c"), bpf_factory=FakeBPF)
    with pytest.raises(d.DaemonError, match="not found"):
        k.load()


def test_compile_error_is_wrapped():
    def broken(**kw):
        raise Exception("error: use of undeclared identifier")
    with pytest.raises(d.DaemonError, match="failed to load"):
        d.KernelGuardDaemon(bpf_factory=broken).load()


def test_watch_pid_switches_mode(kg):
    kg.watch_pid(4321)
    kg.watch_pid(4322)
    assert cfg(kg, d.CFG_MODE) == d.MODE_PID
    assert kg.watched_pids() == [4321, 4322]
    kg.unwatch_pid(4321)
    kg.unwatch_pid(9999)  # not watched: no error
    assert kg.watched_pids() == [4322]


def test_watch_pid_rejects_bad_pid(kg):
    with pytest.raises(ValueError):
        kg.watch_pid(0)


def test_watch_cgroup(kg):
    cg = kg.new_cgroup("x")
    kg.watch_cgroup(cg)
    assert cfg(kg, d.CFG_MODE) == d.MODE_CGROUP
    assert cfg(kg, d.CFG_CGROUP) == cg.id


def test_events_reach_callback(kg):
    kg.bpf.pending.append(bytes(RawEvent(type=events.EV_EXEC, pid=5, path=b"/bin/sh")))
    kg.poll()
    assert [(e.type, e.pid, e.path) for e in kg.seen] == [("EXEC", 5, "/bin/sh")]


def test_bad_callback_does_not_kill_daemon(cgroot):
    def boom(ev):
        raise RuntimeError("callback bug")
    k = d.KernelGuardDaemon(on_event=boom, bpf_factory=FakeBPF).load()
    k.bpf.pending.append(bytes(RawEvent(type=events.EV_EXEC)))
    k.poll()  # must not raise
    k.cleanup()


def test_cleanup_detaches_once_and_is_idempotent(kg):
    bpf = kg.bpf
    kg.new_cgroup("c")
    path = kg.cgroup.path
    kg.cleanup()
    kg.cleanup()
    assert bpf.cleaned == 1
    assert kg.bpf is None and kg.cgroup is None
    assert not os.path.exists(path)


def test_context_manager_cleans_up_on_error(cgroot):
    k = d.KernelGuardDaemon(bpf_factory=FakeBPF, cgroup_root=cgroot)
    with pytest.raises(RuntimeError):
        with k:
            bpf = k.bpf
            raise RuntimeError("boom")
    assert bpf.cleaned == 1


def test_policy_load_replace_unload(kg):
    def pol(deny):
        return {"network": {"default": "deny", "allow": [], "deny": deny},
                "filesystem": {"default": "allow", "allow": [], "deny": []}}
    table = kg.bpf["kg_net4_deny"]
    kg.load_policy(pol(["10.0.0.1", "10.0.0.2"]))
    assert len(table) == 2
    assert cfg(kg, d.CFG_POLICY) == cfg(kg, d.CFG_NET_DENY) == 1
    assert cfg(kg, d.CFG_FS_DENY) == 0
    kg.load_policy(pol(["10.0.0.2"]))
    assert len(table) == 1
    kg.unload_policy()
    assert len(table) == 0 and cfg(kg, d.CFG_POLICY) == 0


@posix_only
@pytest.mark.parametrize("isolation", ["pid", "cgroup"])
def test_run_target_registers_before_exec(kg, isolation, tmp_path):
    marker = tmp_path / "ran"
    code = kg.run_target([sys.executable, "-c",
                          f"open({str(marker)!r}, 'w').write('ok'); raise SystemExit(3)"],
                         isolation=isolation)
    assert code == 3
    assert marker.read_text() == "ok"
    if isolation == "pid":
        assert cfg(kg, d.CFG_MODE) == d.MODE_PID
    else:
        assert cfg(kg, d.CFG_MODE) == d.MODE_CGROUP
        assert cfg(kg, d.CFG_CGROUP) == kg.cgroup.id


@posix_only
def test_run_target_missing_binary(kg):
    assert kg.run_target(["/nonexistent/binary"], isolation="pid") == 127


@posix_only
def test_stop_kills_target(kg):
    pid = kg.spawn(["sleep", "30"], isolation="pid")
    kg.stop()
    code = kg.wait_target(pid)
    assert code == -9


def test_cli_requires_one_target():
    with pytest.raises(SystemExit):
        d._parse_args([])
    with pytest.raises(SystemExit):
        d._parse_args(["--all", "--pid", "1"])
    args = d._parse_args(["--isolation", "pid", "--", "python3", "x.py"])
    assert args.command == ["python3", "x.py"] and args.isolation == "pid"


# -- is blocking actually enforced? --------------------------------------
ALLOW_ALL = {"network": {"default": "allow", "allow": [], "deny": []},
             "filesystem": {"default": "allow", "allow": [], "deny": []}}


@pytest.mark.parametrize("content, expected", [
    ("lockdown,capability,landlock,yama,apparmor,bpf\n", True),
    ("capability,landlock,yama,safesetid,selinux\n", False),  # stock WSL2
    ("capability,bpfilter\n", False),  # whole names only
])
def test_bpf_lsm_active(tmp_path, content, expected):
    lsm = tmp_path / "lsm"
    lsm.write_text(content)
    assert d.bpf_lsm_active(str(lsm)) is expected


def test_bpf_lsm_active_unknown(tmp_path):
    missing = str(tmp_path / "missing")
    assert d.bpf_lsm_active(missing, cmdline=missing, configs=[missing]) is None


def test_bpf_lsm_falls_back_to_boot_config(tmp_path):
    """securityfs is not mounted in WSL: use lsm= or CONFIG_LSM instead."""
    missing = str(tmp_path / "missing")
    cmd, cfg = tmp_path / "cmdline", tmp_path / "config"
    cfg.write_text('CONFIG_BPF_LSM=y\nCONFIG_LSM="landlock,lockdown,yama,selinux"\n')
    cmd.write_text("initrd=\\initrd.img panic=-1\n")
    assert d.bpf_lsm_active(missing, cmdline=str(cmd), configs=[str(cfg)]) is False
    cmd.write_text("panic=-1 lsm=landlock,yama,bpf\n")  # lsm= overrides CONFIG_LSM
    assert d.bpf_lsm_active(missing, cmdline=str(cmd), configs=[str(cfg)]) is True


def test_bpf_lsm_reads_gzipped_config(tmp_path):
    import gzip
    missing = str(tmp_path / "missing")
    gz = tmp_path / "config.gz"
    with gzip.open(gz, "wt") as f:
        f.write('CONFIG_LSM="lockdown,yama,bpf"\n')
    assert d.bpf_lsm_active(missing, cmdline=missing, configs=[str(gz)]) is True


def lsm_file(tmp_path, content):
    lsm = tmp_path / "lsm"
    lsm.write_text(content)
    return str(lsm)


def test_detects_lsm_hooks_in_source(tmp_path, cgroot):
    src = tmp_path / "prog.bpf.c"
    src.write_text('#include "kg_common.h"\nLSM_PROBE(file_open, struct file *f) { return 0; }\n')
    k = d.KernelGuardDaemon(source=str(src), bpf_factory=FakeBPF, cgroup_root=cgroot)
    k.load()
    assert k.has_lsm_hooks
    k.cleanup()


def test_enforcing_needs_hooks_and_bpf_lsm(kg, tmp_path):
    on = lsm_file(tmp_path, "capability,bpf")
    kg.has_lsm_hooks = False
    assert not kg._check_enforcement(on)
    assert "no LSM hooks" in kg.enforcement_problem

    kg.has_lsm_hooks = True
    assert kg._check_enforcement(on) and kg.enforcement_problem is None

    assert not kg._check_enforcement(lsm_file(tmp_path, "capability,selinux"))
    assert "lsm=...,bpf" in kg.enforcement_problem

    missing = str(tmp_path / "missing")
    assert not kg._check_enforcement(missing, cmdline=missing, configs=[missing])
    assert "cannot tell" in kg.enforcement_problem


def test_audit_only_policy_warns(kg, tmp_path, caplog):
    kg.has_lsm_hooks = True
    kg._check_enforcement(lsm_file(tmp_path, "capability,selinux"))
    with caplog.at_level("WARNING", logger="kernelguard.daemon"):
        kg.load_policy(ALLOW_ALL)
    assert "AUDIT-ONLY" in caplog.text


def test_enforced_policy_does_not_warn(kg, tmp_path, caplog):
    kg.has_lsm_hooks = True
    kg._check_enforcement(lsm_file(tmp_path, "capability,bpf"))
    with caplog.at_level("WARNING", logger="kernelguard.daemon"):
        kg.load_policy(ALLOW_ALL)
    assert "AUDIT-ONLY" not in caplog.text
