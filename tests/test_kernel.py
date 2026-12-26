"""Tests against a real kernel. Skipped unless run as root with bcc:

    sudo python3 -m pytest tests/test_kernel.py
"""

import os
import subprocess
import sys
import textwrap
import time

import pytest

pytest.importorskip("bcc")
if os.geteuid() != 0:
    pytest.skip("needs root", allow_module_level=True)

from kernelguard.cgroup import CGROUP_ROOT, PARENT  # noqa: E402
from kernelguard.daemon import KernelGuardDaemon  # noqa: E402

HOOKS = os.path.join(os.path.dirname(__file__), "kernel", "verdict_hooks.bpf.c")


@pytest.fixture
def kg():
    seen, lost = [], []
    with KernelGuardDaemon(source=HOOKS, on_event=seen.append,
                           on_lost=lost.append, page_cnt=256) as k:
        k.seen, k.lost = seen, lost
        yield k


def describe(kg, kind):
    """What was captured, for assertion messages: makes VM failures readable."""
    evs = [e for e in kg.seen if e.type == kind]
    tail = "\n".join(f"  {e.action} pid={e.pid} comm={e.comm} path={e.path!r}"
                     for e in evs[-25:])
    return (f"\n{len(kg.seen)} events, {len(evs)} {kind}, "
            f"{sum(kg.lost)} lost, {sum(1 for e in evs if not e.path)} with an "
            f"empty path. Last {kind} events:\n{tail}")


def run_py(kg, code, isolation="cgroup"):
    assert kg.run_target([sys.executable, "-c", textwrap.dedent(code)],
                         isolation=isolation) == 0


def execs(kg):
    return [e.path for e in kg.seen if e.type == "EXEC"]


def policy(net=("allow", [], []), fs=("allow", [], [])):
    return {name: {"default": d, "allow": a, "deny": x}
            for name, (d, a, x) in (("network", net), ("filesystem", fs))}


def test_shipped_program_loads_and_traces():
    seen = []
    with KernelGuardDaemon(on_event=seen.append) as k:
        assert k.run_target(["/bin/sh", "-c", "/usr/bin/id >/dev/null; exit 3"]) == 3
    # only EXEC: with LSM hooks the program also logs file opens
    assert [e.path for e in seen if e.type == "EXEC"] == ["/bin/sh", "/usr/bin/id"]


@pytest.mark.parametrize("isolation", ["cgroup", "pid"])
def test_only_the_target_tree_is_logged(kg, isolation):
    noise = subprocess.Popen(["/bin/sh", "-c", "while :; do /bin/true; done"])
    try:
        # id runs as a grandchild, so this also covers following forks
        assert kg.run_target(
            ["/bin/sh", "-c", "sleep 0.5; /bin/sh -c '/usr/bin/id; :' >/dev/null"],
            isolation=isolation) == 0
    finally:
        noise.kill()
        noise.wait()
    paths = execs(kg)
    assert paths[0] == "/bin/sh" and "/usr/bin/id" in paths
    assert not [p for p in paths if p.endswith("/true")]


def test_attach_to_running_pid(kg):
    p = subprocess.Popen(["/bin/sh", "-c", "read x; /usr/bin/id; :"],
                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    kg.watch_pid(p.pid)
    kg.open_events()
    p.communicate(b"go\n")
    for _ in range(5):
        kg.poll()
    assert execs(kg) == ["/usr/bin/id"]
    assert kg.watched_pids() == []  # dropped when it exited


def test_pid_mode_survives_main_thread_exit(kg):
    run_py(kg, """
        import ctypes, os, threading, time
        def late():
            time.sleep(0.3)
            if os.fork() == 0:
                os.execv("/usr/bin/id", ["id"])
            os.wait()
            os._exit(0)
        threading.Thread(target=late).start()
        ctypes.CDLL(None).syscall(60, 0)  # x86-64 exit(): this thread only
        """, isolation="pid")
    assert "/usr/bin/id" in execs(kg)


def test_pid_mode_leaves_no_stale_pids(kg):
    run_py(kg, """
        import subprocess, threading
        ts = [threading.Thread(target=subprocess.run, args=(["/bin/true"],))
              for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        """, isolation="pid")
    time.sleep(0.2)
    assert len(kg.bpf["kg_child_pids"]) == 0


CONNECT = """
import socket
for fam, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "127.0.0.2"),
                  (socket.AF_INET, "127.1.0.1"), (socket.AF_INET6, "::1")):
    s = socket.socket(fam)
    s.settimeout(1)
    try:
        s.connect((host, 9))
    except OSError:
        pass
"""


def connects(kg):
    return {e.daddr: e.action for e in kg.seen if e.type == "CONNECT"}


def test_network_policy(kg):
    kg.load_policy(policy(net=("deny", ["127.0.0.0/16"], ["127.0.0.2"])))
    run_py(kg, CONNECT)
    assert connects(kg) == {"127.0.0.1": "ALLOW", "127.0.0.2": "BLOCK",
                            "127.1.0.1": "BLOCK", "0.0.0.0": "BLOCK"}


def test_ipv6_policy(kg):
    kg.load_policy(policy(net=("deny", ["::/64"], [])))
    run_py(kg, CONNECT)
    assert connects(kg)["0.0.0.0"] == "ALLOW"  # IPv6 events carry no address yet
    assert connects(kg)["127.0.0.1"] == "BLOCK"


def test_path_policy(kg, tmp_path):
    tmp_path = tmp_path.resolve()  # the hook reports resolved paths
    ok, secret = tmp_path / "ok", tmp_path / "ok" / "secret"
    # only successful opens are logged, so every path has to exist
    secret.mkdir(parents=True)
    for f in (ok / "f", tmp_path / "okay", secret / "f", ok / "secret2"):
        f.write_text("")
    kg.load_policy(policy(fs=("deny", [str(ok)], [str(secret)])))
    paths = {str(ok): "ALLOW", f"{ok}/f": "ALLOW", f"{ok}ay": "BLOCK",
             str(secret): "BLOCK", f"{secret}/f": "BLOCK", f"{secret}2": "ALLOW",
             str(tmp_path): "BLOCK"}
    run_py(kg, f"""
        for p in {list(paths)!r}:
            try: open(p)
            except OSError: pass
        """)
    got = {e.path: e.action for e in kg.seen if e.path in paths}
    assert got == paths, describe(kg, "WRITE")


def test_root_path_rule(kg):
    kg.load_policy(policy(fs=("deny", ["/"], [])))
    run_py(kg, "open('/etc/hostname')")
    assert {e.action for e in kg.seen
            if e.type == "WRITE" and (e.path or "").startswith("/")} == {"ALLOW"}, \
        describe(kg, "WRITE")


def test_reload_and_unload(kg):
    kg.load_policy(policy(net=("allow", [], ["127.0.0.1", "127.0.0.2"])))
    kg.load_policy(policy(net=("allow", [], ["127.0.0.2"])))
    run_py(kg, CONNECT, isolation="pid")
    assert connects(kg)["127.0.0.1"] == "ALLOW"
    assert connects(kg)["127.0.0.2"] == "BLOCK"
    kg.unload_policy()
    run_py(kg, CONNECT, isolation="pid")
    assert set(connects(kg).values()) == {"ALLOW"}


@pytest.mark.parametrize("sig", ["TERM", "INT"])
def test_signal_cleans_up(sig):
    """The daemon removes its probes, cgroup and target when told to stop."""
    d = subprocess.Popen(
        [sys.executable, "-m", "kernelguard.daemon", "--", "sleep", "987"],
        stdout=subprocess.PIPE, text=True)
    assert "sleep" in d.stdout.readline()
    progs = subprocess.run(["pgrep", "-f", "^sleep 987"], capture_output=True)
    assert progs.stdout
    d.send_signal(getattr(__import__("signal"), f"SIG{sig}"))
    d.wait(timeout=10)
    assert subprocess.run(["pgrep", "-f", "^sleep 987"]).returncode == 1
    assert not os.path.exists(os.path.join(CGROUP_ROOT, PARENT))
