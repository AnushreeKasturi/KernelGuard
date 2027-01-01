"""KernelGuard controller daemon.

Loads the eBPF programs with bcc, tells the kernel which processes to watch
(everything, a PID tree, or a cgroup), streams intercept events to a callback
and detaches every probe on exit.

Library use (this is what the kernelguard CLI builds on):

    with KernelGuardDaemon(on_event=print) as kg:
        code = kg.run_target(["python3", "untrusted.py"], isolation="cgroup")

Standalone use, for testing the controller on its own:

    sudo python3 -m kernelguard.daemon -- python3 untrusted.py
    sudo python3 -m kernelguard.daemon --pid 1234
    sudo python3 -m kernelguard.daemon --all --json
    sudo python3 -m kernelguard.daemon --check
    sudo python3 -m kernelguard.daemon --log-file run.jsonl -- ./script.sh

At exit the CLI prints a summary (events per type, what was blocked, lost
events) to stderr; --no-summary turns it off.
"""

import argparse
import ctypes as ct
import logging
import os
import signal
import sys
import time
import uuid

from .cgroup import Cgroup, CgroupError
from .eventlog import EventLog, EventLogError
from .events import Event
from .policy_maps import RULE_MAPS, compile_policy, make_key
from .summary import RunSummary

log = logging.getLogger("kernelguard.daemon")

BPF_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bpf")
COMMON_HEADER = os.path.join(BPF_DIR, "kg_common.h")
DEFAULT_SOURCE = os.path.join(BPF_DIR, "kernelguard.bpf.c")

# Keep in sync with kg_common.h
MODE_ALL, MODE_PID, MODE_CGROUP = 0, 1, 2
CFG_MODE, CFG_CGROUP, CFG_SELF, CFG_FOLLOW_FORKS = 0, 1, 2, 3
CFG_PIDNS_DEV, CFG_PIDNS_INO = 4, 5
CFG_POLICY, CFG_NET_DENY, CFG_FS_DENY = 6, 7, 8
MODES = {"all": MODE_ALL, "pid": MODE_PID, "cgroup": MODE_CGROUP}

LSM_LIST = "/sys/kernel/security/lsm"
DRAIN_POLLS = 3  # perf-buffer polls after the target exits, to catch stragglers


class DaemonError(RuntimeError):
    pass


def _load_bcc():
    try:
        from bcc import BPF
    except ImportError as e:
        raise DaemonError(
            "bcc is not installed (apt install python3-bpfcc, "
            "or see docs/controller.md)") from e
    return BPF


def _read_source(path):
    """Return the eBPF source with kg_common.h pasted in. bcc only expands
    TRACEPOINT_PROBE and map calls in the main file, not in headers."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    with open(COMMON_HEADER, encoding="utf-8") as f:
        return text.replace('#include "kg_common.h"', f.read(), 1)


def _pid_namespace():
    """(device, inode) of our PID namespace, with the device number encoded
    the way the kernel does."""
    st = os.stat("/proc/self/ns/pid")
    return os.major(st.st_dev) << 20 | os.minor(st.st_dev), st.st_ino


def _configured_lsms(cmdline="/proc/cmdline", configs=None):
    """The LSM list the kernel booted with, for when securityfs is not mounted:
    lsm= on the command line wins, else CONFIG_LSM from the kernel config."""
    try:
        with open(cmdline) as f:
            for arg in f.read().split():
                if arg.startswith("lsm="):
                    return arg[4:].split(",")
    except OSError:
        pass
    if configs is None:
        configs = [f"/boot/config-{os.uname().release}", "/proc/config.gz"]
    for path in configs:
        try:
            if path.endswith(".gz"):
                import gzip
                f = gzip.open(path, "rt")
            else:
                f = open(path)
            with f:
                for line in f:
                    if line.startswith("CONFIG_LSM="):
                        return line.split("=", 1)[1].strip().strip('"').split(",")
        except OSError:
            continue
    return None


def bpf_lsm_active(lsm_list=LSM_LIST, cmdline="/proc/cmdline", configs=None):
    """True if the kernel runs BPF LSM programs, False if it does not, None if
    that cannot be found out."""
    try:
        with open(lsm_list) as f:
            return "bpf" in f.read().strip().split(",")
    except OSError:
        pass  # securityfs is often not mounted, e.g. in WSL
    lsms = _configured_lsms(cmdline, configs)
    return None if lsms is None else "bpf" in lsms


class KernelGuardDaemon:
    def __init__(self, source=DEFAULT_SOURCE, on_event=None, on_lost=None,
                 follow_forks=True, cflags=None, bpf_factory=None,
                 cgroup_root=None, page_cnt=64):
        self.source = source
        self.on_event = on_event or (lambda ev: print(ev, flush=True))
        self.on_lost = on_lost or (lambda n: log.warning("lost %d events", n))
        self.follow_forks = follow_forks
        self.cflags = list(cflags or [])
        self._bpf_factory = bpf_factory
        self._cgroup_root = cgroup_root
        self.page_cnt = page_cnt

        self.bpf = None
        self.cgroup = None
        self.mode = None
        self._target_pid = None
        self._rules = {name: set() for name in RULE_MAPS}
        self._stop = False
        self._events_open = False
        self._old_handlers = {}
        self.has_lsm_hooks = False
        self.enforcing = False
        self.enforcement_problem = None
        self.summary = RunSummary()

    # -- loading ----------------------------------------------------------
    def load(self):
        if self.bpf is not None:
            return self
        factory = self._bpf_factory or _load_bcc()
        if not os.path.exists(self.source):
            raise DaemonError(f"eBPF source not found: {self.source}")
        log.info("compiling and attaching %s", self.source)
        text = _read_source(self.source)
        self.has_lsm_hooks = "LSM_PROBE(" in text
        try:
            self.bpf = factory(text=text, cflags=[f"-I{BPF_DIR}", *self.cflags])
        except Exception as e:
            raise DaemonError(f"failed to load eBPF program: {e}") from e
        dev, ino = _pid_namespace()
        self._set_cfg(CFG_PIDNS_DEV, dev)
        self._set_cfg(CFG_PIDNS_INO, ino)
        self._set_cfg(CFG_SELF, os.getpid())
        self._set_cfg(CFG_FOLLOW_FORKS, 1 if self.follow_forks else 0)
        self.set_mode("all")
        self._check_enforcement()
        self.summary = RunSummary()  # time the run, not the compile
        return self

    def _check_enforcement(self, lsm_list=None, **probe):
        """Work out whether BLOCK verdicts actually stop anything.

        BPF LSM programs load and attach fine on a kernel that was built with
        CONFIG_BPF_LSM but not booted with "bpf" in its lsm= list (stock WSL2
        is one): they simply never run. Without this check, a policy looks
        enforced while only being audited."""
        active = bpf_lsm_active(lsm_list or LSM_LIST, **probe)
        if not self.has_lsm_hooks:
            problem = "the loaded eBPF program has no LSM hooks"
        elif active is False:
            problem = ("the kernel does not run BPF LSM programs (\"bpf\" is "
                       "not in its active LSM list); boot with lsm=...,bpf "
                       "to enable blocking")
        elif active is None:
            problem = ("cannot tell whether the kernel runs BPF LSM programs; "
                       "blocking may not work")
        else:
            problem = None
        self.enforcing = self.has_lsm_hooks and active is True
        self.enforcement_problem = problem
        return self.enforcing

    def _table(self, name):
        if self.bpf is None:
            raise DaemonError("eBPF program not loaded; call load() first")
        return self.bpf[name]

    def _set_cfg(self, key, value):
        self._table("kg_config")[ct.c_int(key)] = ct.c_uint64(value)

    # -- target selection -------------------------------------------------
    def set_mode(self, mode):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {list(MODES)}")
        self._set_cfg(CFG_MODE, MODES[mode])
        self.mode = mode

    def watch_pid(self, pid):
        """Trace this PID (and, with follow_forks, everything it spawns)."""
        if pid <= 0:
            raise ValueError(f"bad pid: {pid}")
        self._table("kg_target_pids")[ct.c_uint32(pid)] = ct.c_uint8(1)
        if self.mode != "pid":
            self.set_mode("pid")

    def unwatch_pid(self, pid):
        try:
            del self._table("kg_target_pids")[ct.c_uint32(pid)]
        except KeyError:
            pass

    def watched_pids(self):
        """PIDs passed to watch_pid() that are still running."""
        return sorted(k.value for k in self._table("kg_target_pids").keys())

    def watch_cgroup(self, cgroup):
        """Trace every task in this cgroup (a Cgroup or a raw cgroup id)."""
        cg_id = cgroup.id if isinstance(cgroup, Cgroup) else int(cgroup)
        self._set_cfg(CFG_CGROUP, cg_id)
        self.set_mode("cgroup")

    def new_cgroup(self, name=None):
        if self.cgroup is not None:
            raise DaemonError("this daemon already manages a cgroup")
        name = name or f"run-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        kw = {"root": self._cgroup_root} if self._cgroup_root else {}
        self.cgroup = Cgroup(name, **kw).create()
        log.info("created cgroup %s (id %d)", self.cgroup.path, self.cgroup.id)
        return self.cgroup

    # -- policy -----------------------------------------------------------
    def load_policy(self, policy):
        """Load a SecurityPolicy (or its dict) into the kernel, replacing any
        policy already there. Load it before starting the target."""
        rules, net_deny, fs_deny = compile_policy(policy)
        try:
            # Rules first, so that a default of deny never applies without its
            # exceptions. Old rules go last, so a reload never drops a deny
            # rule that both policies have.
            for name, wanted in rules.items():
                for rule in wanted - self._rules[name]:
                    self._table(name)[make_key(name, rule)] = ct.c_uint8(1)
                    self._rules[name].add(rule)
            self._set_cfg(CFG_NET_DENY, int(net_deny))
            self._set_cfg(CFG_FS_DENY, int(fs_deny))
            self._set_cfg(CFG_POLICY, 1)
            self._drop_rules(keep=rules)
        except DaemonError:
            raise
        except Exception as e:
            raise DaemonError(f"failed to load policy: {e}") from e
        log.info("policy loaded: %d kernel rules",
                 sum(len(r) for r in rules.values()))
        if not self.enforcing:
            log.warning("policy is AUDIT-ONLY, BLOCK verdicts are logged but "
                        "not enforced: %s", self.enforcement_problem)

    def unload_policy(self):
        """Go back to logging only."""
        self._set_cfg(CFG_POLICY, 0)
        self._drop_rules(keep={})

    def _drop_rules(self, keep):
        for name, loaded in self._rules.items():
            for rule in loaded - keep.get(name, set()):
                del self._table(name)[make_key(name, rule)]
                loaded.discard(rule)

    # -- events -----------------------------------------------------------
    def _handle(self, cpu, data, size):
        try:
            ev = Event.from_buffer(data)
        except Exception:
            log.exception("could not decode event")
            return
        self.summary.add(ev)
        try:
            self.on_event(ev)
        except Exception:
            log.exception("event callback failed")

    def _lost(self, n):
        self.summary.add_lost(n)
        self.on_lost(n)

    def open_events(self):
        if not self._events_open:
            self._table("kg_events").open_perf_buffer(
                self._handle, page_cnt=self.page_cnt, lost_cb=self._lost)
            self._events_open = True

    def poll(self, timeout_ms=100):
        self.open_events()
        self.bpf.perf_buffer_poll(timeout=timeout_ms)

    def stop(self):
        self._stop = True

    def run_forever(self):
        """Stream events until stop() or a signal."""
        self._stop = False
        while not self._stop:
            self.poll()

    def follow_pid(self, pid):
        """Stream events for a process we did not start, until it exits."""
        self._stop = False
        while not self._stop:
            self.poll()
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            except PermissionError:
                pass  # exists, owned by someone else
        for _ in range(DRAIN_POLLS):
            self.bpf.perf_buffer_poll(timeout=50)

    # -- running a target -------------------------------------------------
    def spawn(self, argv, isolation="cgroup", env=None):
        """Fork argv, register the child with the kernel filter, then let it
        exec. The child is held on a pipe until it is registered, so even its
        very first execve is traced."""
        if isolation not in ("cgroup", "pid"):
            raise ValueError("isolation must be 'cgroup' or 'pid'")
        if not argv:
            raise ValueError("empty command")
        if isolation == "cgroup":
            self.new_cgroup()

        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:  # child
            try:
                os.close(w)
                if os.read(r, 1) != b"1":
                    os._exit(126)  # parent bailed out
                os.close(r)
                for sig in (signal.SIGINT, signal.SIGTERM):
                    signal.signal(sig, signal.SIG_DFL)
                if env is None:
                    os.execvp(argv[0], argv)
                os.execvpe(argv[0], argv, env)
            except BaseException as e:  # noqa: BLE001 - must never return
                try:
                    os.write(2, f"kernelguard: cannot run {argv[0]}: {e}\n".encode())
                finally:
                    os._exit(127)

        os.close(r)
        try:
            if isolation == "cgroup":
                self.cgroup.add_pid(pid)
                self.watch_cgroup(self.cgroup)
            else:
                self.watch_pid(pid)
            self.open_events()
        except BaseException:
            os.close(w)  # child reads EOF and exits 126
            os.waitpid(pid, 0)
            raise
        os.write(w, b"1")
        os.close(w)
        self._target_pid = pid
        log.info("started pid %d under %s isolation: %s",
                 pid, isolation, " ".join(argv))
        return pid

    def wait_target(self, pid=None):
        """Poll events until the target exits; return its exit code."""
        pid = pid or self._target_pid
        status = None
        while status is None and not self._stop:
            self.poll(100)
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:
                status = st
        if status is None:  # stopped by signal: take the target down with us
            self._kill_target(pid)
            _, status = os.waitpid(pid, 0)
        for _ in range(DRAIN_POLLS):
            self.bpf.perf_buffer_poll(timeout=50)
        self._target_pid = None
        return os.waitstatus_to_exitcode(status)

    def run_target(self, argv, isolation="cgroup", env=None):
        self.spawn(argv, isolation=isolation, env=env)
        return self.wait_target()

    def _kill_target(self, pid):
        if self.cgroup is not None:
            self.cgroup.kill()
            return
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    # -- lifecycle --------------------------------------------------------
    def install_signal_handlers(self):
        def handler(signum, frame):
            log.info("received %s, shutting down", signal.Signals(signum).name)
            self.stop()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            self._old_handlers[sig] = signal.signal(sig, handler)

    def restore_signal_handlers(self):
        for sig, old in self._old_handlers.items():
            signal.signal(sig, old)
        self._old_handlers.clear()

    def cleanup(self):
        """Detach every probe and remove our cgroup. Safe to call twice."""
        if self._target_pid is not None:
            self._kill_target(self._target_pid)
            try:
                os.waitpid(self._target_pid, 0)
            except ChildProcessError:
                pass
            self._target_pid = None
        if self.cgroup is not None:
            try:
                self.cgroup.destroy()
            except CgroupError as e:
                log.error("%s", e)
            self.cgroup = None
        if self.bpf is not None:
            log.info("detaching probes")
            try:
                self.bpf.cleanup()
            finally:
                self.bpf = None
                self._events_open = False
                self._rules = {name: set() for name in RULE_MAPS}
        self.restore_signal_handlers()

    def __enter__(self):
        self.install_signal_handlers()
        try:
            return self.load()
        except BaseException:
            self.cleanup()
            raise

    def __exit__(self, *exc):
        self.cleanup()


# -- standalone entry point ----------------------------------------------
def _parse_args(argv):
    p = argparse.ArgumentParser(
        prog="python3 -m kernelguard.daemon",
        description="KernelGuard controller: load the eBPF hooks and log "
                    "intercepted syscalls.")
    target = p.add_mutually_exclusive_group()
    target.add_argument("--pid", type=int,
                        help="attach to an already-running process")
    target.add_argument("--all", action="store_true",
                        help="trace every process (noisy)")
    p.add_argument("--isolation", choices=("cgroup", "pid"), default="cgroup",
                   help="how to scope a command you launch (default: cgroup)")
    p.add_argument("--no-follow-forks", action="store_true",
                   help="with --pid/--isolation pid, do not trace children")
    p.add_argument("--policy", metavar="FILE",
                   help="JSON policy to load into the kernel")
    p.add_argument("--source", default=DEFAULT_SOURCE,
                   help="eBPF C source to load")
    p.add_argument("--json", action="store_true",
                   help="print one JSON object per event")
    p.add_argument("--log-file", metavar="FILE",
                   help="also append every event to FILE as JSON lines")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="do not print events to the terminal")
    p.add_argument("--check", action="store_true",
                   help="check whether this machine can run KernelGuard, "
                        "then exit")
    p.add_argument("--no-summary", action="store_true",
                   help="do not print the run summary at exit")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("command", nargs=argparse.REMAINDER,
                   help="command to run under KernelGuard (after --)")
    args = p.parse_args(argv)
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if args.check:
        return args
    if bool(args.command) + (args.pid is not None) + args.all != 1:
        p.error("give exactly one of: a command after --, --pid PID, or --all")
    if args.quiet and not args.log_file:
        p.error("--quiet needs --log-file, or the events go nowhere")
    return args


def main(argv=None):
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="kernelguard: %(message)s", stream=sys.stderr)
    if args.check:
        from .doctor import report, run_checks
        return report(run_checks())
    if os.geteuid() != 0:
        print("kernelguard: must run as root to load eBPF programs",
              file=sys.stderr)
        return 1

    policy = None
    if args.policy:
        from .policy import PolicyError, SecurityPolicy
        try:
            policy = SecurityPolicy.load(args.policy)
        except PolicyError as e:
            print(f"kernelguard: {e}", file=sys.stderr)
            return 1

    eventlog = None
    if args.log_file:
        try:
            eventlog = EventLog(args.log_file)
        except EventLogError as e:
            print(f"kernelguard: {e}", file=sys.stderr)
            return 1

    handlers = []
    if not args.quiet:
        handlers.append((lambda ev: print(ev.to_json(), flush=True)) if args.json
                        else (lambda ev: print(ev, flush=True)))
    if eventlog is not None:
        handlers.append(eventlog.write)

    def on_event(ev):
        for handle in handlers:
            handle(ev)

    daemon = KernelGuardDaemon(source=args.source, on_event=on_event,
                               follow_forks=not args.no_follow_forks)
    ran = False
    try:
        with daemon:
            ran = True  # only summarise runs that got past loading
            if policy is not None:
                daemon.load_policy(policy)
            if args.command:
                return daemon.run_target(args.command, isolation=args.isolation)
            if args.pid is not None:
                os.kill(args.pid, 0)  # raises if it does not exist
                daemon.watch_pid(args.pid)
                daemon.follow_pid(args.pid)
            else:
                daemon.run_forever()
            return 0
    except (DaemonError, CgroupError, ProcessLookupError) as e:
        print(f"kernelguard: {e}", file=sys.stderr)
        return 1
    finally:
        if ran and not args.no_summary:
            for line in daemon.summary.lines():
                print(f"kernelguard: {line}", file=sys.stderr)
        if eventlog is not None:
            eventlog.close()
            log.info("wrote %d events to %s", eventlog.count, eventlog.path)


if __name__ == "__main__":
    sys.exit(main())
