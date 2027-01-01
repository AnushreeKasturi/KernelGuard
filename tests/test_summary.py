import pytest

from kernelguard import daemon as d
from kernelguard import events
from kernelguard.events import Event, RawEvent
from kernelguard.summary import RunSummary
from tests.fakebpf import FakeBPF


def ev(etype, action=events.ACT_ALLOW, **kw):
    return Event.from_buffer(bytes(RawEvent(type=etype, action=action, **kw)))


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def test_empty_summary():
    s = RunSummary()
    assert s.total == 0 and s.blocked == 0 and s.lost == 0
    assert s.lines()[0].startswith("summary: 0 events, 0 blocked, 0 lost")
    assert s.to_dict()["by_type"] == {}


def test_counts_per_type_and_action():
    clock = Clock()
    s = RunSummary(clock=clock)
    s.add(ev(events.EV_EXEC, path=b"/bin/sh"))
    s.add(ev(events.EV_EXEC, path=b"/bin/ls"))
    s.add(ev(events.EV_CONNECT, events.ACT_BLOCK, daddr=0x0100007F, dport=80))
    s.add(ev(events.EV_WRITE, path=b"notes.txt"))
    clock.t += 2.5

    assert s.total == 4 and s.blocked == 1
    data = s.to_dict()
    assert data["by_type"] == {
        "CONNECT": {"ALLOW": 0, "BLOCK": 1},
        "EXEC": {"ALLOW": 2, "BLOCK": 0},
        "WRITE": {"ALLOW": 1, "BLOCK": 0},
    }
    assert data["seconds"] == 2.5
    assert data["top_blocked"] == [("CONNECT 127.0.0.1:80", 1)]

    text = "\n".join(s.lines())
    assert "summary: 4 events, 1 blocked, 0 lost, in 2.5s" in text
    assert "EXEC     ALLOW 2  BLOCK 0" in text
    assert "most blocked:" in text and "CONNECT 127.0.0.1:80" in text


def test_most_blocked_is_ordered_and_capped():
    s = RunSummary()
    for i in range(7):
        for _ in range(i + 1):
            s.add(ev(events.EV_EXEC, events.ACT_BLOCK, path=f"/bin/x{i}".encode()))
    top = [line.split()[-1] for line in s.lines(top=3) if "/bin/x" in line]
    assert top == ["/bin/x6", "/bin/x5", "/bin/x4"]


def test_lost_events_are_reported():
    s = RunSummary()
    s.add_lost(3)
    s.add_lost(2)
    assert s.lost == 5
    assert "5 lost" in s.lines()[0]
    assert any("lower bound" in line for line in s.lines())


def test_daemon_counts_events_and_lost(tmp_path):
    lost = []
    k = d.KernelGuardDaemon(on_event=lambda e: None, on_lost=lost.append,
                            bpf_factory=FakeBPF).load()
    k.bpf.pending.append(bytes(RawEvent(type=events.EV_EXEC, pid=5)))
    k.bpf.pending.append(bytes(RawEvent(type=events.EV_EXEC, pid=6,
                                        action=events.ACT_BLOCK)))
    k.poll()
    k.bpf["kg_events"].lost_cb(4)
    assert k.summary.total == 2 and k.summary.blocked == 1
    assert k.summary.lost == 4 and lost == [4]  # user callback still runs
    k.cleanup()


def test_summary_counts_even_if_callback_fails():
    def boom(e):
        raise RuntimeError("callback bug")
    k = d.KernelGuardDaemon(on_event=boom, bpf_factory=FakeBPF).load()
    k.bpf.pending.append(bytes(RawEvent(type=events.EV_EXEC)))
    k.poll()
    assert k.summary.total == 1
    k.cleanup()


def test_cli_accepts_no_summary():
    args = d._parse_args(["--no-summary", "--all"])
    assert args.no_summary
    assert not d._parse_args(["--all"]).no_summary
