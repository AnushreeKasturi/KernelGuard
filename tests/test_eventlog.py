import json
import os
import stat

import pytest

from kernelguard import daemon as d
from kernelguard import events
from kernelguard.eventlog import EventLog, EventLogError
from kernelguard.events import Event, RawEvent
from kernelguard.summary import RunSummary


def make_event(**kw):
    return Event.from_buffer(bytes(RawEvent(**kw)))


def read_lines(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def test_writes_one_json_object_per_event(tmp_path):
    path = tmp_path / "run.jsonl"
    with EventLog(str(path)) as log:
        log.write(make_event(type=events.EV_EXEC, pid=7, path=b"/bin/sh"))
        log(make_event(type=events.EV_EXEC, pid=8, path=b"/usr/bin/id"))
        assert log.count == 2
    assert log.closed
    rows = read_lines(path)
    assert [(r["type"], r["pid"], r["path"]) for r in rows] == [
        ("EXEC", 7, "/bin/sh"), ("EXEC", 8, "/usr/bin/id")]


def test_flushes_every_event(tmp_path):
    path = tmp_path / "run.jsonl"
    log = EventLog(str(path))
    log.write(make_event(type=events.EV_EXEC, pid=1))
    # readable before close: a killed daemon still leaves complete lines
    assert len(read_lines(path)) == 1
    log.close()


def test_appends_to_existing_file(tmp_path):
    path = tmp_path / "run.jsonl"
    for pid in (1, 2):
        with EventLog(str(path)) as log:
            log.write(make_event(type=events.EV_EXEC, pid=pid))
    assert [r["pid"] for r in read_lines(path)] == [1, 2]


def test_write_after_close_is_ignored(tmp_path):
    log = EventLog(str(tmp_path / "run.jsonl"))
    log.close()
    log.close()  # idempotent
    log.write(make_event(type=events.EV_EXEC, pid=1))
    assert log.count == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_new_file_is_private(tmp_path):
    path = tmp_path / "run.jsonl"
    EventLog(str(path)).close()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs O_NOFOLLOW")
def test_refuses_symlink(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep me\n")
    link = tmp_path / "run.jsonl"
    link.symlink_to(victim)
    with pytest.raises(EventLogError):
        EventLog(str(link))
    assert victim.read_text() == "keep me\n"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
def test_refuses_non_regular_file(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)  # so the open does not block
    try:
        with pytest.raises(EventLogError, match="regular file"):
            EventLog(str(fifo))
    finally:
        os.close(fd)


def test_missing_directory_is_a_clear_error(tmp_path):
    with pytest.raises(EventLogError, match="cannot open"):
        EventLog(str(tmp_path / "no" / "such" / "dir.jsonl"))


# -- daemon command line --------------------------------------------------
def test_cli_log_file_flags():
    args = d._parse_args(["--log-file", "x.jsonl", "-q", "--all"])
    assert args.log_file == "x.jsonl" and args.quiet
    with pytest.raises(SystemExit):
        d._parse_args(["-q", "--all"])  # quiet with nowhere to log


class StubDaemon:
    """Stands in for KernelGuardDaemon: emits two events then returns."""

    def __init__(self, on_event, **kw):
        self.on_event = on_event
        self.summary = RunSummary()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def run_forever(self):
        for pid, path in ((11, b"/bin/a"), (12, b"/bin/b")):
            ev = make_event(type=events.EV_EXEC, pid=pid, path=path)
            self.summary.add(ev)  # the real daemon does this in _handle
            self.on_event(ev)


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(d.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(d, "KernelGuardDaemon", StubDaemon)


@pytest.mark.parametrize("quiet", [False, True])
def test_main_writes_log_file(as_root, tmp_path, capsys, quiet):
    path = tmp_path / "run.jsonl"
    argv = ["--all", "--log-file", str(path)] + (["-q"] if quiet else [])
    assert d.main(argv) == 0
    assert [r["pid"] for r in read_lines(path)] == [11, 12]
    out = capsys.readouterr().out
    if quiet:
        assert out == ""
    else:
        assert "/bin/a" in out and "/bin/b" in out


def test_main_bad_log_file_fails_before_loading(as_root, tmp_path, capsys):
    assert d.main(["--all", "--log-file", str(tmp_path / "no" / "x")]) == 1
    assert "cannot open log file" in capsys.readouterr().err


def test_main_prints_summary_to_stderr(as_root, tmp_path, capsys):
    assert d.main(["--all", "-q", "--log-file", str(tmp_path / "r.jsonl")]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""  # stdout stays clean for --json pipelines
    assert "kernelguard: summary: 2 events, 0 blocked" in captured.err
    assert "EXEC     ALLOW 2" in captured.err


def test_main_no_summary(as_root, tmp_path, capsys):
    argv = ["--all", "-q", "--no-summary", "--log-file", str(tmp_path / "r.jsonl")]
    assert d.main(argv) == 0
    assert "summary" not in capsys.readouterr().err
