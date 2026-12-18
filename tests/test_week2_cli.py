
import sys
from argparse import Namespace
from pathlib import Path

import pytest

from kernelguard import cli


# Helper function to create CLI arguments
def make_args(**overrides):
    args = {
        "command": "run",
        "script": "test_script.py",
        "policy": None,
        "block_network": False,
        "block_filesystem": False,
        "isolation": "cgroup",
    }
    args.update(overrides)
    return Namespace(**args)


# Mock daemon for testing without loading eBPF
class FakeDaemon:
    def __init__(self, on_event=None, exit_code=0):
        self.on_event = on_event
        self.exit_code = exit_code
        self.received_command = None
        self.received_isolation = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def run_target(self, command, isolation="cgroup"):
        self.received_command = command
        self.received_isolation = isolation
        return self.exit_code


# 1. Test CLI argument parser
def test_create_parser():
    parser = cli.create_parser()

    args = parser.parse_args([
        "run",
        "test_script.py",
        "--block-network",
        "--block-filesystem",
        "--isolation",
        "pid",
    ])

    assert args.command == "run"
    assert args.script == "test_script.py"
    assert args.block_network is True
    assert args.block_filesystem is True
    assert args.isolation == "pid"


# 2. Test missing script
def test_missing_script(capsys):
    args = make_args(script="nonexistent_script.py")

    result = cli.run_script(args)

    captured = capsys.readouterr()

    assert result == 1
    assert "Script not found" in captured.err


# 3. Test successful script execution
def test_successful_script_execution(monkeypatch, tmp_path):
    script = tmp_path / "test_script.py"
    script.write_text("print('Hello KernelGuard')")

    fake_daemon = FakeDaemon(exit_code=0)

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        lambda on_event=None: fake_daemon,
    )

    args = make_args(script=str(script))

    result = cli.run_script(args)

    assert result == 0
    assert fake_daemon.received_command == [
        sys.executable,
        str(script.resolve()),
    ]
    assert fake_daemon.received_isolation == "cgroup"


# 4. Test script execution with PID isolation
def test_pid_isolation(monkeypatch, tmp_path):
    script = tmp_path / "test_script.py"
    script.write_text("print('Testing PID isolation')")

    fake_daemon = FakeDaemon()

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        lambda on_event=None: fake_daemon,
    )

    args = make_args(
        script=str(script),
        isolation="pid",
    )

    result = cli.run_script(args)

    assert result == 0
    assert fake_daemon.received_isolation == "pid"


# 5. Test policy loading
def test_policy_loading(monkeypatch, tmp_path, capsys):
    script = tmp_path / "test_script.py"
    script.write_text("print('Policy test')")

    policy_file = tmp_path / "policy.json"
    policy_file.write_text("{}")

    monkeypatch.setattr(
        cli.SecurityPolicy,
        "load",
        lambda path: object(),
    )

    fake_daemon = FakeDaemon()

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        lambda on_event=None: fake_daemon,
    )

    args = make_args(
        script=str(script),
        policy=str(policy_file),
    )

    result = cli.run_script(args)

    captured = capsys.readouterr()

    assert result == 0
    assert "Policy loaded and validated" in captured.out


# 6. Test invalid policy
def test_invalid_policy(monkeypatch, tmp_path, capsys):
    script = tmp_path / "test_script.py"
    script.write_text("print('Policy test')")

    policy_file = tmp_path / "invalid.json"
    policy_file.write_text("{}")

    def raise_policy_error(path):
        raise cli.PolicyError("Invalid policy format")

    monkeypatch.setattr(
        cli.SecurityPolicy,
        "load",
        raise_policy_error,
    )

    args = make_args(
        script=str(script),
        policy=str(policy_file),
    )

    result = cli.run_script(args)

    captured = capsys.readouterr()

    assert result == 1
    assert "POLICY ERROR" in captured.err
    assert "Invalid policy format" in captured.err


# 7. Test network blocking flag notice
def test_block_network_notice(monkeypatch, tmp_path, capsys):
    script = tmp_path / "test_script.py"
    script.write_text("print('Network test')")

    fake_daemon = FakeDaemon()

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        lambda on_event=None: fake_daemon,
    )

    args = make_args(
        script=str(script),
        block_network=True,
    )

    result = cli.run_script(args)

    captured = capsys.readouterr()

    assert result == 0
    assert "Kernel enforcement requires policy-map integration" in captured.out


# 8. Test filesystem blocking flag notice
def test_block_filesystem_notice(monkeypatch, tmp_path, capsys):
    script = tmp_path / "test_script.py"
    script.write_text("print('Filesystem test')")

    fake_daemon = FakeDaemon()

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        lambda on_event=None: fake_daemon,
    )

    args = make_args(
        script=str(script),
        block_filesystem=True,
    )

    result = cli.run_script(args)

    captured = capsys.readouterr()

    assert result == 0
    assert "Blocking flags accepted" in captured.out


# 9. Test non-zero script exit code
def test_script_nonzero_exit(monkeypatch, tmp_path, capsys):
    script = tmp_path / "test_script.py"
    script.write_text("raise SystemExit(2)")

    fake_daemon = FakeDaemon(exit_code=2)

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        lambda on_event=None: fake_daemon,
    )

    args = make_args(script=str(script))

    result = cli.run_script(args)

    captured = capsys.readouterr()

    assert result == 2
    assert "Script exited with code 2" in captured.out


# 10. Test daemon error handling
def test_daemon_error(monkeypatch, tmp_path, capsys):
    script = tmp_path / "test_script.py"
    script.write_text("print('Daemon error test')")

    def raise_daemon_error(on_event=None):
        raise cli.DaemonError("Daemon startup failed")

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        raise_daemon_error,
    )

    args = make_args(script=str(script))

    result = cli.run_script(args)

    captured = capsys.readouterr()

    assert result == 1
    assert "Daemon startup failed" in captured.err


# 11. Test event display
def test_display_blocked_event(capsys):
    class FakeEvent:
        action = "BLOCK"

        def __str__(self):
            return "Network connection blocked"

    cli.display_event(FakeEvent())

    captured = capsys.readouterr()

    assert "BLOCKED" in captured.out
    assert "Network connection blocked" in captured.out
