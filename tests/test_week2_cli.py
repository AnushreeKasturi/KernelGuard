
import sys
from argparse import Namespace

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
        self.loaded_policy = None
        self.load_policy_called = False

        # Enforcement status
        self.enforcing = True
        self.enforcement_problem = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def load_policy(self, policy):
        self.load_policy_called = True
        self.loaded_policy = policy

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


# 3. Test successful script execution without policy
def test_successful_script_execution(monkeypatch, tmp_path, capsys):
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

    captured = capsys.readouterr()

    assert result == 0
    assert fake_daemon.received_command == [
        sys.executable,
        str(script.resolve()),
    ]
    assert fake_daemon.received_isolation == "cgroup"
    assert fake_daemon.load_policy_called is False
    assert "[AUDIT-ONLY]" not in captured.out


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


# 5. Test policy loading and sending policy to daemon
def test_policy_loading_and_daemon_integration(
    monkeypatch, tmp_path, capsys
):
    script = tmp_path / "test_script.py"
    script.write_text("print('Policy test')")

    policy_file = tmp_path / "policy.json"
    policy_file.write_text("{}")

    expected_policy = object()

    monkeypatch.setattr(
        cli.SecurityPolicy,
        "load",
        lambda path: expected_policy,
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
    assert fake_daemon.load_policy_called is True
    assert fake_daemon.loaded_policy is expected_policy
    assert "[AUDIT-ONLY]" not in captured.out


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


# 7. Test --block-network loads the default policy
def test_block_network_loads_default_policy(
    monkeypatch, tmp_path, capsys
):
    script = tmp_path / "test_script.py"
    script.write_text("print('Network test')")

    default_policy_file = tmp_path / "block-all-network.json"
    default_policy_file.write_text("{}")

    monkeypatch.setattr(
        cli,
        "DEFAULT_NETWORK_POLICY",
        default_policy_file,
    )

    expected_policy = object()
    loaded_paths = []

    def fake_policy_load(path):
        loaded_paths.append(path)
        return expected_policy

    monkeypatch.setattr(
        cli.SecurityPolicy,
        "load",
        fake_policy_load,
    )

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
    assert loaded_paths == [str(default_policy_file)]
    assert fake_daemon.load_policy_called is True
    assert fake_daemon.loaded_policy is expected_policy
    assert "[AUDIT-ONLY]" not in captured.out


# 8. Test custom policy takes priority over default network policy
def test_custom_policy_takes_priority(
    monkeypatch, tmp_path
):
    script = tmp_path / "test_script.py"
    script.write_text("print('Custom policy test')")

    custom_policy_file = tmp_path / "custom-policy.json"
    custom_policy_file.write_text("{}")

    default_policy_file = tmp_path / "block-all-network.json"

    monkeypatch.setattr(
        cli,
        "DEFAULT_NETWORK_POLICY",
        default_policy_file,
    )

    expected_policy = object()
    loaded_paths = []

    def fake_policy_load(path):
        loaded_paths.append(path)
        return expected_policy

    monkeypatch.setattr(
        cli.SecurityPolicy,
        "load",
        fake_policy_load,
    )

    fake_daemon = FakeDaemon()

    monkeypatch.setattr(
        cli,
        "KernelGuardDaemon",
        lambda on_event=None: fake_daemon,
    )

    args = make_args(
        script=str(script),
        policy=str(custom_policy_file),
        block_network=True,
    )

    result = cli.run_script(args)

    assert result == 0
    assert loaded_paths == [str(custom_policy_file)]
    assert fake_daemon.loaded_policy is expected_policy


# 9. Test filesystem reporting without a loaded policy
def test_block_filesystem_notice(
    monkeypatch, tmp_path, capsys
):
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
    assert "[AUDIT-ONLY]" not in captured.out
    assert fake_daemon.load_policy_called is False



# 10. Test AUDIT-ONLY warning when enforcement is disabled
def test_audit_only_warning(
    monkeypatch, tmp_path, capsys
):
    script = tmp_path / "test_script.py"
    script.write_text("print('Audit-only test')")

    policy_file = tmp_path / "policy.json"
    policy_file.write_text("{}")

    expected_policy = object()

    monkeypatch.setattr(
        cli.SecurityPolicy,
        "load",
        lambda path: expected_policy,
    )

    fake_daemon = FakeDaemon()
    fake_daemon.enforcing = False
    fake_daemon.enforcement_problem = (
        "Required kernel support unavailable"
    )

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

    assert "Required kernel support unavailable" in captured.out
    assert "[AUDIT-ONLY]" in captured.out
    assert fake_daemon.load_policy_called is True
    assert result == 0


# 11. Test non-zero script exit code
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


# 12. Test daemon error handling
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


# 13. Test BLOCK event display
def test_display_blocked_event(capsys):
    class FakeEvent:
        action = "BLOCK"

        def __str__(self):
            return "Network connection blocked"

    cli.display_event(FakeEvent())

    captured = capsys.readouterr()

    assert "[BLOCK]" in captured.out
    assert "Network connection blocked" in captured.out


# 14. Test ALLOW event display
def test_display_allowed_event(capsys):
    class FakeEvent:
        action = "ALLOW"

        def __str__(self):
            return "Network connection allowed"

    cli.display_event(FakeEvent())

    captured = capsys.readouterr()

    assert "[EVENT]" in captured.out
    assert "Network connection allowed" in captured.out


