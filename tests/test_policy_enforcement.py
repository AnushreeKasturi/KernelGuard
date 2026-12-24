"""Real-kernel policy enforcement QA tests.

Run on Ubuntu as root:
    sudo python3 -m pytest tests/test_policy_enforcement.py -v

Initially xfailed until P1 integrates kernel enforcement hooks.
"""

import errno
import os
import socket
import sys
import threading
import textwrap

import pytest

pytest.importorskip("bcc")

if not hasattr(os, "geteuid") or os.geteuid() != 0:
    pytest.skip("needs Linux root privileges", allow_module_level=True)

from kernelguard.daemon import KernelGuardDaemon  # noqa: E402


@pytest.fixture
def kg():
    seen = []
    with KernelGuardDaemon(on_event=seen.append, page_cnt=256) as daemon:
        daemon.seen = seen
        yield daemon


def policy(net=("allow", [], []), fs=("allow", [], [])):
    return {
        name: {"default": default, "allow": allow, "deny": deny}
        for name, (default, allow, deny) in (
            ("network", net),
            ("filesystem", fs),
        )
    }


def start_local_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(5)

    accepted = []

    def accept_connection():
        try:
            conn, _ = server.accept()
            accepted.append(True)
            conn.close()
        except socket.timeout:
            pass

    thread = threading.Thread(target=accept_connection)
    thread.start()
    return server, thread, accepted


def run_network_target(kg, port, result_file):
    code = textwrap.dedent(f"""
        import errno
        import socket

        try:
            with socket.create_connection(
                ("127.0.0.1", {port}), timeout=3
            ):
                outcome = "CONNECTED"
        except PermissionError as exc:
            outcome = "EPERM" if exc.errno == errno.EPERM else "OTHER_PERMISSION"
        except OSError as exc:
            outcome = f"OSERROR:{{exc.errno}}"

        with open({str(result_file)!r}, "w") as result:
            result.write(outcome)
    """)
    return kg.run_target([sys.executable, "-c", code])


def run_file_target(kg, target_file, result_file):
    code = textwrap.dedent(f"""
        import errno

        try:
            with open({str(target_file)!r}, "w") as output:
                output.write("KernelGuard QA test")
            outcome = "WRITTEN"
        except PermissionError as exc:
            outcome = "EPERM" if exc.errno == errno.EPERM else "OTHER_PERMISSION"
        except OSError as exc:
            outcome = f"OSERROR:{{exc.errno}}"

        with open({str(result_file)!r}, "w") as result:
            result.write(outcome)
    """)
    return kg.run_target([sys.executable, "-c", code])


@pytest.mark.xfail(
    reason="requires P1 TCP enforcement hook integration",
    strict=False,
)
def test_network_deny_blocks_connection(kg, tmp_path):
    server, thread, accepted = start_local_server()
    result = tmp_path / "network_deny_result.txt"

    try:
        kg.load_policy(
            policy(net=("allow", [], ["127.0.0.1"]))
        )

        assert run_network_target(kg, server.getsockname()[1], result) == 0
        thread.join(timeout=6)

        assert result.read_text() == "EPERM"
        assert not accepted

        events = [
            event for event in kg.seen
            if event.type == "CONNECT" and event.daddr == "127.0.0.1"
        ]
        assert any(event.action == "BLOCK" for event in events)

    finally:
        server.close()
        thread.join(timeout=1)


@pytest.mark.xfail(
    reason="requires P1 TCP audit hook integration",
    strict=False,
)
def test_network_allow_permits_connection(kg, tmp_path):
    server, thread, accepted = start_local_server()
    result = tmp_path / "network_allow_result.txt"

    try:
        kg.load_policy(
            policy(net=("deny", ["127.0.0.1"], []))
        )

        assert run_network_target(kg, server.getsockname()[1], result) == 0
        thread.join(timeout=6)

        assert result.read_text() == "CONNECTED"
        assert accepted

        events = [
            event for event in kg.seen
            if event.type == "CONNECT" and event.daddr == "127.0.0.1"
        ]
        assert any(event.action == "ALLOW" for event in events)

    finally:
        server.close()
        thread.join(timeout=1)


@pytest.mark.xfail(
    reason="requires P1 filesystem enforcement hook integration",
    strict=False,
)
def test_file_deny_blocks_write(kg, tmp_path):
    tmp_path = tmp_path.resolve()

    denied_dir = tmp_path / "denied"
    denied_dir.mkdir()

    target = denied_dir / "secret.txt"
    target.write_text("original")

    result = tmp_path / "file_deny_result.txt"

    kg.load_policy(
        policy(fs=("allow", [], [str(denied_dir)]))
    )

    assert run_file_target(kg, target, result) == 0

    assert result.read_text() == "EPERM"
    assert target.read_text() == "original"

    events = [
        event for event in kg.seen
        if event.type == "WRITE" and event.path
        and event.path.startswith(str(denied_dir))
    ]
    assert any(event.action == "BLOCK" for event in events)


@pytest.mark.xfail(
    reason="requires P1 filesystem audit hook integration",
    strict=False,
)
def test_file_allow_permits_write(kg, tmp_path):
    tmp_path = tmp_path.resolve()

    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()

    other_dir = tmp_path / "other"
    other_dir.mkdir()

    target = allowed_dir / "output.txt"
    result = tmp_path / "file_allow_result.txt"

    kg.load_policy(
        policy(
            fs=("allow", [str(allowed_dir)], [str(other_dir)])
        )
    )

    assert run_file_target(kg, target, result) == 0

    assert result.read_text() == "WRITTEN"
    assert target.exists()

    events = [
        event for event in kg.seen
        if event.type == "WRITE" and event.path
        and event.path.startswith(str(allowed_dir))
    ]
    assert any(event.action == "ALLOW" for event in events)
