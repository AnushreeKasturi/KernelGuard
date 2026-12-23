"""Real-kernel QA tests for TCP connection audit events.

Run on Ubuntu as root with BCC:
    sudo python3 -m pytest tests/test_tcp_audit.py -v
"""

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


@pytest.mark.xfail(reason="needs P1 TCP/file hook integration", strict=False)
def test_outgoing_tcp_connection_generates_audit_event(kg):
    """A target TCP connection should produce a CONNECT event with its port."""

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(5)

    port = server.getsockname()[1]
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

    try:
        code = textwrap.dedent(f"""
            import socket
            with socket.create_connection(("127.0.0.1", {port}), timeout=3):
                pass
        """)

        result = kg.run_target([sys.executable, "-c", code])
        assert result == 0

        thread.join(timeout=6)

        events = [
            event for event in kg.seen
            if event.type == "CONNECT"
        ]

        assert accepted, "The local TCP server did not receive a connection"
        assert events, "No TCP CONNECT audit event was captured"
        assert any(event.dport == port for event in events), (
            f"No CONNECT event reported destination port {port}"
        )

    finally:
        server.close()
        thread.join(timeout=1)
