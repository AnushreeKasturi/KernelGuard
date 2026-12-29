"""Real-kernel QA test for vfs_write audit-event capture."""

import os
import sys
import textwrap

import pytest

pytest.importorskip("bcc")
if os.geteuid() != 0:
    pytest.skip("needs root", allow_module_level=True)

from kernelguard.daemon import KernelGuardDaemon  # noqa: E402

PRODUCTION_SOURCE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "kernelguard", "bpf", "kernelguard.bpf.c",
)


def test_regular_file_write_emits_audit_event(tmp_path):
    seen = []
    filename = "kg_vfs_write_qa_unique.txt"
    target = tmp_path / filename

    with KernelGuardDaemon(
        source=PRODUCTION_SOURCE,
        on_event=seen.append,
        page_cnt=256,
    ) as kg:
        code = f"""
            with open({str(target)!r}, "w") as f:
                f.write("KernelGuard vfs_write audit test")
                f.flush()
        """
        result = kg.run_target(
            [sys.executable, "-c", textwrap.dedent(code)],
            isolation="cgroup",
        )

    assert result == 0
    assert target.read_text() == "KernelGuard vfs_write audit test"

    write_events = [
        event for event in seen
        if event.type == "WRITE" and event.path == filename
    ]

    assert write_events, (
        "No vfs_write basename event captured. "
        f"Captured events: "
        f"{[(e.type, e.path, e.pid) for e in seen]}"
    )
