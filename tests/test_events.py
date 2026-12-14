import ctypes as ct
import json
import socket
import struct

from kernelguard import events
from kernelguard.events import Event, RawEvent


def make_raw(**kw):
    raw = RawEvent()
    for k, v in kw.items():
        setattr(raw, k, v)
    return bytes(raw)


def test_layout_matches_kg_common_h():
    # struct kg_event: 2*u64 + 6*u32 + u32 + 2*u16 + 16 + 256
    assert events.EVENT_SIZE == 320
    assert RawEvent.comm.offset == 48
    assert RawEvent.path.offset == 64


def test_exec_event_decodes():
    ev = Event.from_buffer(make_raw(type=events.EV_EXEC, pid=42, ppid=1,
                                    comm=b"bash", path=b"/usr/bin/id"))
    assert (ev.type, ev.pid, ev.comm, ev.path) == ("EXEC", 42, "bash", "/usr/bin/id")
    assert ev.action == "ALLOW" and not ev.blocked
    assert ev.daddr is None
    assert "EXEC" in str(ev) and "/usr/bin/id" in str(ev)


def test_connect_event_decodes_ip_and_port():
    daddr = struct.unpack("I", socket.inet_aton("127.0.0.1"))[0]
    ev = Event.from_buffer(make_raw(type=events.EV_CONNECT, daddr=daddr,
                                    dport=4444, action=events.ACT_BLOCK))
    assert ev.target() == "127.0.0.1:4444"
    assert ev.blocked
    assert json.loads(ev.to_json())["dport"] == 4444


def test_decodes_from_ctypes_pointer():
    raw = RawEvent(pid=7, type=events.EV_WRITE, path=b"/tmp/x")
    ev = Event.from_buffer(ct.addressof(raw))
    assert (ev.pid, ev.type, ev.path) == (7, "WRITE", "/tmp/x")
