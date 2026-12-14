"""Decoding of kernel events. Mirrors struct kg_event in bpf/kg_common.h."""

import ctypes as ct
import json
import socket
import struct
import time

COMM_LEN = 16
PATH_LEN = 256

EV_EXEC = 1
EV_CONNECT = 2
EV_WRITE = 3

EVENT_NAMES = {EV_EXEC: "EXEC", EV_CONNECT: "CONNECT", EV_WRITE: "WRITE"}

ACT_ALLOW = 0
ACT_BLOCK = 1


class RawEvent(ct.Structure):
    _fields_ = [
        ("ts_ns", ct.c_uint64),
        ("cgroup_id", ct.c_uint64),
        ("pid", ct.c_uint32),
        ("tid", ct.c_uint32),
        ("ppid", ct.c_uint32),
        ("uid", ct.c_uint32),
        ("type", ct.c_uint32),
        ("action", ct.c_int32),
        ("daddr", ct.c_uint32),
        ("dport", ct.c_uint16),
        ("_pad", ct.c_uint16),
        ("comm", ct.c_char * COMM_LEN),
        ("path", ct.c_char * PATH_LEN),
    ]


EVENT_SIZE = ct.sizeof(RawEvent)


def _boot_offset_ns():
    """Offset to turn bpf_ktime_get_ns() (CLOCK_MONOTONIC) into wall time."""
    return time.time_ns() - time.monotonic_ns()


_BOOT_OFFSET = _boot_offset_ns()


class Event:
    __slots__ = ("ts", "cgroup_id", "pid", "tid", "ppid", "uid", "type",
                 "action", "daddr", "dport", "comm", "path")

    def __init__(self, raw):
        self.ts = (raw.ts_ns + _BOOT_OFFSET) / 1e9
        self.cgroup_id = raw.cgroup_id
        self.pid = raw.pid
        self.tid = raw.tid
        self.ppid = raw.ppid
        self.uid = raw.uid
        self.type = EVENT_NAMES.get(raw.type, f"UNKNOWN({raw.type})")
        self.action = "BLOCK" if raw.action == ACT_BLOCK else "ALLOW"
        self.daddr = (socket.inet_ntoa(struct.pack("I", raw.daddr))
                      if raw.type == EV_CONNECT else None)
        self.dport = raw.dport if raw.type == EV_CONNECT else None
        self.comm = raw.comm.decode("utf-8", "replace")
        self.path = raw.path.decode("utf-8", "replace") or None

    @classmethod
    def from_buffer(cls, data):
        """Decode from a bcc perf-buffer pointer, bytes or a ctypes buffer."""
        if isinstance(data, (bytes, bytearray)):
            raw = RawEvent.from_buffer_copy(data)
        else:
            raw = ct.cast(data, ct.POINTER(RawEvent)).contents
        return cls(raw)

    @property
    def blocked(self):
        return self.action == "BLOCK"

    def target(self):
        if self.type == "CONNECT":
            return f"{self.daddr}:{self.dport}"
        return self.path or ""

    def to_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}

    def to_json(self):
        return json.dumps(self.to_dict())

    def __str__(self):
        stamp = time.strftime("%H:%M:%S", time.localtime(self.ts))
        ms = int((self.ts % 1) * 1000)
        return (f"{stamp}.{ms:03d} {self.action:<5} {self.type:<7} "
                f"pid={self.pid} ppid={self.ppid} comm={self.comm} "
                f"{self.target()}")
