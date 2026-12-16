"""A stand-in for bcc.BPF so the controller can be tested without root."""

import ctypes as ct

from kernelguard.policy_maps import RULE_MAPS


class FakeTable(dict):
    """Dict keyed by plain ints, accepting ctypes keys/values like bcc does."""

    @staticmethod
    def _k(key):
        if isinstance(key, ct.Structure):
            return bytes(key)
        return key.value if hasattr(key, "value") else key

    def __setitem__(self, key, value):
        super().__setitem__(self._k(key), self._k(value))

    def __getitem__(self, key):
        return super().__getitem__(self._k(key))

    def __delitem__(self, key):
        super().__delitem__(self._k(key))

    def keys(self):
        return [ct.c_uint32(k) for k in super().keys()]

    def open_perf_buffer(self, cb, page_cnt=8, lost_cb=None):
        self.cb = cb
        self.lost_cb = lost_cb


class FakeBPF:
    instances = []

    def __init__(self, text=None, cflags=None):
        self.text = text
        self.cflags = cflags
        self.tables = {n: FakeTable() for n in
                       ("kg_config", "kg_target_pids", "kg_events", *RULE_MAPS)}
        self.pending = []  # raw event bytes delivered on the next poll
        self.polls = 0
        self.cleaned = 0
        FakeBPF.instances.append(self)

    def __getitem__(self, name):
        return self.tables[name]

    def perf_buffer_poll(self, timeout=-1):
        self.polls += 1
        events, self.pending = self.pending, []
        for data in events:
            self.tables["kg_events"].cb(0, data, len(data))

    def cleanup(self):
        self.cleaned += 1
