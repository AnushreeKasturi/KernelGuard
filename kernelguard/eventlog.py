"""Append-only JSON Lines log of intercepted events.

Each line is one event, exactly what Event.to_json() returns, so the file can
be read back with:

    with open(path) as f:
        events = [json.loads(line) for line in f]

The daemon runs as root, so the file is opened carefully:
  * created with mode 0600, because events contain command lines and paths;
  * never through a symlink (O_NOFOLLOW), so a user cannot point the log at
    /etc/shadow and have root append to it;
  * only regular files are accepted (no FIFOs or devices);
  * every event is flushed straight away, so a crash or kill -9 loses at most
    the event being written.
"""

import os
import stat


class EventLogError(Exception):
    pass


class EventLog:
    def __init__(self, path):
        self.path = path
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as e:
            raise EventLogError(f"cannot open log file {path}: {e.strerror}") from e
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise EventLogError(f"log file {path} is not a regular file")
        self._f = os.fdopen(fd, "a", encoding="utf-8")
        self.count = 0

    def write(self, ev):
        if self._f is None:
            return
        self._f.write(ev.to_json() + "\n")
        self._f.flush()
        self.count += 1

    __call__ = write

    def close(self):
        if self._f is not None:
            self._f.close()
            self._f = None

    @property
    def closed(self):
        return self._f is None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
