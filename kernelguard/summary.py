"""Run summary: what KernelGuard saw between start and exit.

The daemon feeds every decoded event and every lost-event report into a
RunSummary. At exit the CLI prints it, so a run ends with a short answer to
"what did the target do, and what was blocked?" instead of only a scroll of
event lines.
"""

import time
from collections import Counter

ACTIONS = ("ALLOW", "BLOCK")


class RunSummary:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self.started = clock()
        self.counts = Counter()          # (type, action) -> events
        self.blocked_targets = Counter()  # "CONNECT 1.2.3.4:80" -> events
        self.lost = 0

    def add(self, ev):
        self.counts[(ev.type, ev.action)] += 1
        if ev.action == "BLOCK":
            self.blocked_targets[f"{ev.type} {ev.target()}".rstrip()] += 1

    def add_lost(self, n):
        self.lost += n

    @property
    def total(self):
        return sum(self.counts.values())

    @property
    def blocked(self):
        return sum(n for (_, action), n in self.counts.items()
                   if action == "BLOCK")

    def elapsed(self):
        return self._clock() - self.started

    def to_dict(self):
        by_type = {}
        for (etype, action), n in sorted(self.counts.items()):
            by_type.setdefault(etype, dict.fromkeys(ACTIONS, 0))[action] = n
        return {
            "events": self.total,
            "blocked": self.blocked,
            "lost": self.lost,
            "seconds": round(self.elapsed(), 3),
            "by_type": by_type,
            "top_blocked": self.blocked_targets.most_common(5),
        }

    def lines(self, top=5):
        """The summary as text lines, ready to print."""
        out = [f"summary: {self.total} events, {self.blocked} blocked, "
               f"{self.lost} lost, in {self.elapsed():.1f}s"]
        by_type = self.to_dict()["by_type"]
        for etype, actions in by_type.items():
            cells = "  ".join(f"{a} {actions[a]}" for a in ACTIONS)
            out.append(f"  {etype:<8} {cells}")
        if self.blocked_targets:
            out.append("  most blocked:")
            for target, n in self.blocked_targets.most_common(top):
                out.append(f"    {n:>5}  {target}")
        if self.lost:
            out.append("  some events were lost; counts are a lower bound")
        return out
