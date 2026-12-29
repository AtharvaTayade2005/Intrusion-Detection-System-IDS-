"""What an alert is, and how repeats are merged, printed and stored."""

import sqlite3
import sys
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime

MERGE_SECONDS = 60
MAX_OPEN = 10_000  # fake source addresses must not fill memory


@dataclass(frozen=True)
class Alert:
    time: float
    severity: str
    type: str
    src: str
    dst: str
    reason: str
    evidence: str

    def text(self, count=1) -> str:
        when = datetime.fromtimestamp(self.time).strftime("%d %b %H:%M:%S")
        repeated = f" | repeated x{count}" if count > 1 else ""
        return (
            f"[{self.severity}] {when} {self.type}  {self.src} -> {self.dst}\n"
            f"  why: {self.reason}\n"
            f"  evidence: {self.evidence}{repeated}"
        )


class Alerts:
    def __init__(self, store):
        self.store = store
        self.open = OrderedDict()  # (type, src, dst) -> (first time, database id)

    def add(self, alert):
        """Print and store a new alert; only count one that repeats within a minute."""
        key = (alert.type, alert.src, alert.dst)
        first, row_id = self.open.get(key, (None, None))
        repeat = first is not None and alert.time - first < MERGE_SECONDS
        if not repeat:
            print(alert.text(), flush=True)  # before storing: a full disk must not hide it
        try:
            if repeat and row_id is not None:
                self.store.repeat(row_id, alert)
            else:
                row_id = self.store.add(alert)
        except sqlite3.Error as error:
            print(f"warning: alert not stored: {error}", file=sys.stderr)
        if not repeat:
            self.open.pop(key, None)
            self.open[key] = (alert.time, row_id)
            if len(self.open) > MAX_OPEN:
                self.open.popitem(last=False)
