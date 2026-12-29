"""Alerts in SQLite. Every value is passed as a parameter, never put into the SQL text."""

import sqlite3
import time

from ids.alerts import Alert

KEEP_SECONDS = 30 * 86400


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, autocommit=True)
        # WAL lets `ids alerts` read while the sensor writes; NORMAL avoids a slow disk wait per alert.
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL,
                severity TEXT NOT NULL, type TEXT NOT NULL,
                src TEXT NOT NULL, dst TEXT NOT NULL,
                reason TEXT NOT NULL, evidence TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 1)"""
        )
        self.db.execute("CREATE INDEX IF NOT EXISTS alerts_last_seen ON alerts (last_seen)")
        # shortcut: old alerts are deleted only at start; add a daily timer if it runs for months.
        self.db.execute("DELETE FROM alerts WHERE last_seen < ?", (time.time() - KEEP_SECONDS,))

    def add(self, alert) -> int:
        return self.db.execute(
            "INSERT INTO alerts (first_seen, last_seen, severity, type, src, dst, reason, evidence)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (alert.time, alert.time, alert.severity, alert.type,
             alert.src, alert.dst, alert.reason, alert.evidence),
        ).lastrowid

    def repeat(self, row_id, alert):
        self.db.execute(
            "UPDATE alerts SET count = count + 1, last_seen = ?, reason = ? WHERE id = ?",
            (alert.time, alert.reason, row_id),
        )

    def recent(self, since) -> list[tuple[Alert, int]]:
        rows = self.db.execute(
            "SELECT first_seen, severity, type, src, dst, reason, evidence, count"
            " FROM alerts WHERE last_seen >= ? ORDER BY first_seen, id", (since,),
        )
        return [(Alert(*row[:7]), row[7]) for row in rows]

    def close(self):
        self.db.close()
