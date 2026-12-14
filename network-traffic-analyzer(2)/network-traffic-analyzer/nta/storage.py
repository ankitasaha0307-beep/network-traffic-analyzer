"""Stage 5b - Persistent SQLite store for alerts and finished flows."""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from typing import Iterable

from .detection import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, iso_time TEXT NOT NULL,
    kind TEXT NOT NULL, severity TEXT NOT NULL,
    src TEXT, dst TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_kind ON alerts(kind);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proto TEXT, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
    packets INTEGER, bytes INTEGER, fwd_packets INTEGER, rev_packets INTEGER,
    first_seen REAL, last_seen REAL, state TEXT
);
"""


class AlertStore:
    def __init__(self, path: str = "nta_alerts.db") -> None:
        self.path = path
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        with self._lock:
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)
            self._db.commit()

    def add_alert(self, a: Alert) -> None:
        iso = datetime.fromtimestamp(a.ts, tz=timezone.utc).isoformat(timespec="milliseconds")
        with self._lock:
            self._db.execute(
                "INSERT INTO alerts (ts, iso_time, kind, severity, src, dst, detail) VALUES (?,?,?,?,?,?,?)",
                (a.ts, iso, a.kind, a.severity, a.src, a.dst, a.detail))
            self._db.commit()

    def save_flows(self, rows: Iterable[tuple]) -> None:
        rows = list(rows)
        if not rows:
            return
        with self._lock:
            self._db.executemany(
                "INSERT INTO flows (proto, src_ip, src_port, dst_ip, dst_port, packets, bytes, fwd_packets,"
                " rev_packets, first_seen, last_seen, state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            self._db.commit()

    def recent_alerts(self, limit: int = 50) -> list[tuple]:
        with self._lock:
            return self._db.execute(
                "SELECT iso_time, kind, severity, src, dst, detail FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()

    def alert_count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    def flow_count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM flows").fetchone()[0]

    def close(self) -> None:
        with self._lock:
            self._db.commit()
            self._db.close()
