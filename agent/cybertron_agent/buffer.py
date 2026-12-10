"""Thread-safe, persistent FIFO buffer backed by SQLite (WAL mode)."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from collections.abc import Iterable
from pathlib import Path

log = logging.getLogger(__name__)


class FlowBuffer:
    def __init__(self, path: str, max_rows: int = 200_000) -> None:
        self.path = path
        self.max_rows = max_rows
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS flows ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " record TEXT NOT NULL)"
        )
        self._count = self._conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]

    def put_many(self, records: Iterable[dict]) -> int:
        rows = [(json.dumps(r, separators=(",", ":")),) for r in records]
        if not rows:
            return 0
        with self._lock:
            with self._conn:
                self._conn.executemany("INSERT INTO flows(record) VALUES (?)", rows)
            self._count += len(rows)
            self._trim_locked()
        return len(rows)

    def put(self, record: dict) -> None:
        self.put_many([record])

    def peek(self, n: int) -> list[tuple[int, dict]]:
        with self._lock:
            cur = self._conn.execute("SELECT id, record FROM flows ORDER BY id LIMIT ?", (n,))
            rows = cur.fetchall()
        return [(rid, json.loads(rec)) for rid, rec in rows]

    def delete(self, ids: Iterable[int]) -> int:
        ids = list(ids)
        if not ids:
            return 0
        with self._lock, self._conn:
            deleted = 0
            for i in range(0, len(ids), 500):
                chunk = ids[i : i + 500]
                q = f"DELETE FROM flows WHERE id IN ({','.join('?' * len(chunk))})"
                deleted += self._conn.execute(q, chunk).rowcount
            self._count -= deleted
        return deleted

    def count(self) -> int:
        with self._lock:
            return self._count

    def trim(self) -> int:
        with self._lock:
            return self._trim_locked()

    def _trim_locked(self) -> int:
        excess = self._count - self.max_rows
        if excess <= 0:
            return 0
        with self._conn:
            self._conn.execute(
                "DELETE FROM flows WHERE id IN (SELECT id FROM flows ORDER BY id LIMIT ?)",
                (excess,),
            )
        self._count -= excess
        log.warning("buffer full (%d rows max): dropped %d oldest flow(s)", self.max_rows, excess)
        return excess

    def close(self) -> None:
        with self._lock:
            self._conn.close()
