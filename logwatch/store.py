from __future__ import annotations

import logging
import sqlite3
from pathlib import Path
from typing import Iterable

log = logging.getLogger("logwatch.store")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    day TEXT NOT NULL,
    ts REAL NOT NULL,
    collected_at REAL NOT NULL,
    source TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    rule TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_day ON events(day);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_day_fp ON events(day, fingerprint);
CREATE TABLE IF NOT EXISTS offsets (
    key TEXT PRIMARY KEY,
    inode INTEGER,
    offset INTEGER,
    marker TEXT,
    updated_at REAL
);
CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT
);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    # ---------- events ----------

    def add_events(self, events: Iterable[dict]) -> int:
        rows = list(events)
        if not rows:
            return 0
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO events
                    (day, ts, collected_at, source, origin, severity, rule, fingerprint, message)
                VALUES
                    (:day, :ts, :collected_at, :source, :origin, :severity, :rule, :fingerprint, :message)
                """,
                rows,
            )
        return len(rows)

    def summary(self, day: str) -> dict:
        return self._summary("day = ?", (day,))

    def summary_between(self, start: float, end: float) -> dict:
        return self._summary("ts >= ? AND ts <= ?", (start, end))

    def _summary(self, where: str, params: tuple) -> dict:
        cur = self.conn
        total = cur.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
        by_severity = [
            dict(r)
            for r in cur.execute(
                f"SELECT severity, COUNT(*) AS count FROM events WHERE {where} "
                "GROUP BY severity ORDER BY count DESC",
                params,
            )
        ]
        by_source = [
            dict(r)
            for r in cur.execute(
                f"SELECT source, COUNT(*) AS count FROM events WHERE {where} "
                "GROUP BY source ORDER BY count DESC",
                params,
            )
        ]
        by_rule = [
            dict(r)
            for r in cur.execute(
                f"SELECT rule, COUNT(*) AS count FROM events WHERE {where} "
                "GROUP BY rule ORDER BY count DESC",
                params,
            )
        ]
        first_ts, last_ts = cur.execute(
            f"SELECT MIN(ts), MAX(ts) FROM events WHERE {where}", params
        ).fetchone()
        return {
            "total": total,
            "by_severity": by_severity,
            "by_source": by_source,
            "by_rule": by_rule,
            "first_ts": first_ts,
            "last_ts": last_ts,
        }

    def top_fingerprints(self, day: str, limit: int) -> list[dict]:
        return self._top("day = ?", (day,), limit)

    def top_fingerprints_between(self, start: float, end: float, limit: int) -> list[dict]:
        return self._top("ts >= ? AND ts <= ?", (start, end), limit)

    def _top(self, where: str, params: tuple, limit: int) -> list[dict]:
        rows = self.conn.execute(
            f"""
            SELECT fingerprint, COUNT(*) AS count, MAX(ts) AS last_ts
            FROM events
            WHERE {where}
            GROUP BY fingerprint
            ORDER BY count DESC, last_ts DESC
            LIMIT ?
            """,
            (*params, limit),
        ).fetchall()
        result: list[dict] = []
        for row in rows:
            latest = self.conn.execute(
                f"""
                SELECT severity, rule FROM events
                WHERE {where} AND fingerprint = ?
                ORDER BY ts DESC LIMIT 1
                """,
                (*params, row["fingerprint"]),
            ).fetchone()
            item = dict(row)
            item["severity"] = latest["severity"]
            item["rule"] = latest["rule"]
            result.append(item)
        return result

    def samples(self, day: str, fingerprint: str, limit: int) -> list[dict]:
        return [
            dict(r)
            for r in self.conn.execute(
                """
                SELECT ts, source, origin, severity, message FROM events
                WHERE day = ? AND fingerprint = ?
                ORDER BY ts DESC LIMIT ?
                """,
                (day, fingerprint, limit),
            )
        ]

    def samples_between(
        self, start: float, end: float, fingerprint: str, limit: int
    ) -> list[dict]:
        return [
            dict(r)
            for r in self.conn.execute(
                """
                SELECT ts, source, origin, severity, message FROM events
                WHERE ts >= ? AND ts <= ? AND fingerprint = ?
                ORDER BY ts DESC LIMIT ?
                """,
                (start, end, fingerprint, limit),
            )
        ]

    def count_day(self, day: str) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE day = ?", (day,)
        ).fetchone()[0]

    def distinct_fingerprints(self, day: str) -> int:
        return self.conn.execute(
            "SELECT COUNT(DISTINCT fingerprint) FROM events WHERE day = ?", (day,)
        ).fetchone()[0]

    def distinct_fingerprints_between(self, start: float, end: float) -> int:
        return self.conn.execute(
            "SELECT COUNT(DISTINCT fingerprint) FROM events "
            "WHERE ts >= ? AND ts <= ?",
            (start, end),
        ).fetchone()[0]

    def recent_days(self, limit: int = 7) -> list[dict]:
        return [
            dict(r)
            for r in self.conn.execute(
                "SELECT day, COUNT(*) AS count FROM events GROUP BY day "
                "ORDER BY day DESC LIMIT ?",
                (limit,),
            )
        ]

    def count_between(self, start: float, end: float) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE ts >= ? AND ts <= ?", (start, end)
        ).fetchone()[0]

    def prune(self, cutoff_ts: float) -> int:
        with self.conn:
            cur = self.conn.execute("DELETE FROM events WHERE ts < ?", (cutoff_ts,))
        return cur.rowcount

    # ---------- offsets ----------

    def get_offset(self, key: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM offsets WHERE key = ?", (key,)).fetchone()
        return dict(row) if row else None

    def upsert_offset(
        self,
        key: str,
        *,
        inode: int | None = None,
        offset: int | None = None,
        marker: str | None = None,
        now: float | None = None,
    ) -> None:
        import time

        ts = time.time() if now is None else now
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO offsets (key, inode, offset, marker, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    inode = COALESCE(excluded.inode, offsets.inode),
                    offset = COALESCE(excluded.offset, offsets.offset),
                    marker = COALESCE(excluded.marker, offsets.marker),
                    updated_at = excluded.updated_at
                """,
                (key, inode, offset, marker, ts),
            )

    def clear_offset(self, key: str) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM offsets WHERE key = ?", (key,))

    def offset_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM offsets").fetchone()[0]

    # ---------- meta ----------

    def meta_get(self, key: str) -> str | None:
        row = self.conn.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return row[0] if row else None

    def meta_set(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO meta (k, v) VALUES (?, ?) "
                "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (key, value),
            )
