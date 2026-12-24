"""SQLite-backed message inbox, job queue, and audit log."""
from __future__ import annotations

import datetime as dt
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  sender TEXT NOT NULL,
  recipient TEXT NOT NULL,
  topic TEXT NOT NULL,
  body TEXT NOT NULL,
  read_at TEXT
);
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  arg TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  result TEXT
);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT
);
"""


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.executescript(SCHEMA)

    def connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=15)
        c.row_factory = sqlite3.Row
        return c

    def audit(self, action: str, detail: str = "") -> None:
        c = self.connect()
        try:
            with c:
                c.execute("INSERT INTO audit(ts, action, detail) VALUES(?,?,?)", (now(), action, detail[:300]))
        finally:
            c.close()

    def post(self, sender: str, recipient: str, topic: str, body: str) -> int:
        c = self.connect()
        try:
            with c:
                cur = c.execute(
                    "INSERT INTO messages(ts, sender, recipient, topic, body) VALUES(?,?,?,?,?)",
                    (now(), sender[:40], recipient[:40], (topic or "general")[:80], body[:8000]),
                )
                return int(cur.lastrowid)
        finally:
            c.close()

    def read(self, recipient: str | None = None, after_id: int = 0, limit: int = 20, mark_read: bool = True) -> list[dict]:
        limit = max(1, min(limit, 100))
        c = self.connect()
        try:
            if recipient:
                rows = c.execute(
                    "SELECT * FROM messages WHERE id>? AND recipient=? ORDER BY id DESC LIMIT ?",
                    (after_id, recipient, limit),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM messages WHERE id>? ORDER BY id DESC LIMIT ?", (after_id, limit)
                ).fetchall()
            if mark_read and recipient:
                with c:
                    c.execute(
                        "UPDATE messages SET read_at=? WHERE recipient=? AND read_at IS NULL AND id<=?",
                        (now(), recipient, max((r["id"] for r in rows), default=after_id)),
                    )
            return [dict(r) for r in reversed(rows)]
        finally:
            c.close()

    def enqueue(self, kind: str, arg: str, daily_limit: int) -> int | None:
        """Insert a job unless today's limit for this kind is reached. Returns None if limited."""
        c = self.connect()
        try:
            with c:
                today = dt.datetime.now(dt.timezone.utc).date().isoformat()
                n = c.execute("SELECT COUNT(*) FROM jobs WHERE kind=? AND ts>=?", (kind, today)).fetchone()[0]
                if n >= daily_limit:
                    return None
                cur = c.execute("INSERT INTO jobs(ts, kind, arg) VALUES(?,?,?)", (now(), kind, arg))
                return int(cur.lastrowid)
        finally:
            c.close()

    def claim(self) -> dict | None:
        c = self.connect()
        try:
            with c:
                row = c.execute("SELECT * FROM jobs WHERE status='open' ORDER BY id LIMIT 1").fetchone()
                if not row:
                    return None
                c.execute("UPDATE jobs SET status='running' WHERE id=?", (row["id"],))
                return dict(row)
        finally:
            c.close()

    def finish(self, job_id: int, result: str) -> None:
        c = self.connect()
        try:
            with c:
                c.execute("UPDATE jobs SET status='done', result=? WHERE id=?", (result, job_id))
        finally:
            c.close()

    def job(self, job_id: int) -> dict | None:
        c = self.connect()
        try:
            row = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            return dict(row) if row else None
        finally:
            c.close()
