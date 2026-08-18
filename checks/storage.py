"""
storage.py
Simple SQLite-backed store for scan history / audit logging.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "scan_history.db"


@contextmanager
def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with _conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score REAL NOT NULL,
                timestamp TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
            """
        )


def save_scan(result: dict):
    with _conn() as conn:
        conn.execute(
            """
            INSERT INTO scan_log (url, verdict, risk_score, timestamp, details_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                result["url"],
                result["verdict"],
                result["risk_score"],
                datetime.now(timezone.utc).isoformat(),
                json.dumps(result["categories"]),
            ),
        )


def get_history(limit: int = 50):
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, url, verdict, risk_score, timestamp FROM scan_log "
            "ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan_detail(scan_id: int):
    with _conn() as conn:
        row = conn.execute(
            "SELECT * FROM scan_log WHERE id = ?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        result = dict(row)
        result["categories"] = json.loads(result.pop("details_json"))
        return result
