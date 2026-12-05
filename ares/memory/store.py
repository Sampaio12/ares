"""ARES Memory — persistent memory in SQLite (stdlib only).

Stores small structured memories (facts, plans, investigation notes)
in a local SQLite file. All queries are parameterised — never build
SQL by string interpolation. No pickle, no code execution from
stored values: values are plain text, returned as text.
"""
from __future__ import annotations

import os
import sqlite3
import time
from dataclasses import dataclass

DEFAULT_DB_PATH = "ares.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS memories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(kind, key)
);
CREATE INDEX IF NOT EXISTS idx_memories_kind ON memories(kind);
"""


@dataclass
class MemoryStore:
    path: str = DEFAULT_DB_PATH

    def __post_init__(self) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def put(self, kind: str, key: str, value: str) -> None:
        """Store (or replace) a memory. Kind/key/value must be text."""
        if not all(isinstance(v, str) and v for v in (kind, key, value)):
            raise ValueError("kind, key and value must be non-empty strings")
        self._conn.execute(
            "INSERT INTO memories (kind, key, value, created_at) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT(kind, key) DO UPDATE SET value=excluded.value, "
            "created_at=excluded.created_at",
            (kind, key, value, int(time.time())),
        )
        self._conn.commit()

    def get(self, kind: str, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM memories WHERE kind = ? AND key = ?",
            (kind, key),
        ).fetchone()
        return row[0] if row else None

    def list(self, kind: str | None = None) -> list[dict]:
        if kind is None:
            rows = self._conn.execute(
                "SELECT kind, key, value, created_at FROM memories ORDER BY id"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT kind, key, value, created_at FROM memories "
                "WHERE kind = ? ORDER BY id",
                (kind,),
            ).fetchall()
        return [
            {"kind": k, "key": ke, "value": v, "created_at": ts}
            for k, ke, v, ts in rows
        ]

    def search(self, query: str) -> list[dict]:
        """Substring search over key and value (parameterised LIKE)."""
        pattern = f"%{query}%"
        rows = self._conn.execute(
            "SELECT kind, key, value, created_at FROM memories "
            "WHERE key LIKE ? OR value LIKE ? ORDER BY id",
            (pattern, pattern),
        ).fetchall()
        return [
            {"kind": k, "key": ke, "value": v, "created_at": ts}
            for k, ke, v, ts in rows
        ]

    def delete(self, kind: str, key: str) -> bool:
        cur = self._conn.execute(
            "DELETE FROM memories WHERE kind = ? AND key = ?", (kind, key)
        )
        self._conn.commit()
        return cur.rowcount > 0

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0]

    def close(self) -> None:
        self._conn.close()
