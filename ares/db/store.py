"""ARES Database — optional PostgreSQL store (SQLite stays the default).

PostgreSQL is used ONLY when explicitly configured via ``DATABASE_URL``
(or ``ARES_DATABASE_URL``) AND a PostgreSQL driver is installed
(``psycopg`` or ``psycopg2``). Otherwise the platform keeps using the
local SQLite MemoryStore — PostgreSQL is never required to run ARES.

The Postgres store mirrors the MemoryStore interface (put/get/list/
search/delete/count) with parameterised queries only. If the driver
is missing, :func:`postgres_available` returns False and
:func:`connect_postgres` raises a clear RuntimeError instead of
failing obscurely at import time.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

_SCHEMA = """
CREATE TABLE IF NOT EXISTS memories (
    id SERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    UNIQUE(kind, key)
);
CREATE INDEX IF NOT EXISTS idx_memories_kind ON memories(kind);
"""


def postgres_available() -> bool:
    """True only if a PostgreSQL driver can be imported."""
    try:
        import psycopg  # noqa: F401
        return True
    except ImportError:
        pass
    try:
        import psycopg2  # noqa: F401
        return True
    except ImportError:
        return False


def _import_driver():
    try:
        import psycopg
        return psycopg, "%s"
    except ImportError:
        pass
    try:
        import psycopg2
        return psycopg2, "%s"
    except ImportError:
        raise RuntimeError(
            "PostgreSQL driver not installed. Install psycopg "
            "(`pip install psycopg[binary]`) or keep using SQLite, "
            "which is the default and needs no driver."
        ) from None


def database_url() -> str | None:
    return os.environ.get("ARES_DATABASE_URL") or os.environ.get("DATABASE_URL")


@dataclass
class PostgresStore:
    """Key/value memory store backed by PostgreSQL."""

    url: str

    def __post_init__(self) -> None:
        if not self.url:
            raise ValueError("PostgreSQL URL is required (set ARES_DATABASE_URL).")
        driver, _ = _import_driver()
        self._driver = driver
        self._conn = driver.connect(self.url)
        with self._conn.cursor() as cur:
            cur.execute(_SCHEMA)
        self._conn.commit()

    def _execute(self, sql: str, params: tuple):
        with self._conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall() if cur.description else []
        self._conn.commit()
        return rows

    def put(self, kind: str, key: str, value: str) -> None:
        if not all(isinstance(v, str) and v for v in (kind, key, value)):
            raise ValueError("kind, key and value must be non-empty strings")
        self._execute(
            "INSERT INTO memories (kind, key, value, created_at) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (kind, key) DO UPDATE SET value=EXCLUDED.value, "
            "created_at=EXCLUDED.created_at",
            (kind, key, value, int(time.time())),
        )

    def get(self, kind: str, key: str) -> str | None:
        rows = self._execute(
            "SELECT value FROM memories WHERE kind = %s AND key = %s",
            (kind, key),
        )
        return rows[0][0] if rows else None

    def list(self, kind: str | None = None) -> list[dict]:
        if kind is None:
            rows = self._execute(
                "SELECT kind, key, value, created_at FROM memories ORDER BY id", ()
            )
        else:
            rows = self._execute(
                "SELECT kind, key, value, created_at FROM memories "
                "WHERE kind = %s ORDER BY id",
                (kind,),
            )
        return [{"kind": k, "key": ke, "value": v, "created_at": ts}
                for k, ke, v, ts in rows]

    def search(self, query: str) -> list[dict]:
        pattern = f"%{query}%"
        rows = self._execute(
            "SELECT kind, key, value, created_at FROM memories "
            "WHERE key LIKE %s OR value LIKE %s ORDER BY id",
            (pattern, pattern),
        )
        return [{"kind": k, "key": ke, "value": v, "created_at": ts}
                for k, ke, v, ts in rows]

    def delete(self, kind: str, key: str) -> bool:
        with self._conn.cursor() as cur:
            cur.execute(
                "DELETE FROM memories WHERE kind = %s AND key = %s", (kind, key)
            )
            deleted = cur.rowcount > 0
        self._conn.commit()
        return deleted

    def count(self) -> int:
        return self._execute("SELECT COUNT(*) FROM memories", ())[0][0]

    def close(self) -> None:
        self._conn.close()


def connect_postgres(url: str | None = None) -> PostgresStore:
    """Connect to PostgreSQL, or raise a clear error when unavailable."""
    target = url or database_url()
    if not target:
        raise RuntimeError(
            "No PostgreSQL URL configured. Set ARES_DATABASE_URL, "
            "or keep using the default SQLite store."
        )
    if not postgres_available():
        raise RuntimeError(
            "PostgreSQL driver not installed. Install psycopg "
            "(`pip install psycopg[binary]`) or keep using SQLite."
        )
    return PostgresStore(target)


def open_memory_store():
    """Return a PostgresStore when configured and available, else SQLite.

    Returns (store, backend_name). SQLite is the default; PostgreSQL
    is only used when ARES_DATABASE_URL/DATABASE_URL is set.
    """
    from ..memory.store import MemoryStore

    url = database_url()
    if url:
        return connect_postgres(url), "postgres"
    path = os.environ.get("ARES_DB", "ares.db")
    return MemoryStore(path), "sqlite"
