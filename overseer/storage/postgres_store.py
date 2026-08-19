"""PostgreSQL-backed structured event log — activated only when
OVERSEER_POSTGRES_DSN is set. Used as the fallback event-log backend when
Elasticsearch isn't configured either."""
from __future__ import annotations

from overseer.storage.base import StorageBackend, StoredEvent
from overseer.storage.memory import MemoryStorageBackend

_SCHEMA = """
CREATE TABLE IF NOT EXISTS overseer_events (
    id SERIAL PRIMARY KEY,
    timestamp DOUBLE PRECISION NOT NULL,
    src TEXT NOT NULL,
    dst TEXT,
    attack_family TEXT NOT NULL,
    risk_score DOUBLE PRECISION NOT NULL,
    risk_level TEXT NOT NULL,
    soar_actions TEXT[] NOT NULL DEFAULT '{}',
    detail TEXT DEFAULT ''
);
"""


class PostgresStorageBackend(StorageBackend):
    name = "postgres"

    def __init__(self, dsn: str):
        import psycopg2

        self._dsn = dsn
        self._fallback = MemoryStorageBackend()
        with psycopg2.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute(_SCHEMA)
            conn.commit()

    def _connect(self):
        import psycopg2

        return psycopg2.connect(self._dsn)

    def record_event(self, event: StoredEvent) -> None:
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO overseer_events "
                    "(timestamp, src, dst, attack_family, risk_score, risk_level, soar_actions, detail) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (event.timestamp, event.src, event.dst, event.attack_family,
                     event.risk_score, event.risk_level, event.soar_actions, event.detail),
                )
                conn.commit()
        except Exception:
            self._fallback.record_event(event)

    def recent_events(self, limit: int = 50) -> list[StoredEvent]:
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT timestamp, src, dst, attack_family, risk_score, risk_level, "
                    "soar_actions, detail FROM overseer_events ORDER BY timestamp DESC LIMIT %s",
                    (limit,),
                )
                rows = cur.fetchall()
            return [
                StoredEvent(
                    timestamp=r[0], src=r[1], dst=r[2], attack_family=r[3],
                    risk_score=r[4], risk_level=r[5], soar_actions=list(r[6] or []), detail=r[7] or "",
                )
                for r in reversed(rows)
            ]
        except Exception:
            return self._fallback.recent_events(limit)

    def record_ioc(self, ip: str, ttl_seconds: int = 3600) -> None:
        self._fallback.record_ioc(ip, ttl_seconds)

    def is_blocked(self, ip: str) -> bool:
        return self._fallback.is_blocked(ip)

    def healthy(self) -> bool:
        try:
            self._connect().close()
            return True
        except Exception:
            return False
