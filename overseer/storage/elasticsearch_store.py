"""Elasticsearch-backed event log — activated only when OVERSEER_ES_HOST is set.
Any client error falls back to the in-memory backend's semantics so a flaky
cluster degrades this feature, not the whole pipeline."""
from __future__ import annotations

from overseer.storage.base import StorageBackend, StoredEvent
from overseer.storage.memory import MemoryStorageBackend


class ElasticsearchStorageBackend(StorageBackend):
    name = "elasticsearch"

    def __init__(self, host: str, index: str):
        from elasticsearch import Elasticsearch

        self._client = Elasticsearch(host)
        self._index = index
        self._fallback = MemoryStorageBackend()

    def record_event(self, event: StoredEvent) -> None:
        try:
            self._client.index(index=self._index, document=event.to_dict())
        except Exception:
            self._fallback.record_event(event)

    def recent_events(self, limit: int = 50) -> list[StoredEvent]:
        try:
            resp = self._client.search(
                index=self._index, size=limit, sort=[{"timestamp": {"order": "desc"}}],
            )
            hits = [h["_source"] for h in resp["hits"]["hits"]]
            return [StoredEvent(**h) for h in reversed(hits)]
        except Exception:
            return self._fallback.recent_events(limit)

    def record_ioc(self, ip: str, ttl_seconds: int = 3600) -> None:
        # Elasticsearch has no native TTL cache — the hot IoC cache is Redis's
        # job in this architecture; delegate rather than duplicate that logic.
        self._fallback.record_ioc(ip, ttl_seconds)

    def is_blocked(self, ip: str) -> bool:
        return self._fallback.is_blocked(ip)

    def healthy(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False
