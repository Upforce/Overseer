"""
Storage layer factory.

Picks the event-log backend (Elasticsearch, else PostgreSQL, else in-memory —
whichever is configured) and the IoC cache backend (Redis if configured, else
in-memory), and builds a Neo4j graph mirror when configured. Every external
backend is optional and import-guarded: the whole system runs on the in-memory
backend with zero configuration, matching the README's "optional for demo" promise.
"""
from __future__ import annotations

from overseer.config import get_settings
from overseer.storage.base import StorageBackend, StoredEvent
from overseer.storage.memory import MemoryStorageBackend


def build_event_store(settings=None) -> StorageBackend:
    settings = settings or get_settings()
    if settings.es_host:
        try:
            from overseer.storage.elasticsearch_store import ElasticsearchStorageBackend

            return ElasticsearchStorageBackend(settings.es_host, settings.es_index)
        except Exception:
            pass
    if settings.postgres_dsn:
        try:
            from overseer.storage.postgres_store import PostgresStorageBackend

            return PostgresStorageBackend(settings.postgres_dsn)
        except Exception:
            pass
    return MemoryStorageBackend()


def build_ioc_cache(settings=None):
    settings = settings or get_settings()
    if settings.redis_host:
        try:
            from overseer.storage.redis_store import RedisIOCCache

            return RedisIOCCache(settings.redis_host, settings.redis_port)
        except Exception:
            pass
    return MemoryStorageBackend()


def build_graph_mirror(settings=None):
    settings = settings or get_settings()
    if settings.neo4j_uri:
        try:
            from overseer.storage.neo4j_store import Neo4jGraphStore

            return Neo4jGraphStore(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)
        except Exception:
            return None
    return None


__all__ = [
    "StorageBackend", "StoredEvent", "MemoryStorageBackend",
    "build_event_store", "build_ioc_cache", "build_graph_mirror",
]
