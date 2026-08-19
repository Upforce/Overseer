"""In-memory storage backend — zero external dependencies, always available.
This is the default; every other backend falls back to an instance of this one
on connection failure so a flaky external store degrades a feature, not the
whole pipeline."""
from __future__ import annotations

import threading
import time

from overseer.storage.base import StorageBackend, StoredEvent


class MemoryStorageBackend(StorageBackend):
    name = "memory"

    def __init__(self, max_events: int = 500):
        self.max_events = max_events
        self._events: list[StoredEvent] = []
        self._iocs: dict[str, float] = {}
        self._lock = threading.Lock()

    def record_event(self, event: StoredEvent) -> None:
        with self._lock:
            self._events.append(event)
            self._events = self._events[-self.max_events :]

    def recent_events(self, limit: int = 50) -> list[StoredEvent]:
        with self._lock:
            return list(self._events[-limit:])

    def record_ioc(self, ip: str, ttl_seconds: int = 3600) -> None:
        with self._lock:
            self._iocs[ip] = time.time() + ttl_seconds

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            expiry = self._iocs.get(ip)
            return bool(expiry and expiry > time.time())

    def healthy(self) -> bool:
        return True
