"""Storage backend interface. Every backend implements the same small surface so
the pipeline never has to know whether events are landing in memory, Elasticsearch,
or PostgreSQL."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class StoredEvent:
    timestamp: float
    src: str
    dst: str | None
    attack_family: str
    risk_score: float
    risk_level: str
    soar_actions: list[str] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp, "src": self.src, "dst": self.dst,
            "attack_family": self.attack_family, "risk_score": self.risk_score,
            "risk_level": self.risk_level, "soar_actions": self.soar_actions,
            "detail": self.detail,
        }


class StorageBackend:
    name = "base"

    def record_event(self, event: StoredEvent) -> None:
        raise NotImplementedError

    def recent_events(self, limit: int = 50) -> list[StoredEvent]:
        raise NotImplementedError

    def record_ioc(self, ip: str, ttl_seconds: int = 3600) -> None:
        raise NotImplementedError

    def is_blocked(self, ip: str) -> bool:
        raise NotImplementedError

    def healthy(self) -> bool:
        raise NotImplementedError
