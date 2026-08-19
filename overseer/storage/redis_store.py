"""Redis-backed IoC cache — activated only when OVERSEER_REDIS_HOST is set. This
is the architecture's "hot cache" layer: fast lookup for active blocked IPs,
independent of whichever event-log backend is in use."""
from __future__ import annotations

from overseer.storage.memory import MemoryStorageBackend


class RedisIOCCache:
    name = "redis"

    def __init__(self, host: str, port: int = 6379):
        import redis

        self._client = redis.Redis(host=host, port=port, decode_responses=True)
        self._fallback = MemoryStorageBackend()

    def record_ioc(self, ip: str, ttl_seconds: int = 3600) -> None:
        try:
            self._client.setex(f"overseer:ioc:{ip}", ttl_seconds, "1")
        except Exception:
            self._fallback.record_ioc(ip, ttl_seconds)

    def is_blocked(self, ip: str) -> bool:
        try:
            return bool(self._client.exists(f"overseer:ioc:{ip}"))
        except Exception:
            return self._fallback.is_blocked(ip)

    def healthy(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False
