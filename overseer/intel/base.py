"""Shared interface + TTL cache for threat-intelligence clients."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


def is_private_ip(ip: str) -> bool:
    if ip.startswith(("192.168.", "10.", "127.")):
        return True
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) > 1 and parts[1].isdigit():
            return 16 <= int(parts[1]) <= 31
    return False


@dataclass
class IntelResult:
    ip: str
    source: str
    score: float = 0.0          # normalized 0..1, "how bad does this IP look"
    private: bool = False
    available: bool = False     # False if no key configured or the lookup failed
    raw: dict = field(default_factory=dict)
    error: str | None = None
    fetched_at: float = field(default_factory=time.time)
    cached: bool = False

    def to_dict(self) -> dict:
        return {
            "ip": self.ip, "source": self.source, "score": self.score,
            "private": self.private, "available": self.available,
            "raw": self.raw, "error": self.error, "cached": self.cached,
        }


class IntelClient:
    """Subclasses implement `_lookup`; this handles the private-IP short-circuit,
    missing-key degradation, and a shared TTL cache so repeated lookups for a hot
    IP don't hammer the upstream API."""

    source_name = "base"

    def __init__(self, api_key: str | None, ttl_seconds: int = 300):
        self.api_key = api_key
        self.ttl_seconds = ttl_seconds
        self._cache: dict[str, IntelResult] = {}
        self._lock = threading.Lock()

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def enrich(self, ip: str) -> IntelResult:
        if is_private_ip(ip):
            return IntelResult(ip=ip, source=self.source_name, private=True, available=True)

        with self._lock:
            cached = self._cache.get(ip)
            if cached and time.time() - cached.fetched_at < self.ttl_seconds:
                cached.cached = True
                return cached

        if not self.configured:
            return IntelResult(
                ip=ip, source=self.source_name, available=False,
                error="no API key configured",
            )

        try:
            result = self._lookup(ip)
        except Exception as exc:
            result = IntelResult(
                ip=ip, source=self.source_name, available=False, error=str(exc)[:120],
            )

        with self._lock:
            self._cache[ip] = result
        return result

    def _lookup(self, ip: str) -> IntelResult:
        raise NotImplementedError
