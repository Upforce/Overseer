"""
Direct packet-level threat detectors — heuristic detections that don't need the ML
ensemble because the raw traffic shape is already diagnostic: IP spoofing (an
external source IP appearing on an internal-only interface), DNS tunneling
(long/high-entropy/high-rate DNS queries — the classic data-exfil-over-DNS
signature), and fast-path port-scan detection. Ported from parrot_bridge.py's
check_ip_spoofing / check_dns_tunneling / the 15-unique-port fast-block.
"""
from __future__ import annotations

import collections
import math
import time
from dataclasses import dataclass, field


def shannon_entropy(s: str) -> float:
    """High value = data looks random/encoded, the DNS-tunneling tell."""
    if not s:
        return 0.0
    freq = collections.Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


@dataclass
class DetectionEvent:
    family: str
    src: str
    dst: str
    score: float
    soar_actions: list[str] = field(default_factory=list)
    detail: str = ""


class IPSpoofDetector:
    def __init__(self, subnet_prefix: str, cooldown: float = 10.0):
        self.subnet_prefix = subnet_prefix
        self.cooldown = cooldown
        self._last_alert: dict[str, float] = {}

    def check(self, src: str, dst: str) -> DetectionEvent | None:
        if src.startswith(self.subnet_prefix):
            return None
        now = time.time()
        key = f"spoof_{src}"
        if now - self._last_alert.get(key, 0) < self.cooldown:
            return None
        self._last_alert[key] = now
        return DetectionEvent(
            family="IP Spoofing", src=src, dst=dst, score=0.96,
            soar_actions=["BLOCK_IP", "ALERT_SOC"],
            detail=f"External IP {src} observed on internal-only interface",
        )


class DNSTunnelDetector:
    ENTROPY_THRESHOLD = 3.8
    LENGTH_THRESHOLD = 40
    RATE_THRESHOLD = 10  # queries per 5s

    def __init__(self, cooldown: float = 10.0):
        self.cooldown = cooldown
        self._query_log: dict[str, list[float]] = collections.defaultdict(list)
        self._last_alert: dict[str, float] = {}

    def check(self, src: str, query: str) -> DetectionEvent | None:
        parts = query.rstrip(".").split(".")
        subdomain = ".".join(parts[:-2]) if len(parts) > 2 else query
        clean = subdomain.replace(".", "")

        indicators = []
        if len(clean) > self.LENGTH_THRESHOLD:
            indicators.append(f"long query ({len(clean)} chars)")
        entropy = shannon_entropy(clean)
        if entropy > self.ENTROPY_THRESHOLD:
            indicators.append(f"high entropy ({entropy:.2f})")

        now = time.time()
        log = self._query_log[src]
        log.append(now)
        self._query_log[src] = [t for t in log if now - t < 5.0]
        rate = len(self._query_log[src])
        if rate > self.RATE_THRESHOLD:
            indicators.append(f"high rate ({rate} queries/5s)")

        if not indicators:
            return None
        if now - self._last_alert.get(src, 0) < self.cooldown:
            return None
        self._last_alert[src] = now

        return DetectionEvent(
            family="DNS Tunneling", src=src, dst="DNS:53", score=0.91,
            soar_actions=["BLOCK_IP", "LOG_ENHANCED", "ALERT_SOC"],
            detail=", ".join(indicators),
        )


class PortScanDetector:
    """Fast-path: many distinct destination ports from one source in a short
    window is a scan, independent of the ML ensemble's slower per-flow score."""

    def __init__(self, unique_port_threshold: int = 15, window_seconds: float = 30.0):
        self.unique_port_threshold = unique_port_threshold
        self.window_seconds = window_seconds
        self._ports: dict[str, set[int]] = {}
        self._last_reset = time.time()

    def observe_port(self, src: str, port: int) -> bool:
        """Returns True the instant `src` crosses the unique-port threshold."""
        now = time.time()
        if now - self._last_reset > self.window_seconds:
            self._ports.clear()
            self._last_reset = now
        ports = self._ports.setdefault(src, set())
        was_below = len(ports) < self.unique_port_threshold
        ports.add(port)
        return was_below and len(ports) >= self.unique_port_threshold

    def unique_port_count(self, src: str) -> int:
        return len(self._ports.get(src, set()))

    def reset(self) -> None:
        self._ports.clear()
