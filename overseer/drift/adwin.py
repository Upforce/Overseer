"""
ADWIN (ADaptive WINdowing) concept-drift detector — Bifet & Gavaldà, "Learning from
Time-Changing Data with Adaptive Windowing", SDM 2007.

The idea: keep a window of the most recent stream values (here, per-window anomaly
scores). On every update, look for a split point where the mean of the older
sub-window and the newer sub-window differ by more than a Hoeffding-bound-derived
epsilon; if one exists, the data distribution has shifted and everything before the
split is stale, so it's dropped. This is what lets OverSeer notice "the network's
normal baseline just changed" and gate an ensemble retrain, instead of retraining on
a fixed timer or never adapting at all.

Implementation note: the original paper compresses the window into O(log W)
exponential-histogram buckets so long streams stay cheap. This implementation keeps
the exact same statistical test (Hoeffding-bound cut-point test, same epsilon
formula) but represents the window as a plain bounded list with prefix sums, capped
at `max_size`. That's O(W) memory instead of O(log W) — the right tradeoff here,
since OverSeer feeds ADWIN one value per scored flow window (~1/sec), not per
packet, so W stays small and the simpler, easier-to-verify implementation never
becomes a bottleneck.
"""
from __future__ import annotations

import math
import time


class ADWIN:
    def __init__(self, delta: float = 0.002, max_size: int = 2048):
        self.delta = delta
        self.max_size = max_size
        self._window: list[float] = []

    @property
    def n(self) -> int:
        return len(self._window)

    @property
    def mean(self) -> float:
        return sum(self._window) / len(self._window) if self._window else 0.0

    def update(self, value: float) -> bool:
        """Add one observation. Returns True if drift was detected this call."""
        self._window.append(value)
        if len(self._window) > self.max_size:
            # Safety valve for pathological streams; a real cut is found well
            # before this in normal operation.
            self._window = self._window[len(self._window) // 2:]
        return self._shrink_to_latest_stable_window()

    def _shrink_to_latest_stable_window(self) -> bool:
        drifted = False
        while True:
            n = len(self._window)
            if n < 2:
                return drifted
            prefix = [0.0] * (n + 1)
            for i, v in enumerate(self._window):
                prefix[i + 1] = prefix[i] + v

            cut_point = None
            for cut in range(1, n):
                n0, n1 = cut, n - cut
                mu0 = prefix[cut] / n0
                mu1 = (prefix[n] - prefix[cut]) / n1
                if self._exceeds_bound(mu0, mu1, n0, n1, n):
                    cut_point = cut
                    break

            if cut_point is None:
                return drifted
            self._window = self._window[cut_point:]
            drifted = True

    def _exceeds_bound(self, mu0: float, mu1: float, n0: int, n1: int, n_total: int) -> bool:
        m = 1.0 / (1.0 / n0 + 1.0 / n1)
        delta_prime = self.delta / max(n_total, 2)
        epsilon = math.sqrt((1.0 / (2.0 * m)) * math.log(4.0 / delta_prime))
        return abs(mu0 - mu1) > epsilon


class DriftMonitor:
    """ADWIN plus the retrain-cooldown policy the README's config table documents."""

    def __init__(self, delta: float = 0.002, retraining_cooldown_seconds: float = 300.0):
        self._adwin = ADWIN(delta=delta)
        self.retraining_cooldown_seconds = retraining_cooldown_seconds
        self._last_retrain_at = 0.0
        self.drift_events = 0

    def observe(self, value: float) -> bool:
        """Feed one anomaly-score sample. Returns True if a retrain should fire now."""
        drifted = self._adwin.update(value)
        if not drifted:
            return False
        self.drift_events += 1
        now = time.time()
        if now - self._last_retrain_at < self.retraining_cooldown_seconds:
            return False
        self._last_retrain_at = now
        return True

    @property
    def window_size(self) -> int:
        return self._adwin.n

    @property
    def window_mean(self) -> float:
        return self._adwin.mean
