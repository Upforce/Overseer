"""
Pipeline — wires ingestion -> features -> ML ensemble -> drift detection -> graph
analysis -> threat intel -> risk engine -> SOAR -> storage -> notification, per the
architecture's data-flow diagram. Both the API gateway (overseer/api/server.py) and
the CLI's --simulate mode drive traffic through the same Pipeline object.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from overseer.config import Settings, get_settings
from overseer.drift import DriftMonitor
from overseer.graph import LateralMovementGraph
from overseer.intel import IntelAggregator
from overseer.ml import EnsembleModel, PredictionResult
from overseer.notify import send_threat_email
from overseer.risk import RiskAssessment, RiskEngine
from overseer.soar import ActionResult, ContainmentEngine
from overseer.storage import StoredEvent, build_event_store, build_graph_mirror, build_ioc_cache


@dataclass
class PipelineResult:
    prediction: PredictionResult
    risk: RiskAssessment
    soar_actions: list[ActionResult]
    src: str = ""
    dst: str = ""

    def to_dict(self) -> dict:
        d = self.prediction.to_dict()
        d["risk"] = self.risk.to_dict()
        d["soar_actions"] = [a.action for a in self.soar_actions]
        d["soar_detail"] = [a.to_dict() for a in self.soar_actions]
        d["src"] = self.src
        d["dst"] = self.dst
        # Flat fields the dashboard/API contract already expects.
        d["is_threat"] = self.prediction.is_threat
        d["threat_score"] = self.risk.score
        d["attack_family"] = self.prediction.attack_family
        return d


class Pipeline:
    def __init__(self, model: EnsembleModel, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self.model = model
        self.drift = DriftMonitor(
            delta=self.settings.adwin_delta,
            retraining_cooldown_seconds=self.settings.retraining_cooldown_seconds,
        )
        self.graph = LateralMovementGraph()
        self.intel = IntelAggregator()
        self.risk_engine = RiskEngine(self.settings)
        self.containment = ContainmentEngine(self.settings)
        self.event_store = build_event_store(self.settings)
        self.ioc_cache = build_ioc_cache(self.settings)
        self.graph_mirror = build_graph_mirror(self.settings)

        self.stats = {
            "total_predictions": 0, "threats_detected": 0, "benign_count": 0,
            "start_time": time.time(), "recent_alerts": [], "email_log": [],
            "drift_events": 0, "retrains_triggered": 0,
        }

    def score(self, features: list[float], *, src: str = "", dst: str = "") -> PipelineResult:
        prediction = self.model.predict(features)

        if src and dst:
            self.graph.record_flow(src, dst, threat=prediction.is_threat)
            if self.graph_mirror:
                self.graph_mirror.record_flow(src, dst, threat=prediction.is_threat)
        graph_score = self.graph.score(src).composite if src else 0.0

        vt_score = abuse_score = None
        if src:
            intel = self.intel.enrich(src)
            if intel["virustotal"].available and not intel["virustotal"].private:
                vt_score = intel["virustotal"].score
            if intel["abuseipdb"].available and not intel["abuseipdb"].private:
                abuse_score = intel["abuseipdb"].score

        risk = self.risk_engine.assess(
            ml_score=prediction.threat_score, graph_score=graph_score,
            virustotal_score=vt_score, abuseipdb_score=abuse_score,
        )

        soar_actions: list[ActionResult] = []
        # Containment only fires once the ML ensemble itself has flagged the
        # flow — graph/intel signals raise the *severity* of an already-
        # suspicious flow, but shouldn't independently trigger SOAR on traffic
        # the ensemble considers benign (a busy, legitimate host naturally has
        # high graph centrality and would otherwise spam SOC alerts).
        if prediction.is_threat and risk.level != "SAFE" and (src or dst):
            soar_actions = self.containment.execute(risk_level=risk.level, target_ip=src or dst)

        if self.drift.observe(prediction.threat_score):
            self.stats["retrains_triggered"] += 1
            print("[DRIFT] ADWIN detected a distribution shift in the anomaly-score "
                  "stream — a retrain is recommended (respecting the cooldown).")
        self.stats["drift_events"] = self.drift.drift_events

        result = PipelineResult(prediction=prediction, risk=risk, soar_actions=soar_actions, src=src, dst=dst)
        self._record(result)
        return result

    def _record(self, result: PipelineResult) -> None:
        self.stats["total_predictions"] += 1
        if not result.prediction.is_threat:
            self.stats["benign_count"] += 1
            return

        self.stats["threats_detected"] += 1
        self.stats["recent_alerts"].append(result.to_dict())
        self.stats["recent_alerts"] = self.stats["recent_alerts"][-50:]

        self.event_store.record_event(StoredEvent(
            timestamp=result.prediction.timestamp, src=result.src, dst=result.dst,
            attack_family=result.prediction.attack_family, risk_score=result.risk.score,
            risk_level=result.risk.level, soar_actions=[a.action for a in result.soar_actions],
        ))
        if result.src:
            self.ioc_cache.record_ioc(result.src)

        if self.settings.email_enabled:
            top = (result.prediction.xai_top_features[0]["feature"]
                   if result.prediction.xai_top_features else "?")
            threading.Thread(target=self._send_email, args=(result, top), daemon=True).start()

    def _send_email(self, result: PipelineResult, xai_top: str) -> None:
        outcome = send_threat_email(
            family=result.prediction.attack_family, src=result.src or "unknown",
            score=result.risk.score, soar_actions=[a.action for a in result.soar_actions],
            xai_top=xai_top,
        )
        self.stats["email_log"].append({"time": time.strftime("%H:%M:%S"), **outcome})
        self.stats["email_log"] = self.stats["email_log"][-20:]

    def inject_alert(
        self, *, family: str, src: str = "", dst: str = "", score: float = 0.95,
        soar_actions: list[str] | None = None, detail: str = "",
    ) -> dict:
        """External detectors that already know the verdict (IP spoofing, DNS
        tunneling — see sensors/detectors.py) push straight into stats/storage,
        bypassing the ML model since they don't produce a feature vector."""
        soar_actions = soar_actions or []
        self.stats["total_predictions"] += 1
        self.stats["threats_detected"] += 1
        alert = {
            "timestamp": time.time(), "family": family, "src": src, "dst": dst,
            "score": score, "soar": soar_actions, "detail": detail,
        }
        self.stats["recent_alerts"].append(alert)
        self.stats["recent_alerts"] = self.stats["recent_alerts"][-50:]
        self.event_store.record_event(StoredEvent(
            timestamp=alert["timestamp"], src=src, dst=dst, attack_family=family,
            risk_score=score, risk_level=self.risk_engine.level_for(score),
            soar_actions=soar_actions, detail=detail,
        ))
        if src:
            self.ioc_cache.record_ioc(src)
        return {"status": "injected", "family": family}
