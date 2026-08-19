"""
Risk engine — fuses the ML ensemble score, the graph lateral-movement score, and
threat-intel signals into one composite risk score and threat-level band, per the
weighted formula:

    risk = weight_ml_anomaly * ml_score
         + weight_graph       * graph_score
         + weight_virustotal  * virustotal_score
         + weight_abuseipdb   * abuseipdb_score

Threat-intel weights only apply once a source actually returns data for that IP —
an unconfigured or failed lookup is "no signal", not "clean". When that happens its
weight share is dropped and the remaining weights are renormalized, rather than
silently deflating the score.
"""
from __future__ import annotations

from dataclasses import dataclass

from overseer.config import get_settings


@dataclass
class RiskComponents:
    ml: float = 0.0
    graph: float = 0.0
    virustotal: float | None = None
    abuseipdb: float | None = None


@dataclass
class RiskAssessment:
    score: float
    level: str
    components: RiskComponents

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "components": {
                "ml": self.components.ml,
                "graph": self.components.graph,
                "virustotal": self.components.virustotal,
                "abuseipdb": self.components.abuseipdb,
            },
        }


class RiskEngine:
    def __init__(self, settings=None):
        self.settings = settings or get_settings()

    def assess(
        self, *, ml_score: float, graph_score: float = 0.0,
        virustotal_score: float | None = None, abuseipdb_score: float | None = None,
    ) -> RiskAssessment:
        s = self.settings
        weighted = [(s.weight_ml_anomaly, ml_score), (s.weight_graph, graph_score)]
        if virustotal_score is not None:
            weighted.append((s.weight_virustotal, virustotal_score))
        if abuseipdb_score is not None:
            weighted.append((s.weight_abuseipdb, abuseipdb_score))

        total_weight = sum(w for w, _ in weighted)
        score = sum(w * v for w, v in weighted) / total_weight if total_weight else 0.0
        score = round(min(max(score, 0.0), 1.0), 4)

        components = RiskComponents(
            ml=round(ml_score, 4),
            graph=round(graph_score, 4),
            virustotal=round(virustotal_score, 4) if virustotal_score is not None else None,
            abuseipdb=round(abuseipdb_score, 4) if abuseipdb_score is not None else None,
        )
        return RiskAssessment(score=score, level=self.level_for(score), components=components)

    def level_for(self, score: float) -> str:
        s = self.settings
        if score >= s.risk_critical:
            return "CRITICAL"
        if score >= s.risk_high:
            return "HIGH"
        if score >= s.risk_medium:
            return "MEDIUM"
        if score >= s.risk_low:
            return "LOW"
        return "SAFE"
