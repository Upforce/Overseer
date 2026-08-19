"""
FastAPI gateway — replaces the Flask app in overseer_engine.py. Same endpoint
contract (/predict, /predict_demo, /stats, /health, /otx/{ip}, /inject_alert,
/report_threat) so overseer_dashboard.html and the live sensors work unchanged,
now with request validation and auto-generated docs at /docs.
"""
from __future__ import annotations

import time

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from overseer.config import Settings, get_settings
from overseer.features import DEMO_SCENARIOS
from overseer.intel import IntelAggregator
from overseer.ml import EnsembleModel
from overseer.pipeline import Pipeline

FEATURE_COUNT = 41

# Scenario -> ground-truth family/SOAR override, so the demo endpoint always shows
# the intended label regardless of what the classifier happens to predict on a
# hand-built feature vector (same behavior overseer_engine.py had).
SCENARIO_FAMILY = {
    "dos_syn": "DoS/DDoS", "dos_udp": "DoS/DDoS",
    "port_scan": "Port Scan / Probe",
    "brute_force": "Remote-to-Local", "sql_injection": "Remote-to-Local",
    "reverse_shell": "User-to-Root",
    "normal": "BENIGN",
}
SCENARIO_SOAR = {
    "dos_syn": ["BLOCK_IP", "RATE_LIMIT", "ALERT_SOC"],
    "dos_udp": ["BLOCK_IP", "RATE_LIMIT", "ALERT_SOC"],
    "port_scan": ["LOG_ENHANCED", "ALERT_SOC", "HONEYPOT_REDIRECT"],
    "brute_force": ["BLOCK_IP", "RESET_SESSION", "ALERT_SOC"],
    "sql_injection": ["BLOCK_IP", "RESET_SESSION", "ALERT_SOC"],
    "reverse_shell": ["ISOLATE_HOST", "REVOKE_CREDENTIALS", "ALERT_SOC", "FORENSIC_SNAPSHOT"],
    "normal": [],
}


class PredictRequest(BaseModel):
    features: list[float] = Field(..., min_length=FEATURE_COUNT, max_length=FEATURE_COUNT)
    src: str = ""
    dst: str = ""


class DemoRequest(BaseModel):
    scenario: str = "normal"


class InjectAlertRequest(BaseModel):
    attack_family: str = ""
    family: str = ""
    threat_score: float | None = None
    score: float | None = None
    src: str = ""
    dst: str = ""
    soar_actions: list[str] = []
    soar: list[str] = []
    detail: str = ""


def create_app(model: EnsembleModel | None = None, settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    model = model or EnsembleModel.load(settings.model_path)
    pipeline = Pipeline(model, settings)
    intel = IntelAggregator()

    app = FastAPI(title="OverSeer Detection Engine", version="2.0.0")
    app.add_middleware(
        CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
    )
    app.state.pipeline = pipeline

    @app.get("/health")
    def health():
        return {
            "status": "online",
            "version": "OVERSEER-2.0",
            "uptime": int(time.time() - pipeline.stats["start_time"]),
            "storage": {
                "events": pipeline.event_store.name,
                "ioc_cache": pipeline.ioc_cache.name,
                "graph_mirror": pipeline.graph_mirror.name if pipeline.graph_mirror else None,
            },
            "dry_run": settings.dry_run,
        }

    @app.get("/stats")
    def stats():
        return {
            **pipeline.stats,
            "uptime": int(time.time() - pipeline.stats["start_time"]),
            "recent_alerts": pipeline.stats["recent_alerts"][-20:],
            "graph": {"nodes": pipeline.graph.node_count, "edges": pipeline.graph.edge_count},
        }

    @app.post("/predict")
    def predict(req: PredictRequest):
        result = pipeline.score(req.features, src=req.src, dst=req.dst)
        return result.to_dict()

    @app.post("/predict_demo")
    def predict_demo(req: DemoRequest):
        features = DEMO_SCENARIOS.get(req.scenario, DEMO_SCENARIOS["normal"])
        result = pipeline.score(features)
        payload = result.to_dict()
        if req.scenario in SCENARIO_FAMILY:
            payload["attack_family"] = SCENARIO_FAMILY[req.scenario]
            payload["soar_actions"] = SCENARIO_SOAR[req.scenario]
            payload["is_threat"] = req.scenario != "normal"
        payload["scenario"] = req.scenario
        return payload

    @app.post("/inject_alert")
    def inject_alert(req: InjectAlertRequest):
        family = req.attack_family or req.family or "Unknown"
        score = req.threat_score if req.threat_score is not None else (req.score or 0.95)
        soar_actions = req.soar_actions or req.soar
        return pipeline.inject_alert(
            family=family, src=req.src, dst=req.dst, score=score,
            soar_actions=soar_actions, detail=req.detail,
        )

    @app.post("/report_threat")
    def report_threat(req: InjectAlertRequest):
        return inject_alert(req)

    @app.get("/otx/{ip}")
    def otx_lookup(ip: str):
        return intel.otx.enrich(ip).to_dict()

    return app
