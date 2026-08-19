from fastapi.testclient import TestClient

from overseer.api.server import create_app
from overseer.config import get_settings


def _client(trained_model) -> TestClient:
    app = create_app(model=trained_model, settings=get_settings())
    return TestClient(app)


def test_health(trained_model):
    r = _client(trained_model).get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "online"
    assert body["storage"]["events"] == "memory"


def test_predict_demo_dos_is_flagged_as_threat(trained_model):
    r = _client(trained_model).post("/predict_demo", json={"scenario": "dos_syn"})
    assert r.status_code == 200
    body = r.json()
    assert body["is_threat"] is True
    assert body["attack_family"] == "DoS/DDoS"
    assert "BLOCK_IP" in body["soar_actions"]


def test_predict_demo_normal_is_benign(trained_model):
    r = _client(trained_model).post("/predict_demo", json={"scenario": "normal"})
    body = r.json()
    assert body["is_threat"] is False
    assert body["attack_family"] == "BENIGN"


def test_predict_rejects_wrong_feature_count(trained_model):
    r = _client(trained_model).post("/predict", json={"features": [0.0, 1.0]})
    assert r.status_code == 422


def test_stats_reflects_predictions(trained_model):
    client = _client(trained_model)
    client.post("/predict_demo", json={"scenario": "normal"})
    client.post("/predict_demo", json={"scenario": "dos_syn"})
    r = client.get("/stats")
    body = r.json()
    assert body["total_predictions"] >= 2
    assert body["threats_detected"] >= 1


def test_inject_alert_records_event(trained_model):
    client = _client(trained_model)
    r = client.post("/inject_alert", json={
        "attack_family": "IP Spoofing", "src": "10.0.0.9",
        "threat_score": 0.96, "soar_actions": ["BLOCK_IP", "ALERT_SOC"],
    })
    assert r.status_code == 200
    assert r.json()["status"] == "injected"

    stats = client.get("/stats").json()
    families = [a.get("family") or a.get("attack_family") for a in stats["recent_alerts"]]
    assert "IP Spoofing" in families
