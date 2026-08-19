from overseer.config import get_settings
from overseer.soar import ContainmentEngine, LEVEL_ACTIONS


def test_dry_run_reports_but_does_not_execute():
    engine = ContainmentEngine(get_settings())
    assert get_settings().dry_run is True  # from the autouse test fixture

    results = engine.execute(risk_level="CRITICAL", target_ip="192.168.56.101")
    actions = {r.action: r for r in results}

    assert set(actions) == set(LEVEL_ACTIONS["CRITICAL"])
    assert actions["BLOCK_IP"].executed is False
    assert "dry_run" in actions["BLOCK_IP"].detail


def test_safe_level_triggers_nothing():
    engine = ContainmentEngine(get_settings())
    assert engine.execute(risk_level="SAFE", target_ip="1.2.3.4") == []


def test_recommended_actions_playbook_matches_family():
    assert "BLOCK_IP" in ContainmentEngine.recommended_actions("DoS/DDoS")
    assert ContainmentEngine.recommended_actions("BENIGN") == []


def test_invalid_ip_is_rejected_not_executed():
    engine = ContainmentEngine(get_settings())
    results = engine.execute(risk_level="HIGH", target_ip="not-an-ip")
    assert results[0].action == "BLOCK_IP"
    assert results[0].executed is False
    assert results[0].detail == "invalid IP"
