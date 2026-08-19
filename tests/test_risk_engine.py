from overseer.config import get_settings
from overseer.risk import RiskEngine


def test_weighted_formula_renormalizes_without_intel():
    engine = RiskEngine(get_settings())
    result = engine.assess(ml_score=1.0, graph_score=0.0)
    settings = get_settings()
    expected = round(1.0 * settings.weight_ml_anomaly / (settings.weight_ml_anomaly + settings.weight_graph), 4)
    assert result.score == expected


def test_all_sources_maximal_gives_max_score():
    engine = RiskEngine(get_settings())
    result = engine.assess(ml_score=1.0, graph_score=1.0, virustotal_score=1.0, abuseipdb_score=1.0)
    assert result.score == 1.0
    assert result.level == "CRITICAL"


def test_threat_level_bands_match_readme_table():
    engine = RiskEngine(get_settings())
    assert engine.level_for(0.9) == "CRITICAL"
    assert engine.level_for(0.75) == "HIGH"
    assert engine.level_for(0.5) == "MEDIUM"
    assert engine.level_for(0.3) == "LOW"
    assert engine.level_for(0.1) == "SAFE"


def test_no_signal_at_all_is_safe():
    engine = RiskEngine(get_settings())
    result = engine.assess(ml_score=0.0, graph_score=0.0)
    assert result.score == 0.0
    assert result.level == "SAFE"
