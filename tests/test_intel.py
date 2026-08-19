from overseer.intel import IntelAggregator
from overseer.intel.base import is_private_ip


def test_is_private_ip():
    assert is_private_ip("192.168.1.1")
    assert is_private_ip("10.0.0.1")
    assert is_private_ip("172.20.0.1")
    assert not is_private_ip("172.32.0.1")
    assert not is_private_ip("8.8.8.8")


def test_missing_api_key_degrades_gracefully_not_exception():
    aggregator = IntelAggregator()
    results = aggregator.enrich("8.8.8.8")
    assert results["virustotal"].available is False
    assert results["virustotal"].error == "no API key configured"
    assert results["virustotal"].score == 0.0


def test_private_ip_short_circuits_before_any_lookup():
    aggregator = IntelAggregator()
    results = aggregator.enrich("192.168.1.50")
    for result in results.values():
        assert result.private is True
        assert result.available is True
