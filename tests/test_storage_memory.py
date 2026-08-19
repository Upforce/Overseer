from overseer.storage import MemoryStorageBackend, StoredEvent


def _event(i: int) -> StoredEvent:
    return StoredEvent(
        timestamp=float(i), src=f"10.0.0.{i}", dst=None,
        attack_family="DoS/DDoS", risk_score=0.9, risk_level="HIGH",
    )


def test_recent_events_respects_max_events_cap():
    store = MemoryStorageBackend(max_events=3)
    for i in range(5):
        store.record_event(_event(i))
    events = store.recent_events(limit=10)
    assert len(events) == 3
    assert events[-1].src == "10.0.0.4"


def test_ioc_ttl_expiry():
    store = MemoryStorageBackend()
    store.record_ioc("10.0.0.5", ttl_seconds=100)
    assert store.is_blocked("10.0.0.5") is True
    assert store.is_blocked("10.0.0.6") is False


def test_memory_backend_is_always_healthy():
    assert MemoryStorageBackend().healthy() is True
