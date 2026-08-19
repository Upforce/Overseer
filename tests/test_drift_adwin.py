from overseer.drift import ADWIN, DriftMonitor


def test_adwin_stays_stable_on_constant_stream():
    adwin = ADWIN(delta=0.002)
    any_drift = False
    for _ in range(200):
        any_drift |= adwin.update(0.5)
    assert not any_drift


def test_adwin_detects_a_mean_shift():
    adwin = ADWIN(delta=0.01)
    for _ in range(60):
        assert adwin.update(0.05) is False

    drifted_at = None
    for i in range(60):
        if adwin.update(0.95):
            drifted_at = i
            break
    assert drifted_at is not None


def test_drift_monitor_respects_retrain_cooldown():
    monitor = DriftMonitor(delta=0.01, retraining_cooldown_seconds=3600)
    for _ in range(60):
        monitor.observe(0.05)

    first_retrain = None
    for i in range(60):
        if monitor.observe(0.95):
            first_retrain = i
            break
    assert first_retrain is not None
    # Cooldown blocks a second retrain signal immediately after the first.
    assert monitor.observe(0.95) is False
