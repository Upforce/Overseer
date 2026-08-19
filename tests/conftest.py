from __future__ import annotations

import os

import pytest

from overseer.config import get_settings


@pytest.fixture(autouse=True)
def _fast_settings(monkeypatch, tmp_path):
    """Every test gets a fast (sklearn, not Keras) autoencoder, dry-run SOAR, and
    an isolated model/dataset path so tests never touch real project files."""
    monkeypatch.setenv("OVERSEER_USE_KERAS_AUTOENCODER", "false")
    monkeypatch.setenv("OVERSEER_DRY_RUN", "true")
    monkeypatch.setenv("OVERSEER_MODEL_PATH", str(tmp_path / "model.pkl"))
    monkeypatch.setenv("OVERSEER_KDD_PATH", str(tmp_path / "kdd.csv"))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(scope="session")
def trained_model(tmp_path_factory):
    """One small, fast-trained ensemble shared across every test that needs one."""
    os.environ["OVERSEER_USE_KERAS_AUTOENCODER"] = "false"
    os.environ["OVERSEER_KDD_PATH"] = str(tmp_path_factory.mktemp("data") / "kdd.csv")
    get_settings.cache_clear()

    from overseer.ml import EnsembleModel

    model = EnsembleModel.train(n=4000, verbose=False)
    get_settings.cache_clear()
    return model
