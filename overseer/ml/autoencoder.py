"""
Unsupervised anomaly detector: a Keras autoencoder trained only on benign traffic.
High reconstruction error on new traffic means "doesn't look like anything normal" —
this is what catches zero-day / unseen attack families the supervised classifiers
were never trained on.

A pure scikit-learn (MLPRegressor) backend is kept as a fallback for environments
without TensorFlow, selected via `use_keras_autoencoder` in settings.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np


class _SklearnBackend:
    def __init__(self, model: Any):
        self.model = model

    def predict(self, x: np.ndarray) -> np.ndarray:
        return self.model.predict(x)


class _KerasBackend:
    def __init__(self, model: Any):
        self.model = model

    def predict(self, x: np.ndarray) -> np.ndarray:
        return self.model.predict(x, verbose=0)


def _keras_suffix(path: Path) -> Path:
    return path.with_name(path.stem + "_autoencoder.keras")


class Autoencoder:
    """Wraps a Keras (or sklearn) reconstruction-error autoencoder behind one interface."""

    def __init__(self, backend: _KerasBackend | _SklearnBackend, threshold: float):
        self._backend = backend
        self.threshold = threshold

    @property
    def backend_kind(self) -> str:
        return "keras" if isinstance(self._backend, _KerasBackend) else "sklearn"

    # ── Training ──────────────────────────────────────────────────────────
    @classmethod
    def train(cls, x_normal: np.ndarray, backend: str = "keras") -> "Autoencoder":
        if backend == "keras":
            try:
                return cls._train_keras(x_normal)
            except Exception as exc:
                # Not just ImportError: a TensorFlow install can be present but
                # broken (e.g. a protobuf gencode/runtime version mismatch) —
                # any failure here should degrade to the sklearn backend rather
                # than take the whole training run down with it.
                print(f"[!] Keras autoencoder unavailable ({exc.__class__.__name__}: "
                      f"{str(exc)[:120]}) — falling back to sklearn backend")
                backend = "sklearn"
        return cls._train_sklearn(x_normal)

    @classmethod
    def _train_keras(cls, x_normal: np.ndarray) -> "Autoencoder":
        import tensorflow as tf

        n_features = x_normal.shape[1]
        model = tf.keras.Sequential([
            tf.keras.layers.Input(shape=(n_features,)),
            tf.keras.layers.Dense(32, activation="relu"),
            tf.keras.layers.Dense(16, activation="relu"),
            tf.keras.layers.Dense(8, activation="relu", name="bottleneck"),
            tf.keras.layers.Dense(16, activation="relu"),
            tf.keras.layers.Dense(32, activation="relu"),
            tf.keras.layers.Dense(n_features, activation="linear"),
        ])
        model.compile(optimizer="adam", loss="mse")
        model.fit(
            x_normal, x_normal,
            epochs=15, batch_size=256, verbose=0, validation_split=0.1,
            callbacks=[tf.keras.callbacks.EarlyStopping(patience=3, restore_best_weights=True)],
        )
        recon = model.predict(x_normal, verbose=0)
        errors = np.mean((x_normal - recon) ** 2, axis=1)
        threshold = float(np.percentile(errors, 95)) if len(errors) else 1.0
        return cls(backend=_KerasBackend(model), threshold=threshold)

    @classmethod
    def _train_sklearn(cls, x_normal: np.ndarray) -> "Autoencoder":
        from sklearn.neural_network import MLPRegressor

        model = MLPRegressor(
            hidden_layer_sizes=(32, 16, 8, 16, 32), activation="relu",
            max_iter=50, random_state=42, early_stopping=True,
        )
        model.fit(x_normal, x_normal)
        recon = model.predict(x_normal)
        errors = np.mean((x_normal - recon) ** 2, axis=1)
        threshold = float(np.percentile(errors, 95)) if len(errors) else 1.0
        return cls(backend=_SklearnBackend(model), threshold=threshold)

    # ── Scoring ───────────────────────────────────────────────────────────
    def reconstruction_error(self, x: np.ndarray) -> float:
        recon = self._backend.predict(x)
        return float(np.mean((x - recon) ** 2))

    def normalized_score(self, x: np.ndarray) -> float:
        """Reconstruction error scaled to roughly [0, 1] against the trained threshold."""
        return min(self.reconstruction_error(x) / (self.threshold * 3), 1.0)

    # ── Persistence ───────────────────────────────────────────────────────
    def save(self, model_path: Path) -> dict:
        """Returns metadata to embed in the parent joblib bundle; Keras weights go to a sibling file."""
        if self.backend_kind == "keras":
            self._backend.model.save(str(_keras_suffix(model_path)))
            return {"backend": "keras", "threshold": self.threshold}
        return {"backend": "sklearn", "threshold": self.threshold, "model": self._backend.model}

    @classmethod
    def load(cls, meta: dict, model_path: Path) -> "Autoencoder":
        if meta["backend"] == "keras":
            import tensorflow as tf

            model = tf.keras.models.load_model(str(_keras_suffix(model_path)))
            return cls(backend=_KerasBackend(model), threshold=meta["threshold"])
        return cls(backend=_SklearnBackend(meta["model"]), threshold=meta["threshold"])
