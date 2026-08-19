"""
Ensemble threat-detection model.

Random Forest + Gradient Boosting (supervised, catch known attack patterns) blended
with the autoencoder (unsupervised, catches unseen/zero-day anomalies), plus an
attack-family classifier and per-prediction XAI (top-10 feature importances) — the
same design overseer_engine.py had, now organized as a proper model class with
save/load and a typed result instead of a Flask-file global.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from overseer.config import get_settings
from overseer.data.kdd import ATTACK_LABELS, FEATURE_COLUMNS, prepare_dataset
from overseer.ml.autoencoder import Autoencoder
from overseer.ml.family_classifier import FamilyClassifier

RF_WEIGHT = 0.45
GB_WEIGHT = 0.35
AE_WEIGHT = 0.20
THREAT_THRESHOLD = 0.5


@dataclass
class PredictionResult:
    threat_score: float
    is_threat: bool
    confidence: float
    attack_family: str
    scores: dict
    xai_top_features: list
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "threat_score": self.threat_score,
            "is_threat": self.is_threat,
            "confidence": self.confidence,
            "attack_family": self.attack_family,
            "scores": self.scores,
            "xai_top_features": self.xai_top_features,
            "timestamp": self.timestamp,
        }


class EnsembleModel:
    def __init__(self, rf, gb, autoencoder: Autoencoder, family: FamilyClassifier, scaler: StandardScaler):
        self.rf = rf
        self.gb = gb
        self.autoencoder = autoencoder
        self.family = family
        self.scaler = scaler

    # ── Training ──────────────────────────────────────────────────────────
    @classmethod
    def train(cls, n: int = 80_000, verbose: bool = True) -> "EnsembleModel":
        settings = get_settings()
        X, y_bin, y_fam = prepare_dataset(n)

        scaler = StandardScaler()
        Xs = scaler.fit_transform(X)
        Xtr, Xte, ytr, yte, yftr, _yfte = train_test_split(
            Xs, y_bin, y_fam, test_size=0.2, random_state=42
        )

        rf = RandomForestClassifier(
            n_estimators=100, max_depth=20, n_jobs=-1,
            random_state=42, class_weight="balanced",
        )
        rf.fit(Xtr, ytr)
        if verbose:
            print(f"[OK] RandomForest accuracy:   {accuracy_score(yte, rf.predict(Xte)):.4f}")

        gb = GradientBoostingClassifier(
            n_estimators=100, max_depth=5, learning_rate=0.1,
            random_state=42, subsample=0.8,
        )
        gb.fit(Xtr, ytr)
        if verbose:
            print(f"[OK] GradientBoost accuracy:  {accuracy_score(yte, gb.predict(Xte)):.4f}")

        backend = "keras" if settings.use_keras_autoencoder else "sklearn"
        autoencoder = Autoencoder.train(Xtr[ytr == 0], backend=backend)
        if verbose:
            print(f"[OK] Autoencoder ({autoencoder.backend_kind}) threshold: {autoencoder.threshold:.4f}")

        family = FamilyClassifier.train(Xtr, yftr)
        if verbose:
            print("[OK] Family classifier trained")

        return cls(rf=rf, gb=gb, autoencoder=autoencoder, family=family, scaler=scaler)

    # ── Inference ─────────────────────────────────────────────────────────
    def predict(self, features: list[float]) -> PredictionResult:
        x_scaled = self.scaler.transform([features])[0]
        return self.predict_scaled(x_scaled)

    def predict_scaled(self, x_scaled) -> PredictionResult:
        x = np.array(x_scaled).reshape(1, -1)

        rf_p = self.rf.predict_proba(x)[0][1]
        gb_p = self.gb.predict_proba(x)[0][1]
        ae_n = self.autoencoder.normalized_score(x)

        score = rf_p * RF_WEIGHT + gb_p * GB_WEIGHT + ae_n * AE_WEIGHT
        threat = score > THREAT_THRESHOLD

        fam_raw = self.family.predict_family(x) if threat else "normal"
        fam_label = ATTACK_LABELS.get(fam_raw, "BENIGN")

        importances = self.rf.feature_importances_
        top_idx = np.argsort(importances)[::-1][:10]
        xai = [
            {
                "feature": FEATURE_COLUMNS[i],
                "importance": round(float(importances[i]), 4),
                "value": round(float(x_scaled[i]), 4),
            }
            for i in top_idx
        ]

        return PredictionResult(
            threat_score=round(float(score), 4),
            is_threat=bool(threat),
            confidence=round(float(max(rf_p, gb_p)), 4),
            attack_family=fam_label,
            scores={
                "random_forest": round(float(rf_p), 4),
                "gradient_boost": round(float(gb_p), 4),
                "autoencoder": round(float(ae_n), 4),
            },
            xai_top_features=xai,
        )

    # ── Persistence ───────────────────────────────────────────────────────
    def save(self, path: Path | None = None) -> Path:
        settings = get_settings()
        path = path or settings.model_path
        ae_meta = self.autoencoder.save(path)
        joblib.dump({
            "rf": self.rf,
            "gb": self.gb,
            "autoencoder_meta": ae_meta,
            "family_model": self.family.model,
            "family_encoder": self.family.encoder,
            "scaler": self.scaler,
            "features": FEATURE_COLUMNS,
        }, path)
        return path

    @classmethod
    def load(cls, path: Path | None = None) -> "EnsembleModel":
        settings = get_settings()
        path = path or settings.model_path
        bundle = joblib.load(path)
        autoencoder = Autoencoder.load(bundle["autoencoder_meta"], path)
        family = FamilyClassifier(model=bundle["family_model"], encoder=bundle["family_encoder"])
        return cls(
            rf=bundle["rf"], gb=bundle["gb"], autoencoder=autoencoder,
            family=family, scaler=bundle["scaler"],
        )
