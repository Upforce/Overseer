"""Attack-family classifier — labels a confirmed threat as DoS/probe/r2l/u2r/etc."""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder


@dataclass
class FamilyClassifier:
    model: RandomForestClassifier
    encoder: LabelEncoder

    @classmethod
    def train(cls, X: np.ndarray, y_family: np.ndarray) -> "FamilyClassifier":
        encoder = LabelEncoder()
        y_encoded = encoder.fit_transform(y_family)
        model = RandomForestClassifier(n_estimators=50, n_jobs=-1, random_state=42)
        model.fit(X, y_encoded)
        return cls(model=model, encoder=encoder)

    def predict_family(self, x: np.ndarray) -> str:
        pred = self.model.predict(x)[0]
        return str(self.encoder.inverse_transform([pred])[0])
