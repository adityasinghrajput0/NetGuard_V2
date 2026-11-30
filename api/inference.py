"""Loads model.pkl + features.json once and classifies batches of flows.

- Feature values are taken strictly in the order of ml/artifacts/features.json.
- label = "DDoS" if P(DDoS) >= 0.5, else "Benign".
- confidence = probability of the predicted label.
- is_alert = label == "DDoS" and confidence >= ALERT_THRESHOLD (env, default 0.85).
- top_reasons = the 2 most important features of the model (feature_importances_),
  paired with this flow's values. Assumption: the same two features for every flow.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ARTIFACTS = Path(__file__).resolve().parent.parent / "ml" / "artifacts"
MODEL_PATH = ARTIFACTS / "model.pkl"
FEATURES_PATH = ARTIFACTS / "features.json"


@dataclass
class Prediction:
    label: str
    confidence: float
    is_alert: bool
    top_reasons: list[str]


def _fmt(value: float) -> str:
    return f"{value:.0f}" if abs(value) >= 1000 else f"{value:.4g}"


class Detector:
    def __init__(
        self,
        model_path: Path = MODEL_PATH,
        features_path: Path = FEATURES_PATH,
        alert_threshold: float | None = None,
    ):
        if not model_path.exists() or not features_path.exists():
            raise FileNotFoundError(
                f"Model artifacts missing in {model_path.parent}. Run `python ml/train.py` first."
            )
        self.model = joblib.load(model_path)
        self.features: list[str] = json.loads(features_path.read_text())
        if len(self.features) != self.model.n_features_in_:
            raise ValueError("features.json does not match the trained model; re-run train.py")
        self.alert_threshold = (
            alert_threshold
            if alert_threshold is not None
            else float(os.environ.get("ALERT_THRESHOLD", "0.85"))
        )
        self._ddos_col = list(self.model.classes_).index(1)
        top = np.argsort(self.model.feature_importances_)[::-1][:2]
        self._top_features = [self.features[i] for i in top]

    def predict(self, rows: list[dict[str, float]]) -> list[Prediction]:
        if not rows:
            return []
        frame = pd.DataFrame([[r[name] for name in self.features] for r in rows],
                             columns=self.features)
        p_ddos = self.model.predict_proba(frame)[:, self._ddos_col]
        results = []
        for row, p in zip(rows, p_ddos):
            is_ddos = p >= 0.5
            confidence = float(p if is_ddos else 1.0 - p)
            results.append(Prediction(
                label="DDoS" if is_ddos else "Benign",
                confidence=round(confidence, 4),
                is_alert=bool(is_ddos and confidence >= self.alert_threshold),
                top_reasons=[f"{n}: {_fmt(row[n])}" for n in self._top_features],
            ))
        return results