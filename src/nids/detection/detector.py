"""Inference wrapper. Binary model decides normal/malicious with the tuned threshold;
the multiclass model names the attack category."""
from pathlib import Path
from typing import Dict, List

import pandas as pd

from nids.config import get_settings
from nids.features.feature_schema import FEATURES, FeatureMismatchError, validate_vector
from nids.training.registry import load_bundle


class ModelNotLoadedError(RuntimeError):
    pass


class Detector:
    def __init__(self, bundle: dict):
        if bundle["features"] != FEATURES:
            raise FeatureMismatchError("Model was not trained on the packet-compatible feature schema "
                                       "(e.g. a UNSW-NB15 model cannot be used for live flows).")
        self.binary, self.multi = bundle["binary_model"], bundle["multi_model"]
        self.threshold, self.meta = float(bundle["threshold"]), bundle["meta"]
        self.classes = list(bundle["classes"])
        self._attack_idx = [i for i, c in enumerate(self.classes) if c != "Normal"]

    @classmethod
    def load(cls, path) -> "Detector":
        return cls(load_bundle(path))

    def predict(self, data) -> List[Dict]:
        X: pd.DataFrame = validate_vector(data)
        p = self.binary.predict_proba(X)[:, 1]
        pm = self.multi.predict_proba(X)
        out = []
        for i in range(len(X)):
            mal = bool(p[i] >= self.threshold)
            cat = "Normal"
            if mal:
                row = pm[i]
                cat = self.classes[max(self._attack_idx, key=lambda j: row[j])]
            out.append({"is_malicious": mal, "malicious_probability": float(p[i]),
                        "attack_category": cat, "threshold": self.threshold})
        return out


_cache: Dict = {}


def load_detector() -> Detector:
    path: Path = get_settings().model_path
    if not path.exists():
        raise ModelNotLoadedError(f"No trained model at {path}. Run: python -m nids.training.train")
    key = (str(path), path.stat().st_mtime)
    if key not in _cache:
        _cache.clear()
        _cache[key] = Detector.load(path)
    return _cache[key]
