"""Model persistence with Joblib. A bundle contains everything needed at inference time."""
from pathlib import Path

import joblib


def save_bundle(bundle: dict, path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path, compress=3)
    return path


def load_bundle(path) -> dict:
    return joblib.load(path)
