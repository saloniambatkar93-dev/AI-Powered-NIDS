"""Feature selection helper: drop constant columns and report RandomForest importances."""
from typing import List

import pandas as pd


def drop_constant(X: pd.DataFrame) -> List[str]:
    return [c for c in X.columns if X[c].nunique() <= 1]


def top_importances(model, features: List[str], k: int = 15) -> List[tuple]:
    imp = getattr(model, "feature_importances_", None)
    if imp is None:
        return []
    return sorted(zip(features, map(float, imp)), key=lambda t: -t[1])[:k]
