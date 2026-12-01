"""Cleaning: numeric coercion, inf/NaN removal, de-duplication (done BEFORE splitting to avoid leakage)."""
from typing import List, Tuple

import numpy as np
import pandas as pd

from nids.features.feature_schema import FEATURES


def clean(df: pd.DataFrame, features: List[str] = FEATURES) -> Tuple[pd.DataFrame, dict]:
    report = {"rows_before": int(len(df))}
    df = df.copy()
    df[features] = df[features].apply(pd.to_numeric, errors="coerce")
    df[features] = df[features].replace([np.inf, -np.inf], np.nan)
    before = len(df)
    df = df.dropna(subset=features)
    report["dropped_missing_or_inf"] = int(before - len(df))
    before = len(df)
    df = df.drop_duplicates()
    report["dropped_duplicates"] = int(before - len(df))
    report["rows_after"] = int(len(df))
    return df.reset_index(drop=True), report


def clean_unsw(df: pd.DataFrame) -> Tuple[pd.DataFrame, dict]:
    """Encode categorical columns (proto/service/state) with one-hot; drop labels from X later."""
    report = {"rows_before": int(len(df))}
    df = df.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    report["rows_after"] = int(len(df))
    return df.reset_index(drop=True), report
