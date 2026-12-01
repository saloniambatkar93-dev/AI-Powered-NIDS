import numpy as np
import pandas as pd

from nids.features.feature_schema import FEATURES
from nids.preprocessing.cleaner import clean
from nids.preprocessing.loader import normalize_label, to_category


def _df(n=5):
    d = pd.DataFrame(np.arange(n * len(FEATURES), dtype=float).reshape(n, len(FEATURES)), columns=FEATURES)
    d["Label"] = "BENIGN"
    return d


def test_clean_removes_inf_nan_and_duplicates():
    d = _df(5)
    d.loc[0, "Flow Bytes/s"] = np.inf
    d.loc[1, "Flow Packets/s"] = np.nan
    d = pd.concat([d, d.iloc[[2]]], ignore_index=True)       # duplicate row
    out, rep = clean(d)
    assert len(out) == 3
    assert rep["dropped_missing_or_inf"] == 2 and rep["dropped_duplicates"] == 1
    assert np.isfinite(out[FEATURES].to_numpy()).all()


def test_label_normalization_fixes_corrupted_dash():
    assert normalize_label("Web Attack \x96 Brute Force") == "Web Attack - Brute Force"
    assert to_category("Web Attack \x96 XSS") == "WebAttack"


def test_category_mapping():
    assert to_category("BENIGN") == "Normal"
    assert to_category("DoS Hulk") == "DoS"
    assert to_category("FTP-Patator") == "BruteForce"
    assert to_category("PortScan") == "PortScan"
    assert to_category("something new") == "Other"
