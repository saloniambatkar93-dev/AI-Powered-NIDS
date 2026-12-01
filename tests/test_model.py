import numpy as np
import pandas as pd

from nids.monitoring.simulator import simulate_records


def _eval(detector, scenario, n=80, seed=1234):
    recs = simulate_records(scenario, n, seed)
    preds = detector.predict(pd.DataFrame([r["features"] for r in recs]))
    return np.array([p["is_malicious"] for p in preds]), preds


def test_normal_traffic_mostly_classified_normal(detector):
    mal, _ = _eval(detector, "Normal")
    assert mal.mean() < 0.10          # synthetic data; checks mechanics only


def test_malicious_traffic_mostly_detected(detector):
    for kind in ["DoS", "DDoS", "PortScan", "BruteForce", "Botnet"]:
        mal, _ = _eval(detector, kind)
        assert mal.mean() > 0.90, kind


def test_attack_category_is_attack_class(detector):
    _, preds = _eval(detector, "PortScan")
    flagged = [p for p in preds if p["is_malicious"]]
    assert flagged and all(p["attack_category"] != "Normal" for p in flagged)
    assert sum(p["attack_category"] == "PortScan" for p in flagged) / len(flagged) > 0.8


def test_model_bundle_metadata_marks_synthetic(detector):
    assert detector.meta["synthetic"] is True and 0 < detector.threshold <= 1
