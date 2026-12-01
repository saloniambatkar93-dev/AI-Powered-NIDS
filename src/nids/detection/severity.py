"""Rule-based, explainable severity.

score = 0.5 * category_weight + 0.3 * model_confidence + 0.2 * source_rate_factor
  category_weight : how dangerous the attack type is (table below)
  model_confidence: malicious probability from the model (0..1)
  source_rate     : min(1, recent malicious flows from the same source IP / 50)
Levels: <0.40 Low | <0.60 Medium | <0.80 High | >=0.80 Critical
"""
from typing import Tuple

CATEGORY_WEIGHT = {"DDoS": 0.90, "Botnet": 0.80, "DoS": 0.70, "BruteForce": 0.60, "WebAttack": 0.60,
                   "Other": 0.50, "PortScan": 0.40}


def compute_severity(category: str, confidence: float, recent_flows: int) -> Tuple[str, float]:
    w = CATEGORY_WEIGHT.get(category, 0.5)
    rate = min(1.0, recent_flows / 50.0)
    score = 0.5 * w + 0.3 * max(0.0, min(1.0, confidence)) + 0.2 * rate
    level = "Low" if score < 0.40 else "Medium" if score < 0.60 else "High" if score < 0.80 else "Critical"
    return level, round(score, 4)
