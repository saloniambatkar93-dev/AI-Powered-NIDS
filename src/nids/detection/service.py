"""Glue: features -> detector -> DB rows -> alerts. Used by API, live capture and simulation."""
from typing import Dict, List, Optional

import pandas as pd
from sqlalchemy.orm import Session

from nids.db.models import DetectionResult, SecurityAlert, TrafficLog
from .alerts import DEFAULT_ENGINE, AlertEngine
from .detector import Detector


def analyze_records(session: Session, detector: Detector, records: List[Dict],
                    engine: Optional[AlertEngine] = None) -> List[Dict]:
    engine = engine or DEFAULT_ENGINE
    if not records:
        return []
    preds = detector.predict(pd.DataFrame([r["features"] for r in records]))
    version = detector.meta.get("version", "")
    results = []
    for r, p in zip(records, preds):
        f = r["features"]
        log = TrafficLog(src_ip=r.get("src_ip"), dst_ip=r.get("dst_ip"), src_port=r.get("src_port"),
                         dst_port=r.get("dst_port", int(f["Destination Port"])), protocol=r.get("protocol"),
                         flow_duration_us=f["Flow Duration"], fwd_packets=int(f["Total Fwd Packets"]),
                         bwd_packets=int(f["Total Backward Packets"]),
                         total_bytes=f["Total Length of Fwd Packets"] + f["Total Length of Bwd Packets"])
        session.add(log)
        session.flush()
        session.add(DetectionResult(traffic_log_id=log.id, is_malicious=p["is_malicious"],
                                    malicious_probability=p["malicious_probability"],
                                    attack_category=p["attack_category"], model_version=version))
        out = {"src_ip": r.get("src_ip"), "dst_ip": r.get("dst_ip"), "protocol": r.get("protocol"),
               **p, "severity": None, "true_label": r.get("true_label")}
        if p["is_malicious"]:
            a = engine.build_alert(r.get("src_ip"), r.get("dst_ip"), r.get("protocol"),
                                   p["attack_category"], p["malicious_probability"])
            session.add(SecurityAlert(traffic_log_id=log.id, src_ip=a["src_ip"], dst_ip=a["dst_ip"],
                                      protocol=a["protocol"], attack_category=a["attack_category"],
                                      severity=a["severity"], confidence=a["confidence"], message=a["message"]))
            out["severity"] = a["severity"]
        results.append(out)
    session.commit()
    return results
