"""Read-side queries used by the API and reports."""
import json
from typing import Dict, List

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import DetectionResult, ModelMetric, SecurityAlert, TrafficLog

SEV_ORDER = ["Low", "Medium", "High", "Critical"]


def recent_logs(s: Session, limit: int = 100, offset: int = 0) -> List[Dict]:
    q = (select(TrafficLog, DetectionResult, SecurityAlert.severity)
         .join(DetectionResult, DetectionResult.traffic_log_id == TrafficLog.id)
         .outerjoin(SecurityAlert, SecurityAlert.traffic_log_id == TrafficLog.id)
         .order_by(TrafficLog.id.desc()).limit(limit).offset(offset))
    return [{
        "timestamp": t.timestamp.isoformat(), "src_ip": t.src_ip, "dst_ip": t.dst_ip, "protocol": t.protocol,
        "dst_port": t.dst_port, "attack_category": d.attack_category, "threat_level": sev or "None",
        "detection_result": "Malicious" if d.is_malicious else "Normal",
        "confidence": round(d.malicious_probability, 4),
    } for t, d, sev in s.execute(q).all()]


def recent_alerts(s: Session, limit: int = 100, severity: str = None) -> List[Dict]:
    q = select(SecurityAlert).order_by(SecurityAlert.id.desc()).limit(limit)
    if severity:
        q = q.where(SecurityAlert.severity == severity)
    return [{"id": a.id, "timestamp": a.timestamp.isoformat(), "src_ip": a.src_ip, "dst_ip": a.dst_ip,
             "protocol": a.protocol, "attack_category": a.attack_category, "severity": a.severity,
             "confidence": round(a.confidence, 4), "message": a.message}
            for a in s.scalars(q).all()]


def statistics(s: Session) -> Dict:
    total = s.scalar(select(func.count(DetectionResult.id))) or 0
    mal = s.scalar(select(func.count(DetectionResult.id)).where(DetectionResult.is_malicious.is_(True))) or 0
    by_cat = dict(s.execute(select(DetectionResult.attack_category, func.count())
                            .where(DetectionResult.is_malicious.is_(True))
                            .group_by(DetectionResult.attack_category)).all())
    by_proto = dict(s.execute(select(TrafficLog.protocol, func.count()).group_by(TrafficLog.protocol)).all())
    by_sev = dict(s.execute(select(SecurityAlert.severity, func.count()).group_by(SecurityAlert.severity)).all())
    top = s.execute(select(SecurityAlert.src_ip, func.count().label("n")).group_by(SecurityAlert.src_ip)
                    .order_by(func.count().desc()).limit(10)).all()
    return {
        "total_flows": total, "normal_flows": total - mal, "malicious_flows": mal,
        "attack_detection_percent": round(100.0 * mal / total, 2) if total else 0.0,
        "by_category": by_cat, "by_protocol": by_proto,
        "by_severity": {k: by_sev.get(k, 0) for k in SEV_ORDER},
        "top_sources": [{"src_ip": ip, "alerts": n} for ip, n in top],
    }


def model_performance(s: Session) -> List[Dict]:
    rows = s.scalars(select(ModelMetric).order_by(ModelMetric.id.desc()).limit(100)).all()
    return [{"created_at": m.created_at.isoformat(), "dataset": m.dataset, "task": m.task,
             "model_name": m.model_name, "accuracy": m.accuracy, "precision": m.precision, "recall": m.recall,
             "f1": m.f1, "roc_auc": m.roc_auc, "confusion_matrix": json.loads(m.confusion_matrix),
             "is_selected": m.is_selected, "notes": json.loads(m.notes)} for m in rows]
