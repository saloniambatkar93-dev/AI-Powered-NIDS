from nids.db import queries
from nids.db.models import DetectionResult, SecurityAlert, TrafficLog
from nids.db.session import get_session
from nids.detection.alerts import AlertEngine
from nids.detection.service import analyze_records
from nids.detection.severity import compute_severity


def test_severity_levels_and_ordering():
    assert compute_severity("PortScan", 0.5, 0)[0] == "Low"
    assert compute_severity("DDoS", 1.0, 50)[0] == "Critical"
    scores = [compute_severity(c, 0.9, 5)[1] for c in ["PortScan", "BruteForce", "DoS", "DDoS"]]
    assert scores == sorted(scores)


def test_alert_contents_and_rate_escalation():
    eng = AlertEngine(window_seconds=60)
    first = eng.build_alert("203.0.113.9", "192.168.1.5", "TCP", "DoS", 0.9, now=0)
    for i in range(1, 40):
        last = eng.build_alert("203.0.113.9", "192.168.1.5", "TCP", "DoS", 0.9, now=i)
    assert first["src_ip"] == "203.0.113.9" and first["attack_category"] == "DoS"
    assert last["score"] > first["score"]
    later = eng.build_alert("203.0.113.9", "192.168.1.5", "TCP", "DoS", 0.9, now=1000)  # window expired
    assert later["score"] == first["score"]


def test_analyze_records_writes_all_tables(env, detector, sample_records):
    s = get_session()
    res = analyze_records(s, detector, sample_records, AlertEngine())
    assert len(res) == len(sample_records)
    assert s.query(TrafficLog).count() == len(res)
    assert s.query(DetectionResult).count() == len(res)
    n_mal = sum(r["is_malicious"] for r in res)
    assert n_mal > 0 and s.query(SecurityAlert).count() == n_mal
    st = queries.statistics(s)
    assert st["total_flows"] == len(res) and st["malicious_flows"] == n_mal
    assert st["normal_flows"] + st["malicious_flows"] == st["total_flows"]
    log = queries.recent_logs(s, 5)[0]
    assert {"timestamp", "src_ip", "dst_ip", "protocol", "attack_category", "threat_level",
            "detection_result"} <= set(log)
    s.close()
