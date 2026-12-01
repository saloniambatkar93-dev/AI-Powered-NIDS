import pytest
from fastapi.testclient import TestClient

from nids.features.feature_schema import FEATURES
from nids.monitoring.simulator import simulate_records


@pytest.fixture()
def client(env):
    from nids.api.main import app
    return TestClient(app)


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["model_loaded"] is True


def test_predict_normal_and_malicious(client):
    n = simulate_records("Normal", 5, 7)
    m = simulate_records("PortScan", 5, 7)
    assert sum(client.post("/predict", json={"features": r["features"]}).json()["is_malicious"] for r in n) <= 1
    assert sum(client.post("/predict", json={"features": r["features"]}).json()["is_malicious"] for r in m) >= 4


def test_predict_invalid_input(client):
    assert client.post("/predict", json={"features": {"Flow Duration": 1}}).status_code == 422
    assert client.post("/predict", json={}).status_code == 422
    bad = {f: 1.0 for f in FEATURES}
    bad["Bogus"] = 1.0
    assert client.post("/predict", json={"features": bad}).status_code == 422
    assert client.post("/predict", json={"features": {**{f: 1.0 for f in FEATURES}, "Flow Duration": "abc"}}).status_code == 422


def test_analyze_traffic_validation(client):
    assert client.post("/analyze-traffic", json={}).status_code == 422
    assert client.post("/analyze-traffic", json={"flows": []}).status_code == 422
    both = {"flows": [{"features": {}}], "simulate": {"count": 5}}
    assert client.post("/analyze-traffic", json=both).status_code == 422
    assert client.post("/analyze-traffic", json={"simulate": {"count": 0}}).status_code == 422
    bad_ip = {"flows": [{"src_ip": "not-an-ip", "features": {f: 1.0 for f in FEATURES}}]}
    assert client.post("/analyze-traffic", json=bad_ip).status_code == 422


def test_full_flow_alerts_logs_stats_reports(client):
    r = client.post("/analyze-traffic", json={"simulate": {"scenario": "mixed", "count": 60, "seed": 5}})
    assert r.status_code == 200
    body = r.json()
    assert body["analyzed"] == body["malicious"] + body["normal"] > 0
    alerts = client.get("/alerts").json()
    assert len(alerts) == body["malicious"]
    assert {"timestamp", "src_ip", "dst_ip", "attack_category", "severity"} <= set(alerts[0])
    assert all(a["severity"] in {"Low", "Medium", "High", "Critical"} for a in alerts)
    assert client.get("/alerts", params={"severity": "bogus"}).status_code == 422
    assert len(client.get("/traffic-logs", params={"limit": 10}).json()) == 10
    st = client.get("/statistics").json()
    assert st["total_flows"] == body["analyzed"]
    assert client.get("/model-performance").status_code == 200
    assert client.get("/reports/csv").text.startswith("timestamp")
    assert client.get("/reports/pdf").content[:4] == b"%PDF"


def test_analyze_explicit_flow_with_ips(client):
    rec = simulate_records("DoS", 1, 3)[0]
    payload = {"flows": [{"src_ip": rec["src_ip"], "dst_ip": rec["dst_ip"], "protocol": "TCP",
                          "src_port": rec["src_port"], "dst_port": rec["dst_port"], "features": rec["features"]}]}
    r = client.post("/analyze-traffic", json=payload)
    assert r.status_code == 200 and r.json()["results"][0]["src_ip"] == rec["src_ip"]


def test_no_model_returns_503(monkeypatch, tmp_path):
    monkeypatch.setenv("NIDS_MODEL_PATH", str(tmp_path / "missing.joblib"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'x.db'}")
    from nids.api.main import app
    c = TestClient(app)
    assert c.post("/predict", json={"features": {f: 1.0 for f in FEATURES}}).status_code == 503
    assert c.get("/health").json()["model_loaded"] is False
