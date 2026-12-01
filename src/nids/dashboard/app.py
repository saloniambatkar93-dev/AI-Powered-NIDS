"""Streamlit dashboard.   streamlit run src/nids/dashboard/app.py   (API must be running)"""
import os
import time

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

API = os.getenv("NIDS_API_URL", "http://127.0.0.1:8000")
SEV_COLORS = {"Low": "#2ecc71", "Medium": "#f1c40f", "High": "#e67e22", "Critical": "#e74c3c"}

st.set_page_config(page_title="NIDS Dashboard", page_icon="🛡️", layout="wide")


def api_get(path, **params):
    try:
        r = requests.get(f"{API}{path}", params=params, timeout=15)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"API error on {path}: {e}")
        return None


def api_post(path, payload):
    try:
        r = requests.post(f"{API}{path}", json=payload, timeout=60)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        detail = getattr(getattr(e, "response", None), "text", "")
        st.error(f"API error on {path}: {e} {detail}")
        return None


st.sidebar.title("🛡️ AI-Powered NIDS")
page = st.sidebar.radio("Section", ["Overview", "Live Monitoring", "Threat Intelligence", "Analytics",
                                    "Security Logs", "Reports"])
health = api_get("/health")
if health:
    st.sidebar.success("API online" if health["model_loaded"] else "API online - NO MODEL (train one first)")
    st.sidebar.caption("Detection only. Traffic is never blocked.")
stats = api_get("/statistics") or {}

if page == "Overview":
    st.header("Overview")
    c = st.columns(4)
    c[0].metric("Flows analysed", stats.get("total_flows", 0))
    c[1].metric("Normal", stats.get("normal_flows", 0))
    c[2].metric("Malicious", stats.get("malicious_flows", 0))
    c[3].metric("Attack detection %", f"{stats.get('attack_detection_percent', 0)}%")
    perf = api_get("/model-performance") or []
    sel = [p for p in perf if p["is_selected"] and p["task"] == "binary"]
    if sel:
        p = sel[0]
        st.subheader(f"Active model: {p['model_name']} ({p['dataset']})")
        if p["notes"].get("synthetic"):
            st.warning("This is a DEMO model trained on synthetic traffic. Train on CIC-IDS2017 for real evaluation.")
        m = st.columns(4)
        m[0].metric("Recall", f"{p['recall']:.4f}")
        m[1].metric("Precision", f"{p['precision']:.4f}")
        m[2].metric("F1", f"{p['f1']:.4f}")
        m[3].metric("ROC-AUC", f"{p['roc_auc']:.4f}" if p["roc_auc"] is not None else "n/a")
    if perf:
        st.dataframe(pd.DataFrame([{k: p[k] for k in ("dataset", "task", "model_name", "accuracy", "precision",
                                                       "recall", "f1", "roc_auc", "is_selected")} for p in perf]),
                     use_container_width=True)

elif page == "Live Monitoring":
    st.header("Live Monitoring (simulated traffic)")
    st.caption("Simulated flows pass through the same feature contract and model as live capture.")
    a, b = st.columns(2)
    scenario = a.selectbox("Scenario", ["mixed", "Normal", "DoS", "DDoS", "PortScan", "BruteForce", "Botnet"])
    count = b.slider("Flows per batch", 10, 500, 60)
    auto = st.checkbox("Auto-run a batch every 3 seconds")
    if st.button("Analyze simulated traffic") or auto:
        res = api_post("/analyze-traffic", {"simulate": {"scenario": scenario, "count": count}})
        if res:
            st.success(f"Analyzed {res['analyzed']} flows: {res['malicious']} suspicious, {res['normal']} normal")
            df = pd.DataFrame(res["results"])
            st.dataframe(df[["src_ip", "dst_ip", "protocol", "is_malicious", "attack_category", "severity",
                             "malicious_probability", "true_label"]].head(200), use_container_width=True)
        if auto:
            time.sleep(3)
            st.rerun()
    st.subheader("Latest alerts")
    al = api_get("/alerts", limit=15)
    if al:
        st.dataframe(pd.DataFrame(al).drop(columns=["id", "message"]), use_container_width=True)

elif page == "Threat Intelligence":
    st.header("Threat Intelligence")
    c1, c2 = st.columns(2)
    if stats.get("by_category"):
        c1.plotly_chart(px.pie(names=list(stats["by_category"]), values=list(stats["by_category"].values()),
                               title="Attack categories"), use_container_width=True)
    sev = stats.get("by_severity", {})
    if any(sev.values()):
        c2.plotly_chart(px.bar(x=list(sev), y=list(sev.values()), color=list(sev), color_discrete_map=SEV_COLORS,
                               title="Alerts by threat severity", labels={"x": "Severity", "y": "Alerts"}),
                        use_container_width=True)
    st.subheader("Suspicious source IPs")
    if stats.get("top_sources"):
        st.dataframe(pd.DataFrame(stats["top_sources"]), use_container_width=True)
    else:
        st.info("No alerts yet. Run simulated traffic in Live Monitoring.")

elif page == "Analytics":
    st.header("Analytics")
    logs = pd.DataFrame(api_get("/traffic-logs", limit=5000) or [])
    if logs.empty:
        st.info("No traffic analysed yet.")
    else:
        logs["timestamp"] = pd.to_datetime(logs["timestamp"])
        c1, c2 = st.columns(2)
        c1.plotly_chart(px.pie(logs, names="detection_result", title="Traffic distribution"), use_container_width=True)
        c2.plotly_chart(px.histogram(logs, x="protocol", color="detection_result", title="Protocol distribution"),
                        use_container_width=True)
        mal = logs[logs["detection_result"] == "Malicious"]
        if not mal.empty:
            st.plotly_chart(px.histogram(mal, x="attack_category", title="Attack frequency"), use_container_width=True)
        trend = logs.set_index("timestamp").resample("1min")["detection_result"].apply(
            lambda s: (s == "Malicious").sum()).reset_index(name="malicious_flows")
        st.plotly_chart(px.line(trend, x="timestamp", y="malicious_flows", markers=True, title="Detection trend (per minute)"),
                        use_container_width=True)

elif page == "Security Logs":
    st.header("Security Logs")
    logs = pd.DataFrame(api_get("/traffic-logs", limit=1000) or [])
    if logs.empty:
        st.info("No logs yet.")
    else:
        only = st.checkbox("Show only malicious", value=False)
        if only:
            logs = logs[logs["detection_result"] == "Malicious"]
        st.dataframe(logs, use_container_width=True)

else:
    st.header("Reports")
    st.caption("Reports are generated from the stored detection history.")
    for label, path, name, mime in [("Download CSV logs", "/reports/csv", "nids_logs.csv", "text/csv"),
                                    ("Download PDF report", "/reports/pdf", "nids_report.pdf", "application/pdf")]:
        try:
            r = requests.get(f"{API}{path}", timeout=30)
            r.raise_for_status()
            st.download_button(label, r.content, file_name=name, mime=mime)
        except Exception as e:
            st.error(f"{label}: {e}")
