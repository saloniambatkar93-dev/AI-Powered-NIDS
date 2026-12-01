# AI-Powered Network Intrusion Detection System (NIDS)
Intelligent network traffic monitoring and threat detection. **Educational and defensive use only.**
The system **detects and alerts; it never blocks traffic.** Capture packets only on networks you own or are authorized to monitor.

## 1. Introduction
A Python platform that turns network packets into flow records, classifies each flow as normal or malicious with machine learning, names the attack category, scores severity, stores everything in a database and shows it on a Streamlit dashboard through a FastAPI backend.

## 2. Problem statement
Signature-based IDS tools miss new or modified attacks and need constant rule updates. Teams also drown in alerts without prioritisation.

## 3. Objectives
Detect DoS, DDoS, port scans, brute force, botnet and web-attack traffic; keep recall high while controlling false positives; give each alert an explainable severity; provide a dashboard, logs and exportable reports.

## 4. Existing system limitations
Signature rules miss unseen attacks; many ML-IDS demos train on dataset CSV columns that cannot be produced from live packets, so they only work offline; most report accuracy only, which hides weak recall on rare attacks.

## 5. Proposed solution
A **feature contract** (`feature_schema.py`): the model trains only on 32 CIC-IDS2017 features that can be computed from raw packets. The Scapy flow aggregator and the simulator emit exactly those features, so live traffic is compatible with the trained model. A validation check at the model boundary rejects mismatches.

## 6. Research gap
Offline-accurate models are rarely deployable on live packets. This project closes the loop (packets -> flows -> same features -> model) and reports per-class recall and false-positive rate honestly.

## 7. System architecture
```mermaid
flowchart LR
    A[Live Scapy capture / Simulated replay] --> B[Flow Aggregator]
    B --> C[Feature Extractor<br/>feature_schema contract]
    C --> D[Detector: binary model + category model]
    D --> E[Severity + Alert Engine]
    E --> F[(SQLite / PostgreSQL)]
    F --> G[FastAPI]
    G --> H[Streamlit Dashboard]
    G --> I[CSV / PDF Reports]
```

## 8. Technology stack
Python, scikit-learn (Random Forest, Decision Tree, Logistic Regression, optional XGBoost), Scapy, FastAPI, Streamlit, Plotly, Pandas/NumPy, SQLAlchemy (SQLite default, PostgreSQL optional), Joblib, ReportLab, Pytest, Docker.

## 9. Machine learning workflow
```mermaid
flowchart TD
    A[Load CIC-IDS2017 CSVs] --> B[Strip columns, fix corrupted labels]
    B --> C[Keep 32 packet-compatible features]
    C --> D[Replace inf/NaN, drop missing, drop duplicates]
    D --> E[Stratified split: fit / validation / test]
    E --> F[Train RF, DT, LR, optional XGBoost]
    F --> G[Tune threshold on validation:<br/>target recall, lowest FPR]
    G --> H[Select best model by validation F1]
    H --> I[Report on untouched test set]
    I --> J[Save Joblib bundle + metrics to DB/JSON]
```
Details: duplicates are removed **before** splitting (no leakage); IPs, Flow ID, Timestamp and Source Port are never used; `class_weight` handles imbalance; LR is scaled with `StandardScaler`, tree models are not; a multiclass Random Forest names the attack category; classes with fewer than 30 test samples are flagged "unreliable" (Heartbleed, Infiltration).

## 10. Network intrusion detection workflow
```mermaid
flowchart TD
    P[Packet] --> Q{TCP/UDP over IP?}
    Q -- no --> X[Ignore]
    Q -- yes --> R[Add to bidirectional flow]
    R --> S{Flow ended? RST / 2 FINs / idle timeout}
    S -- no --> R
    S -- yes --> T[Compute 32 features]
    T --> U[validate_vector]
    U --> V{malicious probability >= threshold?}
    V -- no --> W[Log as Normal]
    V -- yes --> Y[Predict category]
    Y --> Z[Severity score -> Low/Medium/High/Critical]
    Z --> AA[Store alert + show on dashboard]
```

## 11. Dataset information
- **CIC-IDS2017** (Canadian Institute for Cybersecurity): download the *MachineLearningCVE* CSVs into `data/raw/`. Used for the deployable model.
- **UNSW-NB15**: download `UNSW_NB15_training-set.csv`. Trained as a **separate, analysis-only** model, because its features (e.g. `sbytes`, `ct_srv_src`) cannot be built from raw packets. Datasets are never mixed.
- No dataset is bundled. `--dataset synthetic` builds a small **synthetic** demo set for trying the platform; its metrics are not real-world results.

## 12. Features (32, from `src/nids/features/feature_schema.py`)
Destination Port; Flow Duration (microseconds); fwd/bwd packet counts; fwd/bwd total payload length; fwd/bwd packet length max/min/mean/std; Flow Bytes/s; Flow Packets/s; Flow IAT mean/std/max/min; FIN/SYN/RST/PSH/ACK/URG flag counts; min/max/mean/std packet length; Init_Win_bytes forward/backward. Lengths are transport payload bytes; sample standard deviation is used.

**Severity** = `0.5 * category weight + 0.3 * model confidence + 0.2 * min(1, flows from same source in last 60s / 50)`; Low < 0.40, Medium < 0.60, High < 0.80, Critical >= 0.80.

## 13. API (Swagger UI at http://127.0.0.1:8000/docs)
| Method | Path | Purpose |
|---|---|---|
| GET | /health | API, DB and model status |
| POST | /predict | classify one feature vector (`{"features": {...32 values...}}`), nothing stored |
| POST | /analyze-traffic | body has exactly one of `flows` (list) or `simulate` (`{"scenario","count","seed"}`); stores logs and alerts |
| GET | /alerts | `?limit=&severity=Low\|Medium\|High\|Critical` |
| GET | /traffic-logs | `?limit=&offset=` |
| GET | /statistics | totals, categories, protocols, severities, top source IPs |
| GET | /model-performance | stored metrics from training runs |
| GET | /reports/csv, /reports/pdf | exportable reports |

## 14. Installation (Windows, PowerShell, VS Code)
```powershell
cd nids
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
pip install -e .
copy .env.example .env
```
Optional: `pip install xgboost` for the extra comparison model. Live capture also needs **Npcap** (npcap.com) and an Administrator terminal.

## 15. Execution
```powershell
# A) Quick demo without a dataset (SYNTHETIC demo model)
python -m nids.training.train --dataset synthetic

# B) Real training on CIC-IDS2017 (put the CSVs in data\raw first)
python -m nids.training.train --dataset cic --data-dir data/raw
#    low on RAM / want speed:  add  --max-benign 300000
# Optional separate UNSW-NB15 analysis model
python -m nids.training.train --dataset unsw --data-dir data/raw/UNSW_NB15_training-set.csv

# Terminal 1: backend       |  Terminal 2: dashboard
uvicorn nids.api.main:app --reload
streamlit run src/nids/dashboard/app.py

# Optional live capture (authorized networks only, Administrator PowerShell)
python -m nids.monitoring.live_capture --iface "Wi-Fi" --duration 60 --i-am-authorized
```
Dashboard: http://localhost:8501. Use **Live Monitoring -> Analyze simulated traffic**. Docker: `docker compose up --build` (train a model first so `models/nids_model.joblib` exists).
Training prints the full metrics table, saves `models/nids_model.joblib`, `reports/metrics_<dataset>.json` and writes the **ModelMetrics** table.

## 16. Testing
```powershell
python -m pytest -q
```
22 tests cover preprocessing, feature math (hand-checked), Scapy conversion, aggregator, model prediction on normal and malicious flows, API endpoints, invalid input, alert generation, severity and database operations. The model tests use a small **synthetic** fixture, so they verify pipeline mechanics, not real-world detection quality.

## 17. Screenshots
Add your own after running: `docs/screenshots/overview.png`, `live.png`, `threats.png`, `analytics.png`.

## 18. Limitations
- Features are CICFlowMeter-*compatible*, not byte-identical: flow-termination rules and some edge cases differ slightly, so a model trained on CIC-IDS2017 may behave differently on your live network. Validate with Wireshark and expect to retrain on traffic from your own environment.
- CIC-IDS2017 is a lab dataset (2017 attacks); results do not guarantee detection of current attacks. Benchmarks on it are often over-optimistic.
- Rare classes (Heartbleed, Infiltration) have too few samples for reliable metrics.
- Flow-based detection sees a flow only after it ends; encrypted payloads are not inspected; alert-engine state is in memory per process.
- Zeek integration and the deep-learning module are not implemented.

## 19. Future scope
Zeek log ingestion; LSTM/autoencoder anomaly module; online retraining; PostgreSQL + auth on the API; email/Slack notifications; SHAP explanations on alerts.

## Folder structure
```
src/nids/{config.py, preprocessing/, features/, training/, evaluation/, monitoring/, detection/, api/, db/, reports/, dashboard/}
tests/  data/{raw,processed,sample}/  models/  reports/  docs/
```
