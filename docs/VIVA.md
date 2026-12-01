# Viva guide

**Why not feed Scapy packet fields straight into a CIC-IDS2017 model?** CIC-IDS2017 rows are *flows* computed by CICFlowMeter. We aggregate packets into bidirectional flows and compute the same statistics with the same units, using only the 32 features reproducible from packets (`feature_schema.py`).

**Why Random Forest?** Handles non-linear, mixed-scale tabular data, robust to noise, gives feature importances. We still compare against Decision Tree and Logistic Regression (and XGBoost if installed) and select by validation F1.

**Why not just accuracy?** CIC-IDS2017 is dominated by benign traffic. Accuracy hides missed attacks. We report precision, recall, F1, FPR, ROC-AUC, the confusion matrix and per-class recall.

**How is the threshold chosen?** On the validation set: among thresholds reaching the target recall (default 0.98), pick the one with the lowest false-positive rate. Final numbers come from the untouched test set.

**What is data leakage and how is it avoided?** Duplicates are removed before splitting; IPs, timestamps, Flow ID and source port are not features; the model is selected on validation, not test.

**How is severity computed?** A transparent formula: category weight, model confidence, and recent flow rate from the same source (see README section 12).

**Why detection only?** Automatic blocking risks outages from false positives; this project is limited to monitoring and alerting.

**What are the limitations?** Lab dataset, approximate CICFlowMeter equivalence, rare-class unreliability, synthetic demo mode is not a benchmark.
