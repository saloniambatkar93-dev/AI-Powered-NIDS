"""Training CLI. Compares Random Forest, Decision Tree, Logistic Regression (+ XGBoost if installed).

    python -m nids.training.train --dataset cic --data-dir data/raw          # real CIC-IDS2017
    python -m nids.training.train --dataset unsw --data-dir data/raw/UNSW_NB15_training-set.csv
    python -m nids.training.train --dataset synthetic                        # DEMO model only

All reported metrics are computed on a held-out test set from your actual run.
Design: train/val/test split -> threshold tuned on VALIDATION (target recall, min false positives)
-> final numbers reported on TEST. A multiclass Random Forest identifies the attack category."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import f1_score

from nids.config import get_settings
from nids.db.models import ModelMetric
from nids.db.session import get_session
from nids.evaluation.evaluate import binary_metrics, multiclass_metrics, select_threshold
from nids.features.feature_schema import FEATURES
from nids.features.selection import top_importances
from nids.preprocessing.cleaner import clean, clean_unsw
from nids.preprocessing.loader import load_cic_ids2017, load_unsw_nb15
from nids.training.registry import save_bundle


def make_models(seed: int, n_estimators: int = 100) -> dict:
    models = {
        "RandomForest": RandomForestClassifier(n_estimators=n_estimators, class_weight="balanced_subsample",
                                               n_jobs=-1, random_state=seed),
        "DecisionTree": DecisionTreeClassifier(class_weight="balanced", random_state=seed),
        "LogisticRegression": make_pipeline(StandardScaler(),
                                            LogisticRegression(class_weight="balanced", max_iter=1000)),
    }
    try:
        from xgboost import XGBClassifier
        models["XGBoost"] = XGBClassifier(n_estimators=200, max_depth=6, n_jobs=-1, random_state=seed,
                                          eval_metric="logloss")
    except ImportError:
        print("  (xgboost not installed - skipping optional model)")
    return models


def run_experiment(X: pd.DataFrame, y_multi: pd.Series, dataset: str, out_path, seed: int = 42,
                   recall_target: float = None, db_url: str = None, reports_dir=None,
                   synthetic: bool = False, n_estimators: int = 100, write_db: bool = True) -> dict:
    recall_target = recall_target or get_settings().recall_target
    y_multi = y_multi.astype(str).to_numpy()
    y_bin = (y_multi != "Normal").astype(int)
    strat = y_multi if pd.Series(y_multi).value_counts().min() >= 5 else y_bin

    idx_tr, idx_te = train_test_split(np.arange(len(X)), test_size=0.2, stratify=strat, random_state=seed)
    idx_fit, idx_val = train_test_split(idx_tr, test_size=0.15, stratify=strat[idx_tr], random_state=seed)
    Xf, Xv, Xt = X.iloc[idx_fit], X.iloc[idx_val], X.iloc[idx_te]
    print(f"Split -> fit {len(Xf):,} | validation {len(Xv):,} | test {len(Xt):,}")

    results, fitted = {}, {}
    for name, model in make_models(seed, n_estimators).items():
        print(f"Training {name} ...")
        model.fit(Xf, y_bin[idx_fit])
        sv = model.predict_proba(Xv)[:, 1]
        thr = select_threshold(y_bin[idx_val], sv, recall_target)
        st = model.predict_proba(Xt)[:, 1]
        results[name] = {
            "threshold": thr,
            "val_f1": float(f1_score(y_bin[idx_val], (sv >= thr).astype(int), zero_division=0)),
            "test_tuned": binary_metrics(y_bin[idx_te], (st >= thr).astype(int), st),
            "test_default_0.5": binary_metrics(y_bin[idx_te], (st >= 0.5).astype(int), st),
        }
        fitted[name] = model
    best = max(results, key=lambda n: results[n]["val_f1"])   # selected on validation, never on test
    print(f"Selected model (best validation F1): {best}")

    print("Training multiclass attack-category model ...")
    multi = RandomForestClassifier(n_estimators=n_estimators, class_weight="balanced_subsample",
                                   n_jobs=-1, random_state=seed)
    multi.fit(X.iloc[idx_tr], y_multi[idx_tr])
    labels = sorted(set(y_multi))
    mm = multiclass_metrics(y_multi[idx_te], multi.predict(Xt), labels)

    version = f"{dataset}-{best}-{datetime.now(timezone.utc):%Y%m%d%H%M%S}"
    meta = {"dataset": dataset, "version": version, "selected_model": best, "synthetic": synthetic,
            "sklearn_version": sklearn.__version__, "n_rows": int(len(X)), "recall_target": recall_target,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "top_features": top_importances(multi, list(X.columns))}
    bundle = {"binary_model": fitted[best], "threshold": results[best]["threshold"], "multi_model": multi,
              "features": list(X.columns), "classes": list(multi.classes_), "meta": meta}
    save_bundle(bundle, out_path)

    summary = {"meta": meta, "binary": results, "multiclass": mm}
    rdir = Path(reports_dir or get_settings().reports_dir)
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / f"metrics_{dataset}.json").write_text(json.dumps(summary, indent=2, default=str))

    if write_db:
        s = get_session(db_url)
        for name, r in results.items():
            m = r["test_tuned"]
            s.add(ModelMetric(dataset=dataset, task="binary", model_name=name, accuracy=m["accuracy"],
                              precision=m["precision"], recall=m["recall"], f1=m["f1"], roc_auc=m["roc_auc"],
                              confusion_matrix=json.dumps(m["confusion_matrix"]), is_selected=(name == best),
                              notes=json.dumps({"threshold": r["threshold"], "val_f1": r["val_f1"],
                                                "fpr": m["false_positive_rate"],
                                                "recall_at_0.5": r["test_default_0.5"]["recall"],
                                                "synthetic": synthetic})))
        s.add(ModelMetric(dataset=dataset, task="multiclass", model_name="RandomForest",
                          accuracy=mm["accuracy"], precision=mm["precision"], recall=mm["recall"], f1=mm["f1"],
                          confusion_matrix=json.dumps(mm["confusion_matrix"]), is_selected=True,
                          notes=json.dumps({"labels": mm["labels"], "per_class": mm["per_class"],
                                            "synthetic": synthetic})))
        s.commit()
        s.close()
    print_summary(summary)
    return summary


def print_summary(sm: dict):
    print("\n=== Binary detection (test set, tuned threshold) ===")
    print(f"{'model':<20}{'acc':>8}{'prec':>8}{'recall':>8}{'f1':>8}{'FPR':>8}{'AUC':>8}{'thr':>8}")
    for n, r in sm["binary"].items():
        m = r["test_tuned"]
        auc = f"{m['roc_auc']:.4f}" if m["roc_auc"] is not None else "  n/a"
        print(f"{n:<20}{m['accuracy']:>8.4f}{m['precision']:>8.4f}{m['recall']:>8.4f}{m['f1']:>8.4f}"
              f"{m['false_positive_rate']:>8.4f}{auc:>8}{r['threshold']:>8.3f}")
    print("\n=== Multiclass per-class recall (test set) ===")
    for c, v in sm["multiclass"]["per_class"].items():
        flag = "  <-- few test samples, unreliable" if v["unreliable"] else ""
        print(f"{c:<14} recall={v['recall']:.3f} precision={v['precision']:.3f} support={v['support']}{flag}")
    if sm["meta"]["synthetic"]:
        print("\nNOTE: SYNTHETIC demo data. These numbers say nothing about real-world detection quality.")


def train_synthetic(out_path, n_per_class: int = 800, seed: int = 42, db_url=None, reports_dir=None,
                    n_estimators: int = 100, write_db: bool = True) -> dict:
    from nids.monitoring.simulator import make_labeled_flows
    df, _ = clean(make_labeled_flows(n_per_class, seed))
    return run_experiment(df[FEATURES], df["Category"], "synthetic-demo", out_path, seed, db_url=db_url,
                          reports_dir=reports_dir, synthetic=True, n_estimators=n_estimators, write_db=write_db)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", choices=["cic", "unsw", "synthetic"], default="synthetic")
    ap.add_argument("--data-dir", default="data/raw")
    ap.add_argument("--out", default=None)
    ap.add_argument("--max-benign", type=int, default=None, help="downsample BENIGN rows (speed)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--n-estimators", type=int, default=100)
    a = ap.parse_args()
    out = a.out or str(get_settings().model_path)

    if a.dataset == "synthetic":
        print("Training DEMO model on synthetic traffic (for trying the platform without a dataset).")
        train_synthetic(out, seed=a.seed, n_estimators=a.n_estimators)
    elif a.dataset == "cic":
        df = load_cic_ids2017(a.data_dir, a.max_benign, a.seed)
        df, rep = clean(df)
        print("Cleaning report:", rep)
        print(df["Category"].value_counts().to_string())
        run_experiment(df[FEATURES], df["Category"], "CIC-IDS2017", out, a.seed, n_estimators=a.n_estimators)
    else:
        df, rep = clean_unsw(load_unsw_nb15(a.data_dir))
        print("Cleaning report:", rep)
        y = df["attack_cat"]
        X = pd.get_dummies(df.drop(columns=["attack_cat", "label"]), columns=[c for c in ("proto", "service", "state") if c in df.columns]).astype(float)
        out_unsw = out.replace(".joblib", "_unsw.joblib")
        print(f"UNSW-NB15 model saved separately to {out_unsw} (analysis only; its features cannot be built from raw packets).")
        run_experiment(X, y, "UNSW-NB15", out_unsw, a.seed, n_estimators=a.n_estimators)


if __name__ == "__main__":
    main()
