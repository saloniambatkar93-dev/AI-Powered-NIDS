"""Metrics. Every number is computed from real predictions; nothing is hardcoded."""
from typing import Optional

import numpy as np
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score, roc_curve)


def binary_metrics(y_true, y_pred, y_score: Optional[np.ndarray] = None) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    auc = None
    if y_score is not None and len(set(y_true)) == 2:
        auc = float(roc_auc_score(y_true, y_score))
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "roc_auc": auc,
        "confusion_matrix": cm.tolist(),   # [[TN, FP], [FN, TP]]
    }


def select_threshold(y_true, score, target_recall: float = 0.98) -> float:
    """Among thresholds reaching the recall target, pick the one with the lowest false-positive rate.
    If the target is unreachable, fall back to the Youden-J optimum (tpr - fpr)."""
    fpr, tpr, thr = roc_curve(y_true, score)
    ok = np.where((tpr >= target_recall) & np.isfinite(thr))[0]
    idx = int(ok[np.argmin(fpr[ok])]) if len(ok) else int(np.argmax(np.where(np.isfinite(thr), tpr - fpr, -1)))
    return float(min(max(thr[idx], 1e-6), 1.0))


def multiclass_metrics(y_true, y_pred, labels, min_support: int = 30) -> dict:
    rep = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)
    per_class = {l: {"precision": rep[l]["precision"], "recall": rep[l]["recall"], "f1": rep[l]["f1-score"],
                     "support": int(rep[l]["support"]), "unreliable": rep[l]["support"] < min_support}
                 for l in labels}
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(rep["macro avg"]["precision"]),
        "recall": float(rep["macro avg"]["recall"]),
        "f1": float(rep["macro avg"]["f1-score"]),
        "per_class": per_class,
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
        "labels": list(labels),
    }
