"""Performance metrics against ground-truth labels (evaluation only)."""
import json

import numpy as np
from sklearn.metrics import roc_auc_score
import pandas as pd

from .logger import verify_log


def evaluate(flows: pd.DataFrame, labels: dict, stats: dict, log_path) -> dict:
    df = flows.copy()
    df["truth"] = df["src"].map(labels).fillna("normal")
    atk = df["truth"] != "normal"
    pred = df["label"] != "Normal"
    tp, fp = int((pred & atk).sum()), int((pred & ~atk).sum())
    tn, fn = int((~pred & ~atk).sum()), int((~pred & atk).sum())
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    per = {}
    for t, g in df[atk].groupby("truth"):
        per[t] = {"flows": int(len(g)), "flow_detection_rate": round(float((g["label"] != "Normal").mean()), 4),
                  "ips_mitigated_rate": round(float((g["action"] != "ALLOW").mean()), 4),
                  "mean_score": round(float(g["threat_score"].mean()), 1)}
    # attacker-level: was each attacker host ever detected?
    hosts = df[atk].groupby("src")["label"].apply(lambda x: (x != "Normal").any())
    ok, n, _ = verify_log(log_path)
    return {
        "confusion": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "detection_accuracy": round((tp + tn) / len(df), 4),
        "precision": round(prec, 4), "recall": round(rec, 4),
        "f1": round(2 * prec * rec / max(prec + rec, 1e-9), 4),
        "false_positive_rate": round(fp / max(fp + tn, 1), 4),
        "true_zero_day_detection_rate": round(rec, 4),
        "macro_recall_per_attack_type": round(float(np.mean([v["flow_detection_rate"] for v in per.values()])), 4),
        "attacker_ips_detected": f"{int(hosts.sum())}/{len(hosts)}",
        "roc_auc": round(float(roc_auc_score(atk, df["threat_score"])), 4),
        "per_attack": per,
        "processing_speed_pps": round(stats["packets_per_sec"], 1),
        "avg_response_ms": round(stats["avg_response_ms"], 3),
        "mitigated_packets_after_block": stats["mitigated_pkts"],
        "log_integrity": {"ok": ok, "entries": n},
        "model": stats["model"],
    }
