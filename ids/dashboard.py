"""Dashboard data builder.

The page itself (dashboard/index.html + assets/) is static. This module only
writes dashboard/assets/data.js with the real results of the latest run:
metrics, forensic summary, timeline, sample threat events and score presets.
"""
import json

import numpy as np
import pandas as pd

from .config import CFG, ROOT


def _timeline(flows: pd.DataFrame):
    d = flows.copy()
    d["bin"] = (d["ts"] // 600 * 600).astype(int)
    g = d.groupby("bin")
    out = pd.DataFrame({
        "flows": g.size(),
        "flagged": g["label"].apply(lambda x: int((x != "Normal").sum())),
        "max": g["threat_score"].max(),
    }).reset_index()
    return [[int(r.bin), int(r.flows), int(r.flagged), float(r.max)] for r in out.itertuples()]


def _events(flows: pd.DataFrame, labels: dict, n=110):
    thr = flows[flows["label"] != "Normal"].sort_values("ts")
    truth = thr["src"].map(labels).fillna("normal")
    keep = set(thr[truth.isin(["port_scan", "ssh_bruteforce", "dns_tunneling",
                               "data_exfiltration", "c2_beacon"])].index)
    rest = thr.drop(index=list(keep))
    step = max(len(rest) // max(n - len(keep), 1), 1)
    keep |= set(rest.index[::step])
    ev = thr.loc[sorted(keep, key=lambda i: thr.loc[i, "ts"])]
    # thin out very long runs from the same source so the feed stays varied
    ev = ev.groupby("src", sort=False).head(14).sort_values("ts").head(n + 40)
    return [{"ts": float(r.ts), "src": r.src, "dst": r.dst, "proto": r.proto,
             "dport": int(r.dport), "score": float(r.threat_score), "label": r.label,
             "action": r.action, "p": round(float(r.p_abnormal), 4)} for r in ev.itertuples()]


def _presets(flows: pd.DataFrame, labels: dict):
    t = flows["src"].map(labels).fillna("normal")
    names = {"normal": "Normal traffic", "port_scan": "Port scan", "syn_flood": "SYN flood",
             "ssh_bruteforce": "SSH brute force", "dns_tunneling": "DNS tunnelling",
             "data_exfiltration": "Data exfiltration", "c2_beacon": "C2 beacon"}
    out = []
    for k, label in names.items():
        g = flows[t == k]
        if g.empty:
            continue
        out.append({"key": k, "name": label, "A": round(float(g.s_anom.mean()), 3),
                    "C": round(float(g.s_ctx.mean()), 3), "R": round(float(g.s_rate.mean()), 3),
                    "P": round(float(g.s_rare.mean()), 3),
                    "score": round(float(g.threat_score.mean()), 1)})
    return out


def build(metrics: dict, summary: dict, flows: pd.DataFrame | None = None,
          labels: dict | None = None, path=None):
    flows = flows if flows is not None else pd.read_csv(ROOT / "output" / "flows_scored.csv")
    labels = labels or json.loads((ROOT / "data" / "labels.json").read_text())
    data = {
        "metrics": metrics, "summary": summary,
        "timeline": _timeline(flows), "events": _events(flows, labels),
        "presets": _presets(flows, labels),
        "config": {"w": [CFG.w_anomaly, CFG.w_context, CFG.w_rate, CFG.w_rarity],
                   "suspicious": CFG.suspicious_threshold, "zero_day": CFG.zero_day_threshold,
                   "block": CFG.block_threshold},
        "totals": {"flows": int(len(flows)), "packets": int(summary["total_packets_analyzed"])},
    }
    path = path or ROOT / "dashboard" / "assets" / "data.js"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("window.IDS_DATA = " + json.dumps(data, separators=(",", ":")) + ";\n")
    return path
