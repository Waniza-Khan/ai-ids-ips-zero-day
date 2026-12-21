"""Forensic report + performance evaluation."""
import json
from pathlib import Path

import pandas as pd

from .logger import verify_log


def _hour(ts):
    return pd.to_datetime(ts, unit="s", utc=True).dt.strftime("%Y-%m-%d %H:00 UTC")


def forensic_summary(flows: pd.DataFrame, stats: dict, log_path) -> dict:
    thr = flows[flows["label"] != "Normal"]
    zd = flows[flows["label"] == "Zero-Day Threat"]
    top = (thr.groupby("src").agg(flagged_flows=("src", "size"),
                                  max_score=("threat_score", "max"),
                                  zero_day_flows=("label", lambda x: int((x == "Zero-Day Threat").sum())),
                                  packets=("_pkts", "sum"))
           .sort_values(["flagged_flows", "max_score"], ascending=False).head(10))
    peak = _hour(thr["ts"]).value_counts().head(5) if len(thr) else pd.Series(dtype=int)
    ok, n, msg = verify_log(log_path)
    return {
        "total_packets_analyzed": int(stats["clean"]["kept"]),
        "packets_received": int(stats["clean"]["total"]),
        "packets_dropped_corrupt_or_non_ip": int(stats["clean"]["total"] - stats["clean"]["kept"]),
        "total_flows": int(len(flows)),
        "total_threats_detected": int(len(thr)),
        "zero_day_anomalies": int(len(zd)),
        "suspicious_flows": int((flows["label"] == "Suspicious").sum()),
        "unique_malicious_ips": int(thr["src"].nunique()),
        "top_malicious_ips": [{"ip": ip, **{k: (float(v) if k == "max_score" else int(v))
                                             for k, v in r.items()}} for ip, r in top.iterrows()],
        "peak_attack_hours": [{"hour": h, "flagged_flows": int(c)} for h, c in peak.items()],
        "actions": {k: int(v) for k, v in flows["action"].value_counts().items()},
        "blocked_ips": len(stats["blocked_ips"]),
        "log_integrity": {"ok": ok, "entries": n, "message": msg},
    }


def write_markdown(summary: dict, path):
    s = summary
    L = ["# Forensic Report — AI IDS/IPS", "",
         "| Metric | Value |", "|---|---|",
         f"| Total packets analyzed | {s['total_packets_analyzed']:,} |",
         f"| Packets dropped (corrupt / non-IP) | {s['packets_dropped_corrupt_or_non_ip']:,} |",
         f"| Total flows scored | {s['total_flows']:,} |",
         f"| Total threats detected (Suspicious + Zero-Day) | {s['total_threats_detected']:,} |",
         f"| Zero-day anomalies | {s['zero_day_anomalies']:,} |",
         f"| Unique malicious source IPs | {s['unique_malicious_ips']:,} |",
         f"| IPs auto-blocked | {s['blocked_ips']:,} |",
         f"| Log integrity | {'VERIFIED' if s['log_integrity']['ok'] else 'FAILED'} "
         f"({s['log_integrity']['entries']:,} entries) |", "",
         "## Top malicious IPs", "",
         "| IP | Flagged flows | Zero-day flows | Max score | Packets |", "|---|---|---|---|---|"]
    for r in s["top_malicious_ips"]:
        L.append(f"| {r['ip']} | {r['flagged_flows']} | {r['zero_day_flows']} | {r['max_score']:.1f} | {r['packets']} |")
    L += ["", "## Peak attack hours", "", "| Hour | Flagged flows |", "|---|---|"]
    L += [f"| {r['hour']} | {r['flagged_flows']} |" for r in s["peak_attack_hours"]]
    L += ["", "## IPS actions taken", "", "| Action | Count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in s["actions"].items()]
    Path(path).write_text("\n".join(L) + "\n")


def period_summary(df: pd.DataFrame) -> dict:
    """Summary for one period (day/week) from scored flows only."""
    thr = df[df["label"] != "Normal"]
    top = (thr.groupby("src").agg(flagged_flows=("src", "size"), max_score=("threat_score", "max"),
                                  zero_day_flows=("label", lambda x: int((x == "Zero-Day Threat").sum())),
                                  packets=("_pkts", "sum"))
           .sort_values(["flagged_flows", "max_score"], ascending=False).head(10))
    peak = _hour(thr["ts"]).value_counts().head(5) if len(thr) else pd.Series(dtype=int)
    return {
        "total_packets_analyzed": int(df["_pkts"].sum()), "packets_received": int(df["_pkts"].sum()),
        "packets_dropped_corrupt_or_non_ip": 0, "total_flows": int(len(df)),
        "total_threats_detected": int(len(thr)),
        "zero_day_anomalies": int((df["label"] == "Zero-Day Threat").sum()),
        "suspicious_flows": int((df["label"] == "Suspicious").sum()),
        "unique_malicious_ips": int(thr["src"].nunique()),
        "top_malicious_ips": [],
        "peak_attack_hours": [{"hour": h, "flagged_flows": int(c)} for h, c in peak.items()],
        "actions": {k: int(v) for k, v in df["action"].value_counts().items()},
        "blocked_ips": int((df["action"] == "BLOCK_IP").sum()),
        "log_integrity": {"ok": True, "entries": 0, "message": "see main report"},
        "_top": top,
    }


def write_periodic(flows: pd.DataFrame, outdir, log_path=None):
    """Daily and weekly forensic reports (UTC) -> reports/periodic/."""
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    dt = pd.to_datetime(flows["ts"], unit="s", utc=True)
    iso = dt.dt.isocalendar()
    groups = {"daily": dt.dt.strftime("%Y-%m-%d"),
              "weekly": iso["year"].astype(str) + "-W" + iso["week"].astype(str).str.zfill(2)}
    written = []
    ok, n, msg = verify_log(log_path) if log_path else (True, 0, "")
    for kind, key in groups.items():
        for name, g in flows.groupby(key):
            sm = period_summary(g)
            top = sm.pop("_top")
            sm["top_malicious_ips"] = [
                {"ip": ip, "flagged_flows": int(r.flagged_flows), "max_score": float(r.max_score),
                 "zero_day_flows": int(r.zero_day_flows), "packets": int(r.packets)}
                for ip, r in top.iterrows()]
            sm["log_integrity"] = {"ok": ok, "entries": n, "message": msg}
            path = out / f"{kind}_{name}.md"
            write_markdown(sm, path)
            txt = path.read_text().replace("# Forensic Report — AI IDS/IPS",
                                           f"# {kind.title()} Forensic Report — {name} (UTC)", 1)
            path.write_text(txt)
            written.append(path)
    return written
