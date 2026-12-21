"""Windowed flow aggregation and feature engineering.

Packets in one time window are grouped into bidirectional flows; each flow
gets statistical features (mean, variance, entropy ...) plus *context*
features describing its source / destination in the same window (fan-out,
fan-in), which is what exposes scans and floods.
"""
import math
from collections import Counter, defaultdict

import numpy as np
import pandas as pd

FEATURES = [
    "n_pkts", "duration", "rate", "bytes_total", "size_mean", "size_std",
    "size_entropy", "payload_entropy", "syn_ratio", "fin_ratio", "rst_ratio",
    "ack_ratio", "psh_ratio", "reply_ratio", "is_tcp", "is_udp", "is_icmp",
    "port_rarity", "iat_mean", "iat_std",
    "src_unique_dports", "src_unique_dsts", "src_flows", "dst_unique_srcs",
    "dst_flows", "src_dst_flows",
]
# subset used for the contextual / rate / rarity components of the score
CONTEXT_COLS = ["src_unique_dports", "src_unique_dsts", "src_flows",
                "dst_unique_srcs", "dst_flows", "src_dst_flows"]
LOG_COLS = ["n_pkts", "bytes_total", "rate", "src_unique_dports",
            "src_unique_dsts", "src_flows", "dst_unique_srcs", "dst_flows",
            "src_dst_flows"]


def shannon(values) -> float:
    """Shannon entropy (bits) of a sequence of hashable values."""
    n = len(values)
    if n == 0:
        return 0.0
    return -sum(c / n * math.log2(c / n) for c in Counter(values).values())


class PortStats:
    """Learned frequency of destination ports in normal traffic."""

    def __init__(self, freq=None, total=1):
        self.freq = freq or {}
        self.total = max(total, 1)

    @classmethod
    def fit(cls, flows_df: pd.DataFrame):
        c = Counter(flows_df["dport"].tolist())
        return cls(dict(c), len(flows_df))

    def rarity(self, port: int) -> float:
        """-log10 P(port); unseen ports get the maximum rarity."""
        f = self.freq.get(int(port), 0)
        return -math.log10((f + 0.5) / (self.total + 1.0))


def flow_key(p: dict) -> tuple:
    """Direction-independent flow key."""
    a, b = (p["src"], p["sport"]), (p["dst"], p["dport"])
    return (p["proto"],) + tuple(sorted([a, b]))


def flow_id(key: tuple) -> str:
    return "{}|{}:{}|{}:{}".format(key[0], *key[1], *key[2])


def build_flows(packets: list[dict], port_stats: PortStats | None = None) -> pd.DataFrame:
    """Aggregate one window of packet records into a flow feature table."""
    port_stats = port_stats or PortStats()
    flows: dict = {}
    for p in packets:
        key = flow_key(p)
        f = flows.get(key)
        if f is None:
            # initiator = higher port (client side); tie -> first packet's src.
            # Keeps direction right even when a flow starts mid-window.
            if p["sport"] >= p["dport"]:
                s_, d_, sp_, dp_ = p["src"], p["dst"], p["sport"], p["dport"]
            else:
                s_, d_, sp_, dp_ = p["dst"], p["src"], p["dport"], p["sport"]
            f = flows[key] = {"src": s_, "dst": d_, "sport": sp_,
                              "dport": dp_, "proto": p["proto"], "pk": [],
                              "fid": flow_id(key)}
        f["pk"].append(p)

    rows = []
    for f in flows.values():
        pk = f["pk"]
        n = len(pk)
        ts = np.array([x["ts"] for x in pk])
        sizes = np.array([x["size"] for x in pk], dtype=float)
        fwd = [x for x in pk if x["src"] == f["src"]]
        flag = lambda bit: sum(1 for x in fwd if x["flags"] & bit) / max(len(fwd), 1)
        iat = np.diff(np.sort(ts)) if n > 1 else np.array([0.0])
        dur = float(ts.max() - ts.min())
        rows.append({
            "flow_id": f["fid"], "ts": float(ts.min()), "src": f["src"], "dst": f["dst"],
            "sport": f["sport"], "dport": f["dport"], "proto": f["proto"],
            "n_pkts": n, "duration": dur,
            "rate": n / max(dur, 1.0),
            "bytes_total": float(sizes.sum()),
            "size_mean": float(sizes.mean()), "size_std": float(sizes.std()),
            "size_entropy": shannon([int(s // 64) for s in sizes]),
            "payload_entropy": float(np.mean([x["pent"] for x in pk])),
            "syn_ratio": flag(0x02), "fin_ratio": flag(0x01),
            "rst_ratio": flag(0x04), "ack_ratio": flag(0x10),
            "psh_ratio": flag(0x08),
            "reply_ratio": sum(1 for x in pk if x["src"] != f["src"]) / n,
            "is_tcp": float(f["proto"] == "tcp"),
            "is_udp": float(f["proto"] == "udp"),
            "is_icmp": float(f["proto"] == "icmp"),
            "port_rarity": port_stats.rarity(f["dport"]),
            "iat_mean": float(iat.mean()), "iat_std": float(iat.std()),
            "_pkts": n,
        })
    df = pd.DataFrame(rows)
    if df.empty:
        return df

    # context features (same window)
    g = df.groupby("src")
    df["src_unique_dports"] = g["dport"].transform("nunique")
    df["src_unique_dsts"] = g["dst"].transform("nunique")
    df["src_flows"] = g["src"].transform("size")
    h = df.groupby("dst")
    df["dst_unique_srcs"] = h["src"].transform("nunique")
    df["dst_flows"] = h["dst"].transform("size")
    df["src_dst_flows"] = df.groupby(["src", "dst", "dport"])["src"].transform("size")
    return df


def to_matrix(df: pd.DataFrame) -> np.ndarray:
    """Feature matrix (log1p on heavy-tailed counts)."""
    X = df[FEATURES].astype(float).copy()
    for c in LOG_COLS:
        X[c] = np.log1p(X[c])
    return X.to_numpy()
