"""Weighted threat-scoring model (0-100) and 3-class decision.

score = 100 * ( w_a*A + w_c*C + w_r*R + w_p*P )
  A  anomaly magnitude  : max( sigmoid of ML score relative to normal q50..q99,
                               context C )  -- flow-shape OR host-behaviour anomaly
  C  context            : fan-out / fan-in of the source/destination
  R  request rate       : z-score of flow rate vs normal
  P  rarity             : rare destination port / unusual payload entropy
Each of C,R,P = clip((z-2)/4, 0, 1) on z-scores vs. NORMAL traffic.
"""
import numpy as np
import pandas as pd

from .config import CFG, Config
from .features import CONTEXT_COLS


def _g(z):
    return np.clip((np.asarray(z) - 2.0) / 4.0, 0.0, 1.0)


def _z(det, col, series, log=True):
    m, s = det.norm_stats[col]
    v = np.log1p(series.astype(float)) if log else series.astype(float)
    return (v - m) / s


def classify(score: float, cfg: Config = CFG) -> str:
    if score >= cfg.zero_day_threshold:
        return "Zero-Day Threat"
    if score >= cfg.suspicious_threshold:
        return "Suspicious"
    return "Normal"


def score_flows(det, df: pd.DataFrame, cfg: Config = CFG) -> pd.DataFrame:
    if df.empty:
        return df.assign(anomaly=[], p_abnormal=[], threat_score=[], label=[])
    out = df.copy()
    a = det.raw_anomaly(out)
    spread = max(det.q99 - det.q50, 1e-6)
    A = 1.0 / (1.0 + np.exp(-3.0 * (a - det.q99) / spread))
    C = np.max([_g(_z(det, c, out[c])) for c in CONTEXT_COLS], axis=0)
    R = _g(_z(det, "rate", out["rate"]))
    P = np.maximum(_g(_z(det, "port_rarity", out["port_rarity"], log=False)),
                   _g(_z(det, "payload_entropy", out["payload_entropy"], log=False)))
    # An attack can be odd in the shape of one flow (A) or in how a host
    # behaves across many flows (C), e.g. repeated login attempts. Use the
    # stronger of the two as the anomaly magnitude.
    A_eff = np.maximum(A, C)
    s = 100.0 * (cfg.w_anomaly * A_eff + cfg.w_context * C
                 + cfg.w_rate * R + cfg.w_rarity * P)
    out["anomaly"] = a
    out["p_abnormal"] = det.p_abnormal(a)
    out["s_anom"], out["s_ctx"], out["s_rate"], out["s_rare"] = A, C, R, P
    out["threat_score"] = np.clip(s, 0, 100).round(2)
    out["label"] = [classify(x, cfg) for x in out["threat_score"]]
    return out
