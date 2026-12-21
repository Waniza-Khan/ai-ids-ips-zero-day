"""ML anomaly detector (unsupervised: trained on NORMAL traffic only).

No attack signatures or attack labels are used, so any attack type is
'unseen' at detection time - this is what makes it zero-day capable.
"""
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from sklearn.svm import OneClassSVM

from .config import CFG, MODEL_DIR
from .features import CONTEXT_COLS, PortStats, to_matrix


class Detector:
    def __init__(self, model_type: str = CFG.model_type, seed: int = CFG.seed):
        self.model_type = model_type
        self.seed = seed
        self.scaler = RobustScaler()
        self.model = None
        self.port_stats = PortStats()
        self.calib = np.array([])       # sorted normal anomaly scores (ECDF)
        self.q50 = self.q99 = 0.0
        self.norm_stats = {}            # mean/std (log space) for score parts

    # ---------- training ----------
    def fit(self, flows: pd.DataFrame, calib_frac: float = 0.3):
        flows = flows.sort_values("ts").reset_index(drop=True)
        cut = int(len(flows) * (1 - calib_frac))
        fit_df, cal_df = flows.iloc[:cut], flows.iloc[cut:]
        X = self.scaler.fit_transform(to_matrix(fit_df))
        if self.model_type == "ocsvm":
            idx = np.random.RandomState(self.seed).permutation(len(X))[:4000]
            self.model = OneClassSVM(kernel="rbf", gamma="scale", nu=0.02).fit(X[idx])
        else:
            self.model = IsolationForest(n_estimators=150, max_samples=256,
                                         random_state=self.seed, n_jobs=1).fit(X)
        a = self.raw_anomaly(cal_df)
        self.calib = np.sort(a)
        self.q50, self.q99 = np.quantile(a, [0.5, 0.99])
        # normal-traffic statistics for contextual score terms
        full = flows
        ctx = {c: np.log1p(full[c].astype(float)) for c in CONTEXT_COLS}
        ctx["rate"] = np.log1p(full["rate"].astype(float))
        ctx["port_rarity"] = full["port_rarity"].astype(float)
        ctx["payload_entropy"] = full["payload_entropy"].astype(float)
        self.norm_stats = {k: (float(v.mean()), float(max(v.std(), 0.5)))
                           for k, v in ctx.items()}
        return self

    # ---------- inference ----------
    def raw_anomaly(self, flows: pd.DataFrame) -> np.ndarray:
        """Higher = more anomalous."""
        X = self.scaler.transform(to_matrix(flows))
        return -self.model.decision_function(X)

    def p_abnormal(self, a: np.ndarray) -> np.ndarray:
        """Probability model: empirical likelihood that a flow is more
        anomalous than normal traffic (ECDF of calibration scores)."""
        return np.searchsorted(self.calib, a, side="left") / max(len(self.calib), 1)

    # ---------- persistence ----------
    def save(self, path=None):
        path = path or MODEL_DIR / f"detector_{self.model_type}.joblib"
        MODEL_DIR.mkdir(exist_ok=True)
        joblib.dump(self, path)
        return path

    @staticmethod
    def load(path=None, model_type: str = CFG.model_type) -> "Detector":
        return joblib.load(path or MODEL_DIR / f"detector_{model_type}.joblib")
