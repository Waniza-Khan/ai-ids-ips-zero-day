"""Figures in the dashboard's dark-navy theme."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.metrics import auc, roc_curve
from matplotlib.colors import LinearSegmentedColormap

from .config import FIG_DIR, THEME as T
from .features import to_matrix

COL = {"Normal": T["blue"], "Suspicious": T["orange"], "Zero-Day Threat": T["red"]}


def _style(ax, title):
    ax.set_facecolor(T["panel"])
    for sp in ax.spines.values():
        sp.set_color(T["panel2"])
    ax.tick_params(colors=T["muted"])
    ax.xaxis.label.set_color(T["muted"]); ax.yaxis.label.set_color(T["muted"])
    ax.set_title(title, color=T["text"], fontsize=12, loc="left", pad=10)
    ax.grid(color=T["panel2"], alpha=.6, lw=.6)


def _fig(w=8, h=4.2):
    fig, ax = plt.subplots(figsize=(w, h), dpi=130)
    fig.patch.set_facecolor(T["bg"])
    return fig, ax


def _save(fig, name):
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    p = FIG_DIR / name
    fig.savefig(p, facecolor=fig.get_facecolor())
    plt.close(fig)
    return p


def cluster_plot(flows):
    X = to_matrix(flows)
    X = (X - X.mean(0)) / (X.std(0) + 1e-9)
    xy = PCA(2, random_state=0).fit_transform(X)
    fig, ax = _fig(7.5, 5)
    for lab in ("Normal", "Suspicious", "Zero-Day Threat"):
        m = (flows["label"] == lab).to_numpy()
        ax.scatter(xy[m, 0], xy[m, 1], s=9 if lab == "Normal" else 14, c=COL[lab],
                   alpha=.55, label=lab, linewidths=0)
    _style(ax, "Anomaly clusters (PCA of flow features)")
    ax.set_xlabel("PC1"); ax.set_ylabel("PC2")
    ax.legend(facecolor=T["panel"], edgecolor=T["panel2"], labelcolor=T["text"])
    return _save(fig, "anomaly_clusters.png")


def timeseries(flows):
    d = flows.copy()
    d["t"] = pd.to_datetime(d["ts"], unit="s", utc=True).dt.floor("10min")
    g = d.groupby("t")
    n = g.size()
    thr = g["label"].apply(lambda x: (x != "Normal").sum())
    mx = g["threat_score"].max()
    fig, ax = _fig(9, 4)
    ax.fill_between(n.index, n.values, color=T["blue"], alpha=.35, label="flows")
    ax.fill_between(thr.index, thr.values, color=T["red"], alpha=.6, label="flagged flows")
    ax.set_yscale("symlog")
    ax2 = ax.twinx()
    ax2.plot(mx.index, mx.values, color=T["orange"], lw=1.6, label="max threat score")
    ax2.set_ylim(0, 105); ax2.tick_params(colors=T["orange"])
    for sp in ax2.spines.values(): sp.set_color(T["panel2"])
    _style(ax, "Traffic and threats over time (10-min bins, UTC)")
    h1, l1 = ax.get_legend_handles_labels(); h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, facecolor=T["panel"], edgecolor=T["panel2"],
              labelcolor=T["text"], loc="upper left")
    return _save(fig, "timeseries.png")


def heatmap(flows, top=14):
    d = flows[flows["label"] != "Normal"].copy()
    if d.empty:
        return None
    d["h"] = pd.to_datetime(d["ts"], unit="s", utc=True).dt.floor("30min").dt.strftime("%H:%M")
    ips = d.groupby("src")["threat_score"].sum().sort_values(ascending=False).head(top).index
    pv = d[d["src"].isin(ips)].pivot_table(index="src", columns="h", values="threat_score",
                                             aggfunc="max").reindex(ips)
    cmap = LinearSegmentedColormap.from_list("soc", [T["panel"], T["blue"], T["orange"], T["red"]])
    fig, ax = _fig(9, 5)
    im = ax.imshow(pv.fillna(0).values, aspect="auto", cmap=cmap, vmin=0, vmax=100)
    ax.set_xticks(range(len(pv.columns))); ax.set_xticklabels(pv.columns, rotation=60, fontsize=7)
    ax.set_yticks(range(len(pv.index))); ax.set_yticklabels(pv.index, fontsize=8)
    _style(ax, "Threat heatmap: top source IPs x time (max score)")
    ax.grid(False)
    cb = fig.colorbar(im, ax=ax); cb.ax.tick_params(colors=T["muted"])
    return _save(fig, "threat_heatmap.png")


def score_hist(flows, labels):
    truth = flows["src"].map(labels).fillna("normal") != "normal"
    fig, ax = _fig(8, 4)
    bins = np.linspace(0, 100, 41)
    ax.hist(flows.loc[~truth, "threat_score"], bins=bins, color=T["blue"], alpha=.8, label="normal")
    ax.hist(flows.loc[truth, "threat_score"], bins=bins, color=T["red"], alpha=.7, label="attack")
    ax.set_yscale("log")
    for x, c in ((40, T["orange"]), (65, T["red"])):
        ax.axvline(x, color=c, ls="--", lw=1.2)
    _style(ax, "Threat score distribution (dashed = Suspicious / Zero-Day thresholds)")
    ax.set_xlabel("threat score"); ax.legend(facecolor=T["panel"], edgecolor=T["panel2"], labelcolor=T["text"])
    return _save(fig, "score_distribution.png")


def detection_bars(metrics):
    per = metrics["per_attack"]
    names = list(per); vals = [per[n]["flow_detection_rate"] * 100 for n in names]
    fig, ax = _fig(8, 4)
    cols = [T["green"] if v >= 80 else T["orange"] if v >= 50 else T["red"] for v in vals]
    ax.barh(names, vals, color=cols)
    ax.set_xlim(0, 100)
    for i, v in enumerate(vals):
        ax.text(v + 1, i, f"{v:.0f}%", va="center", color=T["text"], fontsize=9)
    _style(ax, "Detection rate per (unseen) attack type")
    ax.set_xlabel("% of attack flows flagged")
    return _save(fig, "detection_per_attack.png")


def confusion_matrix_plot(metrics):
    c = metrics["confusion"]
    m = np.array([[c["TN"], c["FP"]], [c["FN"], c["TP"]]])
    cmap = LinearSegmentedColormap.from_list("cm", [T["panel"], T["blue"]])
    fig, ax = _fig(5, 4.4)
    ax.imshow(np.log10(m + 1), cmap=cmap)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{m[i, j]:,}", ha="center", va="center", fontsize=15,
                    color=T["orange"] if i != j else T["text"], fontweight="bold")
    ax.set_xticks([0, 1]); ax.set_xticklabels(["Pred normal", "Pred threat"])
    ax.set_yticks([0, 1]); ax.set_yticklabels(["Actual normal", "Actual attack"])
    _style(ax, "Confusion matrix (flow level)"); ax.grid(False)
    return _save(fig, "confusion_matrix.png")


def roc_plot(flows, labels):
    y = (flows["src"].map(labels).fillna("normal") != "normal").astype(int)
    fpr, tpr, _ = roc_curve(y, flows["threat_score"])
    fig, ax = _fig(5.6, 4.6)
    ax.plot(fpr, tpr, color=T["cyan"], lw=2.2, label=f"threat score (AUC = {auc(fpr, tpr):.4f})")
    ax.plot([0, 1], [0, 1], color=T["muted"], ls="--", lw=1)
    ax.set_xlabel("False positive rate"); ax.set_ylabel("True positive rate")
    _style(ax, "ROC curve"); ax.set_xlim(0, 1); ax.set_ylim(0, 1.02)
    ax.legend(facecolor=T["panel"], edgecolor=T["panel2"], labelcolor=T["text"], loc="lower right")
    return _save(fig, "roc_curve.png")


def decision_boundary(train_flows, test_flows, labels, seed=42):
    """2-D PCA projection of the feature space with an Isolation Forest
    decision boundary fitted on NORMAL training flows (illustration)."""
    Xtr = to_matrix(train_flows)
    mu, sd = Xtr.mean(0), Xtr.std(0) + 1e-9
    pca = PCA(2, random_state=seed).fit((Xtr - mu) / sd)
    P = pca.transform((Xtr - mu) / sd)
    clf = IsolationForest(n_estimators=150, max_samples=256, random_state=seed).fit(P)
    Pt = pca.transform((to_matrix(test_flows) - mu) / sd)
    truth = test_flows["src"].map(labels).fillna("normal").to_numpy()
    xs = np.linspace(min(P[:, 0].min(), Pt[:, 0].min()) - 1, np.percentile(Pt[:, 0], 99.5), 240)
    ys = np.linspace(np.percentile(Pt[:, 1], 0.5), np.percentile(Pt[:, 1], 99.5), 240)
    gx, gy = np.meshgrid(xs, ys)
    z = clf.decision_function(np.c_[gx.ravel(), gy.ravel()]).reshape(gx.shape)
    fig, ax = _fig(8, 5.2)
    ax.contourf(gx, gy, z, levels=[z.min(), 0, z.max()], colors=[T["panel2"], T["panel"]], alpha=.9)
    ax.contour(gx, gy, z, levels=[0], colors=[T["orange"]], linewidths=2)
    ax.scatter(P[:, 0], P[:, 1], s=6, c=T["blue"], alpha=.5, label="normal (training)", linewidths=0)
    rng = np.random.RandomState(seed)
    atk = np.where(truth != "normal")[0]
    atk = rng.choice(atk, min(len(atk), 700), replace=False)
    ax.scatter(Pt[atk, 0], Pt[atk, 1], s=14, c=T["red"], alpha=.7, label="attacks (unseen)", linewidths=0)
    ax.set_xlim(xs[0], xs[-1]); ax.set_ylim(ys[0], ys[-1])
    _style(ax, "Decision boundary (orange) learned from normal traffic - 2-D PCA view")
    ax.set_xlabel("PC1"); ax.set_ylabel("PC2")
    ax.legend(facecolor=T["panel"], edgecolor=T["panel2"], labelcolor=T["text"], loc="upper right")
    return _save(fig, "decision_boundary.png")
