#!/usr/bin/env python3
"""Full evaluation: run IDS/IPS on test PCAP, compute metrics, figures, reports."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ids import visualize as V
from ids.dashboard import build as build_dashboard
from ids.capture import CleanStats, read_pcap
from ids.pipeline import train_flows
from ids.config import DATA_DIR, OUTPUT_DIR, REPORT_DIR
from ids.evaluate import evaluate
from ids.report import forensic_summary, write_markdown, write_periodic
from scripts.run_ids import run


def main():
    labels = json.loads((DATA_DIR / "labels.json").read_text())
    REPORT_DIR.mkdir(exist_ok=True)
    results = {}
    for model, out in (("iforest", OUTPUT_DIR), ("ocsvm", OUTPUT_DIR / "ocsvm")):
        flows, stats = run(str(DATA_DIR / "test_mixed.pcap"), model=model, out=out)
        results[model] = evaluate(flows, labels, stats, Path(out) / "security.log.jsonl")
        if model == "iforest":
            iflows = flows
            summ = forensic_summary(flows, stats, Path(out) / "security.log.jsonl")
            (REPORT_DIR / "forensic_report.json").write_text(json.dumps(summ, indent=2))
            write_markdown(summ, REPORT_DIR / "forensic_report.md")
            write_periodic(flows, REPORT_DIR / "periodic", Path(out) / "security.log.jsonl")
            V.cluster_plot(flows); V.timeseries(flows); V.heatmap(flows)
            V.score_hist(flows, labels); V.detection_bars(results[model])
            V.confusion_matrix_plot(results[model]); V.roc_plot(flows, labels)
            tr, _ = train_flows(read_pcap(str(DATA_DIR / "train_normal.pcap"), CleanStats()))
            V.decision_boundary(tr, flows, labels)
            flows.to_csv(OUTPUT_DIR / "flows_scored.csv", index=False)
    (REPORT_DIR / "metrics.json").write_text(json.dumps(results, indent=2))
    build_dashboard(results, summ, iflows, labels)
    for m, r in results.items():
        print(m, {k: r[k] for k in ("detection_accuracy", "recall", "false_positive_rate",
              "macro_recall_per_attack_type", "processing_speed_pps", "avg_response_ms")})


if __name__ == "__main__":
    main()
