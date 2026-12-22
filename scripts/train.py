#!/usr/bin/env python3
"""Train the unsupervised detector on NORMAL traffic only."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ids.capture import CleanStats, read_pcap
from ids.config import DATA_DIR
from ids.model import Detector
from ids.pipeline import train_flows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", default=str(DATA_DIR / "train_normal.pcap"))
    ap.add_argument("--model", default="all", choices=["all", "iforest", "ocsvm"],
                    help="default: train both so evaluate.py can compare them")
    a = ap.parse_args()
    st = CleanStats()
    flows, ps = train_flows(read_pcap(a.pcap, st))
    print(f"cleaning: {st.as_dict()}")
    for m in (["iforest", "ocsvm"] if a.model == "all" else [a.model]):
        det = Detector(m)
        det.port_stats = ps
        det.fit(flows)
        print(f"trained {m} on {len(flows)} normal flows -> {det.save()}")


if __name__ == "__main__":
    main()
