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
    ap.add_argument("--model", default="iforest", choices=["iforest", "ocsvm"])
    a = ap.parse_args()
    st = CleanStats()
    flows, ps = train_flows(read_pcap(a.pcap, st))
    det = Detector(a.model)
    det.port_stats = ps
    det.fit(flows)
    path = det.save()
    print(f"cleaning: {st.as_dict()}")
    print(f"trained {a.model} on {len(flows)} normal flows -> {path}")


if __name__ == "__main__":
    main()
