#!/usr/bin/env python3
"""Run the IDS/IPS on a PCAP (replay) or live interface."""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ids.capture import CleanStats, normalise, read_pcap
from ids.config import CFG, DATA_DIR, OUTPUT_DIR
from ids.ips import IPS, Firewall, Overrides
from ids.logger import SecureLogger
from ids.model import Detector
from ids.pipeline import StreamingDetector


def run(pcap=None, live=None, model="iforest", out=OUTPUT_DIR, enforce=False,
        fresh=True, duration=None):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if fresh:
        for f in ("security.log.jsonl",):
            (out / f).unlink(missing_ok=True)
    det = Detector.load(model_type=model)
    logger = SecureLogger(out / "security.log.jsonl")
    ips = IPS(Firewall(out / "firewall_rules.sh", enforce),
              Overrides(out / "overrides.json"), logger, CFG)
    sd = StreamingDetector(det, ips, logger, CFG, packet_log=out / "packets_log.csv")
    st = CleanStats()
    logger.log("start", mode="live" if live else "pcap", model=model)
    t0 = time.perf_counter()
    if live:
        from scapy.all import sniff
        sniff(iface=live, prn=lambda p: (lambda r: r and sd.add(r))(normalise(p, st)),
              store=False, timeout=duration)
    else:
        for rec in read_pcap(pcap, st):
            sd.add(rec)
    flows = sd.finish()
    wall = time.perf_counter() - t0
    flows.to_csv(out / "flows_scored.csv", index=False)
    stats = {"clean": st.as_dict(), "wall_sec": wall,
             "packets_per_sec": sd.packets / max(wall, 1e-9),
             "avg_response_ms": (sum(sd.response_ms) / len(sd.response_ms)
                                 if sd.response_ms else 0.0),
             "blocked_ips": sorted(ips.blocked), "mitigated_pkts": ips.pkts_mitigated,
             "model": model}
    logger.log("stop", **{k: v for k, v in stats.items() if k in ("packets_per_sec",)})
    (out / "run_stats.json").write_text(json.dumps(stats, indent=2))
    return flows, stats


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", default=str(DATA_DIR / "test_mixed.pcap"))
    ap.add_argument("--live", help="interface name for live capture (root)")
    ap.add_argument("--model", default="iforest", choices=["iforest", "ocsvm"])
    ap.add_argument("--duration", type=float, help="live capture seconds (default: until Ctrl+C)")
    ap.add_argument("--enforce", action="store_true", help="really run iptables")
    ap.add_argument("--out", default=str(OUTPUT_DIR))
    a = ap.parse_args()
    fl, s = run(a.pcap, a.live, a.model, a.out, a.enforce, duration=a.duration)
    print(fl["label"].value_counts().to_string())
    print(json.dumps(s, indent=1)[:600])
