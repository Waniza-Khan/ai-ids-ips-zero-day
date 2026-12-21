#!/usr/bin/env python3
"""Analyst override: force-allow or force-block an IP (logged in the secure log)."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ids.config import OUTPUT_DIR
from ids.logger import SecureLogger
from ids.ips import Overrides


def apply(ip, decision, analyst, reason, out=OUTPUT_DIR):
    out = Path(out)
    Overrides(out / "overrides.json").set(ip, decision)
    return SecureLogger(out / "security.log.jsonl").log(
        "analyst_override", ip=ip, decision=decision, analyst=analyst, reason=reason)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("decision", choices=["allow", "block", "clear"])
    ap.add_argument("ip")
    ap.add_argument("--analyst", default="analyst")
    ap.add_argument("--reason", default="")
    a = ap.parse_args()
    e = apply(a.ip, a.decision, a.analyst, a.reason)
    print(f"override recorded (log seq {e['seq']}): {a.decision} {a.ip}")
