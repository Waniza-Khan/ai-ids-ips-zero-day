#!/usr/bin/env python3
"""Verify the tamper-evident hash chain of the security log."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ids.config import OUTPUT_DIR
from ids.logger import verify_log

path = sys.argv[1] if len(sys.argv) > 1 else OUTPUT_DIR / "security.log.jsonl"
ok, n, msg = verify_log(path)
print(("OK   " if ok else "FAIL ") + f"{n} entries checked - {msg}")
sys.exit(0 if ok else 1)
