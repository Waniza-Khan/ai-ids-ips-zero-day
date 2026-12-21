"""Tamper-evident security log: JSON lines, SHA-256 hash chain + HMAC.

entry_hash = HMAC(key, prev_hash || canonical_json(entry)). Editing,
deleting, reordering or inserting any line breaks verification.
"""
import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _key() -> bytes:
    return os.environ.get("IDS_LOG_KEY", "dev-only-change-me").encode()


class SecureLogger:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.prev = GENESIS
        self.count = 0
        if self.path.exists() and self.path.stat().st_size:
            last = None
            with open(self.path) as f:
                for last in f:
                    self.count += 1
            self.prev = json.loads(last)["hash"]

    @staticmethod
    def _digest(prev: str, body: dict) -> str:
        msg = prev + json.dumps(body, sort_keys=True, separators=(",", ":"))
        return hmac.new(_key(), msg.encode(), hashlib.sha256).hexdigest()

    def log(self, event: str, ts: float | None = None, **data) -> dict:
        with self.lock:
            body = {"seq": self.count, "ts": ts if ts is not None else time.time(),
                    "event": event, **data}
            h = self._digest(self.prev, body)
            entry = {**body, "prev": self.prev, "hash": h}
            with open(self.path, "a") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
            self.prev, self.count = h, self.count + 1
            return entry


def verify_log(path) -> tuple[bool, int, str]:
    """Returns (ok, entries_checked, message)."""
    prev, n = GENESIS, 0
    with open(path) as f:
        for i, line in enumerate(f):
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                return False, n, f"line {i}: not valid JSON (tampered)"
            h, p = e.pop("hash", None), e.pop("prev", None)
            if p != prev:
                return False, n, f"line {i}: chain broken (entry removed/reordered)"
            if h != SecureLogger._digest(prev, e):
                return False, n, f"line {i}: hash mismatch (entry modified)"
            prev, n = h, n + 1
    return True, n, "log intact"
