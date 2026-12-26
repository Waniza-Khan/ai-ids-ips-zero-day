#!/bin/sh
# One-click demo: train, detect, evaluate, verify logs, open dashboard. No internet needed.
set -e
cd "$(dirname "$0")"
echo "[1/5] Training on normal traffic..."; python3 scripts/train.py
echo "[2/5] Replaying test traffic through the IDS/IPS..."; python3 scripts/run_ids.py
echo "[3/5] Evaluating..."; python3 -m scripts.evaluate
echo "[4/5] Verifying log integrity..."; python3 scripts/verify_logs.py
echo "[5/5] Dashboard at http://127.0.0.1:8000/dashboard/  (Ctrl+C to stop)"
(sleep 3; python3 -m webbrowser http://127.0.0.1:8000/dashboard/ >/dev/null 2>&1) &
python3 scripts/serve_dashboard.py
