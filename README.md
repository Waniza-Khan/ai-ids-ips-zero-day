# ai-ids-ips-zero-day

AI-powered IDS/IPS that detects zero-day network attacks using ML anomaly detection, threat scoring, and automated blocking.

*Information Security (Fall 2026) — Complex Computing Problem, BS(CS), CLO3.*

## Dashboard

An animated SOC dashboard (GSAP + Lenis smooth scrolling, parallax, hover effects, interactive **Threat Score Lab**, live threat feed, model comparison, analyst override). Run `python scripts/serve_dashboard.py` and open http://127.0.0.1:8000/dashboard/ . GSAP and Lenis are bundled in `dashboard/assets/vendor/`, so it also works offline.

![Hero](docs/screenshots/dashboard-hero.png)
![Threat Score Lab](docs/screenshots/dashboard-score-lab.png)
![Live feed](docs/screenshots/dashboard-live-feed.png)

## How the AI is integrated

```
PCAP / live ─► capture.py ─► features.py ─► model.py ─► scoring.py ─► ips.py ─► logger.py ─► report/dashboard
 (Scapy)      clean+normalise  flow features  ML anomaly   0-100 score   block/drop/   hash-chained   forensics,
                               (entropy, ...) detector     + 3 classes   throttle      secure log     figures
```

1. **Capture and clean** (`ids/capture.py`): read packets from a PCAP or a live interface with Scapy, drop corrupt and non-IP frames, and normalise fields.
2. **Feature engineering** (`ids/features.py`): packets are grouped into 10 s windows and bidirectional flows. Each flow gets 26 features: size mean, std and entropy, payload byte entropy, TCP flag ratios, flow duration, inter-arrival stats, reply ratio, port rarity, and context (how many ports and hosts a source touches, how many sources hit one destination).
3. **ML detection** (`ids/model.py`): an **unsupervised** Isolation Forest (default) or One-Class SVM is trained on **normal traffic only**. There are no signatures and no attack labels, so every attack is "unseen". That is what makes it zero-day capable. Both models are lightweight (a few hundred KB, they run on a laptop).
4. **Probability model**: raw anomaly scores are calibrated against normal traffic with an empirical CDF, giving `p_abnormal`, the likelihood that a flow is more anomalous than normal behaviour.
5. **Threat score 0-100** (`ids/scoring.py`):
   `score = 100 × (0.65·A + 0.15·C + 0.10·R + 0.10·P)`
   A = ML anomaly magnitude, C = source/destination context, R = request rate, P = port / payload rarity (C, R, P are z-scores against normal traffic).
   Classes: **Normal** (< 40), **Suspicious** (40-65), **Zero-Day Threat** (>= 65).
6. **IPS response** (`ids/ips.py`): Suspicious → throttle, Zero-Day → drop flow, score >= 85 or 5 flagged flows from one IP → block IP. Firewall rules are generated as `iptables` commands (simulated by default, real with `--enforce` as root). Infrastructure IPs are never blocked. IPs are validated before any command is built.
7. **Analyst override** (`scripts/override.py` or the dashboard): force allow / block an IP. Overrides are applied immediately and logged.
8. **Tamper-resistant logs** (`ids/logger.py`): JSONL where each entry is `HMAC-SHA256(key, previous_hash + entry)`. Editing, deleting or reordering any line breaks verification (`scripts/verify_logs.py`). Set the key with `IDS_LOG_KEY`.

## One-click demo (no internet needed)

Windows: double-click `demo.bat`. Linux/macOS: `./demo.sh`. It trains, replays the test traffic, evaluates, verifies the logs and opens the dashboard at http://127.0.0.1:8000/dashboard/. Run `pip install -r requirements.txt` once before.

## Quick start

Copy **only the command lines** (no `#` comments), one by one. Works on Windows (cmd/PowerShell), Linux and macOS.

```
pip install -r requirements.txt
python scripts/train.py
python scripts/run_ids.py
python -m scripts.evaluate
python scripts/verify_logs.py
python scripts/serve_dashboard.py
```

| Command | What it does |
|---|---|
| `scripts/train.py` | trains both models on benign traffic only (**run this first**; `--model iforest` or `--model ocsvm` for one) |
| `scripts/run_ids.py` | replays `data/test_mixed.pcap` through the IDS/IPS |
| `-m scripts.evaluate` | metrics, figures, forensic + daily/weekly reports, dashboard |
| `scripts/verify_logs.py` | checks the tamper-evident log |
| `scripts/serve_dashboard.py` | dashboard at http://127.0.0.1:8000/dashboard/ |

Optional:

```
python scripts/generate_traffic.py
python scripts/override.py allow 198.51.100.10 --analyst waniza --reason "known scanner"
python scripts/run_ids.py --live eth0 --duration 60
python -m pytest
```

Notes: `scripts/generate_traffic.py` regenerates the PCAPs. Live capture needs root (Linux/macOS) or Npcap (Windows). The Scapy warning "No libpcap provider available" on Windows is harmless for PCAP files.

## Results (synthetic data, attacks unseen in training)

| | Isolation Forest | One-Class SVM |
|---|---|---|
| Accuracy | 99.6% | 99.6% |
| False positive rate | 0.22% | 0.70% |
| Macro recall per attack type | 90.5% | 99.7% |
| ROC AUC (threat score) | 0.9997 | 0.9997 |
| Speed | ~800-1,100 pkt/s | ~1,400-1,600 pkt/s |
| Response time | 0.03 ms | 0.03 ms |

SSH brute force is detected 84% by Isolation Forest and 98% by One-Class SVM (which raises ~3x more false alarms). The window is 10 s by default; set `IDS_WINDOW_SEC=2` (and retrain) for faster detection, see the window table in `reports/performance_evaluation.md`. See `reports/performance_evaluation.md` for the per-attack breakdown and limitations.

## Repository layout

| Path | Purpose |
|---|---|
| `ids/` | core package (capture, features, model, scoring, ips, logger, report, visualize, dashboard) |
| `scripts/` | train, run, evaluate, override, verify logs, serve dashboard, traffic generator |
| `data/` | `train_normal.pcap`, `test_mixed.pcap`, `labels.json` (evaluation only) |
| `reports/` | forensic report, `periodic/` daily + weekly reports, performance evaluation, metrics JSON, figures (confusion matrix, ROC, decision boundary, clusters, heatmap, time series) |
| `docs/` | `AI_IDS_IPS_Report.docx` / `.pdf`: full project report for submission |
| `dashboard/` | animated SOC dashboard (`index.html`, `assets/`: style, app.js, logo.svg, vendored GSAP/Lenis, generated `data.js`) |
| `tests/` | pytest suite |

## Outputs written by a run (`output/`)

`security.log.jsonl` (tamper-evident), `packets_log.csv` (every packet with its flow score / class / action), `flows_scored.csv`, `firewall_rules.sh`, `overrides.json`, `run_stats.json`.

Live capture was tested on the loopback interface (a generated port scan was detected and its source blocked in simulated mode). Real `iptables` enforcement (`--enforce`, needs root) was tested on Linux: block, throttle and drop-flow rules were inserted into the INPUT chain and removed again.

## Deliverables mapping

Prototype → `ids/`, `scripts/` · Dataset → `data/` · Visualizations → `reports/figures/` · Performance report → `reports/performance_evaluation.md` · Methodology → `docs/AI_IDS_IPS_Report.docx` and this README · Forensic report → `reports/forensic_report.md` (+ daily/weekly in `reports/periodic/`).

## Security recommendations for the enterprise

* Retrain the model regularly on fresh benign traffic and review the 99th-percentile score drift.
* Keep a human in the loop for blocks on business-critical IPs (use the allow-list / override).
* Ship logs to write-once storage and keep `IDS_LOG_KEY` in a secrets manager, not in the repo.
* Combine with rate-limiting at the edge so spoofed-source floods are handled upstream.
* Validate on real captures (CIC-IDS2017, UNSW-NB15) before production use.
