# Performance Evaluation

Test set: `data/test_mixed.pcap` (35,335 packets, 6 h of traffic, 4,000 benign flows +
6 attack types). The model was trained **only on benign traffic** (`data/train_normal.pcap`),
so every attack type is unseen at detection time (zero-day setting). Ground truth
(`data/labels.json`) is used for evaluation only.

| Metric | Isolation Forest (default) | One-Class SVM |
|---|---|---|
| Detection accuracy (flow level) | 98.82% | 99.61% |
| False positive rate | 0.17% (7 / 4,152) | 0.70% (29 / 4,152) |
| Recall over attack flows | 97.66% | 99.97% |
| Macro recall per attack type (true zero-day detection rate) | 76.4% | 99.7% |
| Precision / F1 | 99.8% / 98.7% | 99.2% / 99.6% |
| ROC AUC of threat score | 0.9997 | 0.9997 |
| Processing speed | ~800-1,100 pkt/s | ~1,400-1,600 pkt/s |
| Avg response time (decision to action) | 0.03 ms | 0.03 ms |
| Log integrity | verified (5,018 entries) | verified |

## Per attack type (flow detection rate)

| Attack | Isolation Forest | One-Class SVM |
|---|---|---|
| syn_flood | 100% | 100% |
| port_scan | 100% | 100% |
| c2_beacon (low-and-slow) | 91% | 100% |
| dns_tunneling | 83% | 100% |
| data_exfiltration | 75% | 100% |
| ssh_bruteforce | **9%** | 98% |

## Honest reading of the results

* Flow-level recall is dominated by the SYN flood (2,996 of 3,625 attack flows), so the
  **macro recall per attack type** is the fairer zero-day metric.
* Isolation Forest is the lightest model and has the lowest false-positive rate, but it misses
  SSH brute force, whose individual flows look normal. Only the repeated-connection context
  feature reveals it, and that signal is weak in the weighted score.
* One-Class SVM detects almost everything but raises ~4x more false alarms. In a SOC this
  trade-off is the analyst's call, so both models are provided (`--model iforest|ocsvm`).
* Data is **synthetic**. Real networks are noisier; re-run the pipeline on CIC-IDS2017 or
  UNSW-NB15 PCAPs before drawing conclusions about production performance.
* Score thresholds (40 / 65) were chosen from the benign score distribution
  (benign 99.9th percentile is about 40) but were checked against the test attacks, so the
  numbers above are slightly optimistic.
* Throughput is limited by Scapy parsing in pure Python (~1-2k pkt/s, varies per run). Tshark/libpcap-based
  capture or batching would be needed for higher line rates.
