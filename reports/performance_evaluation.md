# Performance Evaluation

Test set: `data/test_mixed.pcap` (35,335 packets, 6 h of traffic, 4,000 benign flows +
6 attack types). The model was trained **only on benign traffic** (`data/train_normal.pcap`),
so every attack type is unseen at detection time (zero-day setting). Ground truth
(`data/labels.json`) is used for evaluation only.

| Metric | Isolation Forest (default) | One-Class SVM |
|---|---|---|
| Detection accuracy (flow level) | 99.59% | 99.61% |
| False positive rate | 0.22% (9 / 4,152) | 0.70% (29 / 4,152) |
| Recall over attack flows | 99.37% | 99.97% |
| Macro recall per attack type (true zero-day detection rate) | 90.5% | 99.7% |
| Precision / F1 | 99.8% / 99.6% | 99.2% / 99.6% |
| ROC AUC of threat score | 0.9997 | 0.9997 |
| Processing speed | ~800-1,100 pkt/s | ~1,400-1,600 pkt/s |
| Avg response time (decision to action) | 0.03 ms | 0.03 ms |
| Log integrity | verified (5,082 entries) | verified |

## Per attack type (flow detection rate)

| Attack | Isolation Forest | One-Class SVM |
|---|---|---|
| syn_flood | 100% | 100% |
| port_scan | 100% | 100% |
| c2_beacon (low-and-slow) | 91% | 100% |
| dns_tunneling | 93% | 100% |
| data_exfiltration | 75% | 100% |
| ssh_bruteforce | **84%** (was 9% before the context rule) | 98% |

## Honest reading of the results

* Flow-level recall is dominated by the SYN flood (2,996 of 3,625 attack flows), so the
  **macro recall per attack type** is the fairer zero-day metric.
* Isolation Forest is the lightest model and has the lowest false-positive rate. SSH brute force
  looks normal flow by flow, so the anomaly score alone detected only 9%. The scoring now uses
  the stronger of the flow-shape anomaly and the host-behaviour (repeated-connection) context
  as the anomaly magnitude, which raised SSH detection to 84% with only +0.05 points of false
  positives. The remaining misses are the first, still-quiet attempts of each burst.
* One-Class SVM detects almost everything but raises ~3x more false alarms. In a SOC this
  trade-off is the analyst's call, so both models are provided (`--model iforest|ocsvm`).
* Data is **synthetic**. Real networks are noisier; re-run the pipeline on CIC-IDS2017 or
  UNSW-NB15 PCAPs before drawing conclusions about production performance.
* Score thresholds (40 / 65) were chosen from the benign score distribution
  (benign 99.9th percentile is about 40) but were checked against the test attacks, so the
  numbers above are slightly optimistic.
* Throughput is limited by Scapy parsing in pure Python (~1-2k pkt/s, varies per run). Tshark/libpcap-based
  capture or batching would be needed for higher line rates.

## Window size (near real-time) trade-off

Detection works on time windows because scans, floods and brute force can only be seen by
counting packets over a period. The window is configurable (`IDS_WINDOW_SEC`, default 10 s);
the model must be retrained for the window used. Measured on the same test set:

| Window | Isolation Forest: accuracy / FPR / macro recall | One-Class SVM: accuracy / FPR / macro recall |
|---|---|---|
| 10 s (default) | 99.59% / 0.22% / 90.5% | 99.61% / 0.70% / 99.7% |
| 5 s | 97.69% / 0.19% / 71.7% | 99.52% / 0.85% / 99.5% |
| 3 s | 96.74% / 0.23% / 50.9% | 99.54% / 0.86% / 100% |
| 2 s | 96.65% / 0.09% / 48.8% | 99.71% / 0.48% / 99.6% |

One-Class SVM keeps its accuracy down to 2 s, so it is the better choice when a short
detection delay matters. Isolation Forest loses the slow attacks (C2 beacon, DNS tunnelling,
SSH) when the window is shorter than their pace.
