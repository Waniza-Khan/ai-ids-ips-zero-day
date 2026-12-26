# Weekly Forensic Report — 2026-W49 (UTC)

| Metric | Value |
|---|---|
| Total packets analyzed | 35,299 |
| Packets dropped (corrupt / non-IP) | 0 |
| Total flows scored | 7,777 |
| Total threats detected (Suspicious + Zero-Day) | 3,611 |
| Zero-day anomalies | 3,398 |
| Unique malicious source IPs | 1,569 |
| IPs auto-blocked | 47 |
| Log integrity | VERIFIED (5,082 entries) |

## Top malicious IPs

| IP | Flagged flows | Zero-day flows | Max score | Packets |
|---|---|---|---|---|
| 198.51.100.10 | 400 | 400 | 90.0 | 784 |
| 10.0.1.202 | 139 | 0 | 63.4 | 277 |
| 198.51.100.20 | 54 | 0 | 62.7 | 402 |
| 10.0.1.203 | 10 | 0 | 43.4 | 74 |
| 203.0.117.77 | 8 | 8 | 80.0 | 8 |
| 203.0.118.146 | 8 | 8 | 80.0 | 8 |
| 203.0.115.174 | 7 | 7 | 80.0 | 7 |
| 203.0.113.110 | 6 | 6 | 80.0 | 6 |
| 203.0.113.20 | 6 | 6 | 80.0 | 6 |
| 203.0.113.8 | 6 | 6 | 80.0 | 6 |

## Peak attack hours

| Hour | Flagged flows |
|---|---|
| 2026-12-01 03:00 UTC | 3000 |
| 2026-12-01 01:00 UTC | 402 |
| 2026-12-01 04:00 UTC | 150 |
| 2026-12-01 02:00 UTC | 55 |
| 2026-12-01 00:00 UTC | 2 |

## IPS actions taken

| Action | Count |
|---|---|
| ALLOW | 4166 |
| DROP_FLOW | 2936 |
| ALREADY_BLOCKED | 606 |
| BLOCK_IP | 47 |
| THROTTLE | 22 |
