# Weekly Forensic Report — 2026-W49 (UTC)

| Metric | Value |
|---|---|
| Total packets analyzed | 35,299 |
| Packets dropped (corrupt / non-IP) | 0 |
| Total flows scored | 7,777 |
| Total threats detected (Suspicious + Zero-Day) | 3,547 |
| Zero-day anomalies | 1,978 |
| Unique malicious source IPs | 1,568 |
| IPs auto-blocked | 47 |
| Log integrity | VERIFIED (5,018 entries) |

## Top malicious IPs

| IP | Flagged flows | Zero-day flows | Max score | Packets |
|---|---|---|---|---|
| 198.51.100.10 | 400 | 400 | 77.6 | 784 |
| 10.0.1.202 | 125 | 0 | 55.4 | 249 |
| 10.0.1.203 | 10 | 0 | 43.4 | 74 |
| 203.0.117.77 | 8 | 8 | 69.8 | 8 |
| 203.0.118.146 | 8 | 8 | 69.8 | 8 |
| 203.0.115.174 | 7 | 7 | 69.8 | 7 |
| 203.0.113.110 | 6 | 6 | 69.8 | 6 |
| 203.0.113.20 | 6 | 6 | 69.8 | 6 |
| 203.0.113.8 | 6 | 6 | 69.8 | 6 |
| 203.0.114.109 | 6 | 6 | 69.8 | 6 |

## Peak attack hours

| Hour | Flagged flows |
|---|---|
| 2026-12-01 03:00 UTC | 2999 |
| 2026-12-01 01:00 UTC | 401 |
| 2026-12-01 04:00 UTC | 136 |
| 2026-12-01 02:00 UTC | 7 |
| 2026-12-01 00:00 UTC | 2 |

## IPS actions taken

| Action | Count |
|---|---|
| ALLOW | 4230 |
| DROP_FLOW | 1523 |
| THROTTLE | 1437 |
| ALREADY_BLOCKED | 540 |
| BLOCK_IP | 47 |
