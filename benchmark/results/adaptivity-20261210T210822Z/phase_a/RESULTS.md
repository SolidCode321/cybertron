# CyberTron scenario benchmark

- Run: 2026-12-10T21:09:23.194Z -> 2026-12-10T21:16:35.726Z (UTC), console `http://localhost:8080`, flow source `postgres`
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- Detected **1/4** attack scenarios; benign false-positive flow rate **68.4%** (26/38), benign alerts: **2**.
- Flows outside any scenario window/IP pair (warm-up, clock ticker, IPv6 chatter): 1942 (417 flagged).

| Scenario | Type | Detected | Flows | % flagged | rules / ml / anomaly % | Alerts (kinds) | Time to detect | FP flows / alerts | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---|---:|
| benign_web | benign | n/a | 38 | 68.4 | 0.0 / 0.0 / 68.4 | 2 (unusual_activity x2) | - | 26 / 2 | 20.4 s |
| beaconing | attack | no (0/1) | 13 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | - | 20.5 s |
| dns_tunnel | attack | no (0/1) | 307 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | - | 17.7 s |
| exfiltration | attack | yes (1/1) | 20 | 100.0 | 0.0 / 0.0 / 100.0 | 1 (unusual_activity x1) | 16.4 s | - | 19.8 s |
| ssh_bruteforce | attack | no (0/1) | 9 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | - | 17.6 s |

## What happened, scenario by scenario

- **benign_web**: Simulated a family member browsing the home web server. **False positives**: 26 of 38 flows flagged (anomaly 68.4%), 2 alert(s) (unusual_activity x2).
- **beaconing**: Simulated a compromised device calling home to a C2 server every ~5 s. **Missed**: no alert and none of 13 flows flagged - the detector saw this traffic as normal.
- **dns_tunnel**: Simulated data smuggled out in thousands of odd DNS queries (the 'novel' attack). **Missed**: no alert and none of 307 flows flagged - the detector saw this traffic as normal.
- **exfiltration**: Simulated a compromised device uploading 20 MB to an outside server. **Detected** in 1/1 run(s); first alert 16.4 s after the attack started. 1 alert(s) (unusual_activity x1); 100.0% of 20 flows flagged (anomaly 100.0%). Reason given: "Anomaly: unlike normal traffic (score=-0.68)".
- **ssh_bruteforce**: Simulated a hydra password-guessing attack on SSH. **Missed**: no alert and none of 9 flows flagged - the detector saw this traffic as normal.

## How to read this

- *Detected* = at least one console alert on the scenario's IP pair, raised during or after the scenario (up to the alert horizon). Each scenario uses its own source IP, so alerts cannot be mis-attributed and alert de-duplication cannot carry over between scenarios.
- *% flagged* = share of the scenario's flows the engine scored `suspicious` or `malicious`, split by the tier that decided (Tier 1 rules, Tier 2 ML classifier, Tier 3 anomaly).
- *Time to detect* = first alert `created_at` minus the scenario start. It includes the agent's 15 s nfstream idle timeout before a flow is exported, so ~20 s is the practical floor.
- *Export lag* = flow end -> row stored by the console (nfstream 15 s idle timeout + export + shipping + scoring); only available with `--from-db`.
- Per-run rows: `results.csv` / `results.json`. Attack windows: `attack_log.csv`.
