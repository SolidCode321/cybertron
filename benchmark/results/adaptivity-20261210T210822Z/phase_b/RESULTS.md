# CyberTron scenario benchmark

- Run: 2026-12-10T21:24:20.882Z -> 2026-12-10T21:31:29.191Z (UTC), console `http://localhost:8080`, flow source `postgres`
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- Detected **4/4** attack scenarios; benign false-positive flow rate **0.0%** (0/41), benign alerts: **0**.
- Flows outside any scenario window/IP pair (warm-up, clock ticker, IPv6 chatter): 1943 (117 flagged).

| Scenario | Type | Detected | Flows | % flagged | rules / ml / anomaly % | Alerts (kinds) | Time to detect | FP flows / alerts | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---|---:|
| benign_web | benign | n/a | 41 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | 0 / 0 | 20.5 s |
| beaconing | attack | yes (1/1) | 12 | 100.0 | 100.0 / 0.0 / 0.0 | 1 (flagged_by_rule x1) | 15.8 s | - | 24.1 s |
| dns_tunnel | attack | yes (1/1) | 306 | 100.0 | 100.0 / 0.0 / 0.0 | 1 (flagged_by_rule x1) | 17.0 s | - | 17.9 s |
| exfiltration | attack | yes (1/1) | 20 | 100.0 | 100.0 / 0.0 / 0.0 | 1 (flagged_by_rule x1) | 18.1 s | - | 24.3 s |
| ssh_bruteforce | attack | yes (1/1) | 9 | 88.9 | 0.0 / 0.0 / 88.9 | 1 (unusual_activity x1) | 30.6 s | - | 22.5 s |

## What happened, scenario by scenario

- **benign_web**: Simulated a family member browsing the home web server. No false alarms: none of 41 flows was flagged.
- **beaconing**: Simulated a compromised device calling home to a C2 server every ~5 s. **Detected** in 1/1 run(s); first alert 15.8 s after the attack started. 1 alert(s) (flagged_by_rule x1); 100.0% of 12 flows flagged (rules 100.0%). Reason given: "Matched user deny rule dst_ip=10.77.0.99: Promoted from alert 8660d5cc-31fd-4a87-b4bd-8da631ab5a1f: Anomaly: unlike normal traffic (score=-0.68)".
- **dns_tunnel**: Simulated data smuggled out in thousands of odd DNS queries (the 'novel' attack). **Detected** in 1/1 run(s); first alert 17.0 s after the attack started. 1 alert(s) (flagged_by_rule x1); 100.0% of 306 flows flagged (rules 100.0%). Reason given: "Matched user deny rule dst_ip=10.77.0.99: Promoted from alert 8660d5cc-31fd-4a87-b4bd-8da631ab5a1f: Anomaly: unlike normal traffic (score=-0.68)".
- **exfiltration**: Simulated a compromised device uploading 20 MB to an outside server. **Detected** in 1/1 run(s); first alert 18.1 s after the attack started. 1 alert(s) (flagged_by_rule x1); 100.0% of 20 flows flagged (rules 100.0%). Reason given: "Matched user deny rule dst_ip=10.77.0.99: Promoted from alert 8660d5cc-31fd-4a87-b4bd-8da631ab5a1f: Anomaly: unlike normal traffic (score=-0.68)".
- **ssh_bruteforce**: Simulated a hydra password-guessing attack on SSH. **Detected** in 1/1 run(s); first alert 30.6 s after the attack started. 1 alert(s) (unusual_activity x1); 88.9% of 9 flows flagged (anomaly 88.9%). Reason given: "Unusual for this device (score=-0.71)".

## How to read this

- *Detected* = at least one console alert on the scenario's IP pair, raised during or after the scenario (up to the alert horizon). Each scenario uses its own source IP, so alerts cannot be mis-attributed and alert de-duplication cannot carry over between scenarios.
- *% flagged* = share of the scenario's flows the engine scored `suspicious` or `malicious`, split by the tier that decided (Tier 1 rules, Tier 2 ML classifier, Tier 3 anomaly).
- *Time to detect* = first alert `created_at` minus the scenario start. It includes the agent's 15 s nfstream idle timeout before a flow is exported, so ~20 s is the practical floor.
- *Export lag* = flow end -> row stored by the console (nfstream 15 s idle timeout + export + shipping + scoring); only available with `--from-db`.
- Per-run rows: `results.csv` / `results.json`. Attack windows: `attack_log.csv`.
