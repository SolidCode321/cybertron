# CyberTron scenario benchmark

- Run: 2026-12-10T20:51:15.245Z -> 2026-12-10T21:01:12.143Z (UTC), console `http://localhost:8080`, flow source `postgres`
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- Detected **5/8** attack scenarios; benign false-positive flow rate **37.0%** (10/27), benign alerts: **1**.
- Flows outside any scenario window/IP pair (warm-up, clock ticker, IPv6 chatter): 695 (3 flagged).

| Scenario | Type | Detected | Flows | % flagged | rules / ml / anomaly % | Alerts (kinds) | Time to detect | FP flows / alerts | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---|---:|
| benign_web | benign | n/a | 22 | 45.5 | 0.0 / 0.0 / 45.5 | 1 (unusual_activity x1) | - | 10 / 1 | 20.9 s |
| benign_ssh | benign | n/a | 5 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | 0 / 0 | 25.6 s |
| port_scan | attack | yes (1/1) | 1000 | 98.0 | 98.0 / 0.0 / 0.0 | 1 (port_scan x1) | 17.4 s | - | 20.0 s |
| service_scan | attack | yes (1/1) | 16 | 18.8 | 0.0 / 0.0 / 18.8 | 1 (unusual_activity x1) | 21.8 s | - | 21.4 s |
| ssh_bruteforce | attack | no (0/1) | 9 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | - | 20.9 s |
| syn_flood | attack | yes (1/1) | 10000 | 3.1 | 0.0 / 3.1 / 0.0 | 1 (dos x1) | 15.6 s | - | 18.4 s |
| http_flood | attack | yes (1/1) | 3803 | 4.1 | 0.0 / 0.0 / 4.1 | 1 (unusual_activity x1) | 17.1 s | - | 20.9 s |
| beaconing | attack | no (0/1) | 13 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | - | 18.9 s |
| exfiltration | attack | yes (1/1) | 20 | 100.0 | 0.0 / 0.0 / 100.0 | 1 (unusual_activity x1) | 16.2 s | - | 20.0 s |
| dns_tunnel | attack | no (0/1) | 312 | 0.0 | 0.0 / 0.0 / 0.0 | 0 (-) | - | - | 17.9 s |

## What happened, scenario by scenario

- **benign_web**: Simulated a family member browsing the home web server. **False positives**: 10 of 22 flows flagged (anomaly 45.5%), 1 alert(s) (unusual_activity x1).
- **benign_ssh**: Simulated the owner logging in over SSH with the right password. No false alarms: none of 5 flows was flagged.
- **port_scan**: Simulated an nmap SYN scan of the top 1000 ports. **Detected** in 1/1 run(s); first alert 17.4 s after the attack started. 1 alert(s) (port_scan x1); 98.0% of 1000 flows flagged (rules 98.0%). Reason given: "Port scan (vertical): 10.77.1.102 probed 21 distinct ports on 10.77.0.10 within 60s".
- **service_scan**: Simulated an nmap service/version scan of a few ports. **Detected** in 1/1 run(s); first alert 21.8 s after the attack started. 1 alert(s) (unusual_activity x1); 18.8% of 16 flows flagged (anomaly 18.8%). Reason given: "Anomaly: unlike normal traffic (score=-0.64)".
- **ssh_bruteforce**: Simulated a hydra password-guessing attack on SSH. **Missed**: no alert and none of 9 flows flagged - the detector saw this traffic as normal.
- **syn_flood**: Simulated an hping3 SYN flood against the web server. **Detected** in 1/1 run(s); first alert 15.6 s after the attack started. 1 alert(s) (dos x1); 3.1% of 10000 flows flagged (ml 3.1%). Reason given: "ML: DoS (p=0.97)".
- **http_flood**: Simulated an ApacheBench HTTP request flood. **Detected** in 1/1 run(s); first alert 17.1 s after the attack started. 1 alert(s) (unusual_activity x1); 4.1% of 3803 flows flagged (anomaly 4.1%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".
- **beaconing**: Simulated a compromised device calling home to a C2 server every ~5 s. **Missed**: no alert and none of 13 flows flagged - the detector saw this traffic as normal.
- **exfiltration**: Simulated a compromised device uploading 20 MB to an outside server. **Detected** in 1/1 run(s); first alert 16.2 s after the attack started. 1 alert(s) (unusual_activity x1); 100.0% of 20 flows flagged (anomaly 100.0%). Reason given: "Anomaly: unlike normal traffic (score=-0.68)".
- **dns_tunnel**: Simulated data smuggled out in thousands of odd DNS queries (the 'novel' attack). **Missed**: no alert and none of 312 flows flagged - the detector saw this traffic as normal.

## How to read this

- *Detected* = at least one console alert on the scenario's IP pair, raised during or after the scenario (up to the alert horizon). Each scenario uses its own source IP, so alerts cannot be mis-attributed and alert de-duplication cannot carry over between scenarios.
- *% flagged* = share of the scenario's flows the engine scored `suspicious` or `malicious`, split by the tier that decided (Tier 1 rules, Tier 2 ML classifier, Tier 3 anomaly).
- *Time to detect* = first alert `created_at` minus the scenario start. It includes the agent's 15 s nfstream idle timeout before a flow is exported, so ~20 s is the practical floor.
- *Export lag* = flow end -> row stored by the console (nfstream 15 s idle timeout + export + shipping + scoring); only available with `--from-db`.
- Per-run rows: `results.csv` / `results.json`. Attack windows: `attack_log.csv`.
