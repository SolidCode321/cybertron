# CyberTron scenario benchmark

- Run: 2026-12-11T07:07:16.797Z -> 2026-12-11T07:38:03.360Z (UTC), console `http://localhost:8080`, flow source `postgres`
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- Sets: dev, benign; repeats: 1 (highest repeat octet 1); seed base 10102
- Flows outside any scenario window (warm-up, clock ticker, IPv6 chatter): 1941 (5 flagged).

## Summary per variant set

| Set | Scenarios | Runs | Traffic time | Attack runs detected | Correctly named | Median time to detect | Benign FP flows | Benign FP alerts |
|---|---:|---:|---:|---|---|---:|---|---|
| dev | 10 | 10 | 7.0 min | 10/10 (100.0%) | 9/10 (90.0%) | 17.9 s | - | - |
| benign | 7 | 7 | 14.3 min | - | - | - | 22/464 (4.74%) | 3 |

## Dev variants (used for tuning - not a fair score)

| Scenario | Detected | Correctly named (expected kind) | Time to detect | % flows flagged | rules / ml / anomaly % | Alerts (kinds) | Flows | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---:|
| port_scan | yes (1/1) | 1/1 (network_sweep/port_scan) | 15.6 s | 99.5 | 99.5 / 0.0 / 0.0 | 1 [port_scan x1] | 1000 | 23.2 s |
| service_scan | yes (1/1) | 1/1 (network_sweep/port_scan) | 19.9 s | 70.6 | 64.7 / 0.0 / 5.9 | 2 [unusual_activity x1, port_scan x1] | 17 | 19.6 s |
| ssh_bruteforce | yes (1/1) | 1/1 (brute_force) | 36.5 s | 66.7 | 66.7 / 0.0 / 0.0 | 1 [brute_force x1] | 9 | 25.5 s |
| syn_flood | yes (1/1) | 1/1 (ddos/dos) | 16.9 s | 99.0 | 98.7 / 0.3 / 0.0 | 2 [dos x2] | 10000 | 17.9 s |
| http_flood | yes (1/1) | 1/1 (ddos/dos/web_attack) | 15.7 s | 95.4 | 94.7 / 0.0 / 0.6 | 2 [unusual_activity x1, dos x1] | 3783 | 20.6 s |
| beaconing | yes (1/1) | 1/1 (botnet) | 69.4 s | 12.2 | 9.8 / 0.0 / 2.4 | 2 [unusual_activity x1, botnet x1] | 41 | 20.5 s |
| exfiltration | yes (1/1) | 0/1 (exfiltration) | 17.5 s | 100.0 | 0.0 / 0.0 / 100.0 | 1 [unusual_activity x1] | 20 | 18.3 s |
| dns_tunnel | yes (1/1) | 1/1 (dns_tunnel) | 18.4 s | 97.1 | 97.1 / 0.0 / 0.0 | 1 [dns_tunnel x1] | 311 | 17.9 s |
| ftp_bruteforce_fast | yes (1/1) | 1/1 (brute_force) | 31.2 s | 81.2 | 81.2 / 0.0 / 0.0 | 1 [brute_force x1] | 16 | 17.3 s |
| http_flood_sustained | yes (1/1) | 1/1 (ddos/dos/web_attack) | 17.0 s | 86.1 | 71.3 / 0.0 / 14.9 | 2 [unusual_activity x1, dos x1] | 700 | 17.6 s |

- **port_scan**: Simulated an nmap SYN scan of the top 1000 ports. **Detected** in 1/1 run(s); first alert 15.6 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 1 alert(s) (port_scan x1); 99.5% of 1000 flows flagged (rules 99.5%). Reason given: "Service probe: 10.77.1.102 checked 6 ports on 10.77.0.10 within 60 s with only tiny exchanges (6 refused or empty connections)".
- **service_scan**: Simulated an nmap service/version scan of a few ports. **Detected** in 1/1 run(s); first alert 19.9 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 2 alert(s) (unusual_activity x1, port_scan x1); 70.6% of 17 flows flagged (rules 64.7%, anomaly 5.9%). Reason given: "Anomaly: unlike normal traffic (score=-0.64)".
- **ssh_bruteforce**: Simulated a hydra password-guessing attack on SSH (4 threads). **Detected** in 1/1 run(s); first alert 36.5 s after the attack started (median). Correctly named (brute_force) in 1/1. 1 alert(s) (brute_force x1); 66.7% of 9 flows flagged (rules 66.7%). Reason given: "Password guessing: about 10 login attempts from 10.77.1.104 to 10.77.0.10:22 (SSH) over 4 connections in 2 min".
- **syn_flood**: Simulated an hping3 SYN flood against the web server (500 pps). **Detected** in 1/1 run(s); first alert 16.9 s after the attack started (median). Correctly named (ddos/dos) in 1/1. 2 alert(s) (dos x2); 99.0% of 10000 flows flagged (rules 98.7%, ml 0.3%). Reason given: "ML: DoS (p=0.97)".
- **http_flood**: Simulated an ApacheBench HTTP request flood (20 concurrent). **Detected** in 1/1 run(s); first alert 15.7 s after the attack started (median). Correctly named (ddos/dos/web_attack) in 1/1. 2 alert(s) (unusual_activity x1, dos x1); 95.4% of 3783 flows flagged (rules 94.7%, anomaly 0.6%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".
- **beaconing**: Simulated a compromised device calling home over HTTP every 5 s +-20 %. **Detected** in 1/1 run(s); first alert 69.4 s after the attack started (median). Correctly named (botnet) in 1/1. 2 alert(s) (unusual_activity x1, botnet x1); 12.2% of 41 flows flagged (rules 9.8%, anomaly 2.4%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".
- **exfiltration**: Simulated a compromised device uploading 20 MB over HTTP to an outside server. **Detected** in 1/1 run(s); first alert 17.5 s after the attack started (median). Correctly named (exfiltration) in 0/1. 1 alert(s) (unusual_activity x1); 100.0% of 20 flows flagged (anomaly 100.0%). Reason given: "Anomaly: unlike normal traffic (score=-0.68)".
- **dns_tunnel**: Simulated data smuggled out in long hex DNS labels, 8 queries/s. **Detected** in 1/1 run(s); first alert 18.4 s after the attack started (median). Correctly named (dns_tunnel) in 1/1. 1 alert(s) (dns_tunnel x1); 97.1% of 311 flows flagged (rules 97.1%). Reason given: "Possible DNS tunnel: 10.77.1.109 looked up 30 different names under exfil-lab.test in 2 min, long random-looking names (average 58 characters)".
- **ftp_bruteforce_fast**: Simulated a hydra password-guessing attack on FTP (4 threads, dev wordlists). **Detected** in 1/1 run(s); first alert 31.2 s after the attack started (median). Correctly named (brute_force) in 1/1. 1 alert(s) (brute_force x1); 81.2% of 16 flows flagged (rules 81.2%). Reason given: "Password guessing: about 12 login attempts from 10.77.1.128 to 10.77.0.10:21 (FTP) over 4 connections in 2 min".
- **http_flood_sustained**: Simulated a sustained HTTP connection flood (~15-20 new connections/s for ~40 s). **Detected** in 1/1 run(s); first alert 17.0 s after the attack started (median). Correctly named (ddos/dos/web_attack) in 1/1. 2 alert(s) (unusual_activity x1, dos x1); 86.1% of 700 flows flagged (rules 71.3%, anomaly 14.9%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".

## Benign traffic and look-alikes (false positives)

| Scenario | FP flows | % flows flagged | rules / ml / anomaly % | FP alerts (kinds) | Export lag p50 |
|---|---|---:|---|---|---:|
| benign_web | 15/19 | 78.9 | 0.0 / 0.0 / 78.9 | 1 [unusual_activity x1] | 21.2 s |
| benign_ssh | 0/5 | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 18.9 s |
| benign_periodic | 0/10 | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 21.5 s |
| benign_backup | 4/4 | 100.0 | 0.0 / 0.0 / 100.0 | 1 [unusual_activity x1] | 19.3 s |
| benign_dns_heavy | 3/397 | 0.8 | 0.0 / 0.0 / 0.8 | 1 [unusual_activity x1] | 17.8 s |
| benign_ssh_admin | 0/5 | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 26.0 s |
| benign_ftp | 0/24 | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 18.6 s |

- **benign_web**: Simulated a family member browsing the home web server. **False positives**: 15 of 19 flows flagged (anomaly 78.9%), 1 alert(s) (unusual_activity x1).
- **benign_ssh**: Simulated the owner logging in over SSH with the right password, 5 times in ~30 s. No false alarms: none of 5 flows was flagged.
- **benign_periodic**: Simulated clock sync (NTP every 64 s) + an update check every ~3 min to a cloud host. No false alarms: none of 10 flows was flagged.
- **benign_backup**: Simulated an 80 MB cloud backup upload to an outside backup host. **False positives**: 4 of 4 flows flagged (anomaly 100.0%), 1 alert(s) (unusual_activity x1).
- **benign_dns_heavy**: Simulated heavy browsing: 200 distinct normal domain names resolved in ~100 s. **False positives**: 3 of 397 flows flagged (anomaly 0.8%), 1 alert(s) (unusual_activity x1).
- **benign_ssh_admin**: Simulated 5 legitimate admin SSH logins spread over 2 minutes. No false alarms: none of 5 flows was flagged.
- **benign_ftp**: Simulated 8 correct FTP logins (list + download) 4-9 s apart. No false alarms: none of 24 flows was flagged.

## How to read this

- **Dev vs test.** Dev variants are the ones detectors may be tuned against; test variants use other rates, intervals, ports, protocols, domains and wordlists and are only for final scoring. Report the *test* numbers (with `--repeat 3`); a large dev/test gap means over-fitting.
- *Detected* = at least one alert of an attack kind whose src or dst is the run's unique source alias, raised from the run's start until the alert horizon after its end. *Correctly named* = one of those alerts has the kind expected for the attack family (scan -> port_scan/network_sweep, brute force -> brute_force, flood -> dos/ddos, beaconing -> botnet, exfiltration -> exfiltration, DNS tunnel -> dns_tunnel).
- *% flagged* = share of the run's flows scored `suspicious`/`malicious`, split by deciding tier.
- *Time to detect* = first attack alert `created_at` minus the run start (includes the agent's 15 s nfstream idle timeout, so ~20 s is the floor). With several repeats: mean ± sd over runs.
- *Benign* rows: every flagged flow and every alert is a false positive. The look-alikes (periodic, backup, dns_heavy, ssh_admin) deliberately resemble beaconing, exfiltration, DNS tunnelling and brute force.
- Per-run rows: `results.csv` / `results.json` (`runs`, `summary`, `sets`). Windows: `attack_log.csv`.
