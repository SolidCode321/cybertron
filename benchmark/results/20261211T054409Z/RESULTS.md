# CyberTron scenario benchmark

- Run: 2026-12-11T05:45:14.815Z -> 2026-12-11T06:52:23.407Z (UTC), console `http://localhost:8080`, flow source `postgres`
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- Sets: dev, test, benign; repeats: 1 (highest repeat octet 1); seed base 10100
- Flows outside any scenario window (warm-up, clock ticker, IPv6 chatter): 4113 (3 flagged).

## Summary per variant set

| Set | Scenarios | Runs | Traffic time | Attack runs detected | Correctly named | Median time to detect | Benign FP flows | Benign FP alerts |
|---|---:|---:|---:|---|---|---:|---|---|
| dev | 8 | 8 | 5.8 min | 6/8 (75.0%) | 4/8 (50.0%) | 19.6 s | - | - |
| test | 14 | 14 | 31.6 min | 12/14 (85.7%) | 10/14 (71.4%) | 26.5 s | - | - |
| benign | 6 | 6 | 13.5 min | - | - | - | 23/442 (5.2%) | 3 |

## Dev variants (used for tuning - not a fair score)

| Scenario | Detected | Correctly named (expected kind) | Time to detect | % flows flagged | rules / ml / anomaly % | Alerts (kinds) | Flows | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---:|
| port_scan | yes (1/1) | 1/1 (network_sweep/port_scan) | 16.4 s | 98.0 | 98.0 / 0.0 / 0.0 | 1 [port_scan x1] | 1000 | 20.9 s |
| service_scan | no (0/1) | 0/1 (network_sweep/port_scan) | - | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 17 | 20.3 s |
| ssh_bruteforce | yes (1/1) | 0/1 (brute_force) | 27.2 s | 88.9 | 0.0 / 0.0 / 88.9 | 1 [unusual_activity x1] | 9 | 20.2 s |
| syn_flood | yes (1/1) | 1/1 (ddos/dos) | 16.1 s | 1.6 | 0.0 / 1.6 / 0.0 | 1 [dos x1] | 10000 | 17.8 s |
| http_flood | no (0/1) | 0/1 (ddos/dos/web_attack) | - | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 3808 | 24.0 s |
| beaconing | yes (1/1) | 1/1 (botnet) | 210.3 s | 9.8 | 9.8 / 0.0 / 0.0 | 1 [botnet x1] | 41 | 21.1 s |
| exfiltration | yes (1/1) | 0/1 (exfiltration) | 21.2 s | 100.0 | 0.0 / 0.0 / 100.0 | 1 [unusual_activity x1] | 20 | 20.5 s |
| dns_tunnel | yes (1/1) | 1/1 (dns_tunnel) | 18.0 s | 98.0 | 97.1 / 0.0 / 1.0 | 2 [unusual_activity x1, dns_tunnel x1] | 307 | 17.6 s |

- **port_scan**: Simulated an nmap SYN scan of the top 1000 ports. **Detected** in 1/1 run(s); first alert 16.4 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 1 alert(s) (port_scan x1); 98.0% of 1000 flows flagged (rules 98.0%). Reason given: "Port scan (vertical): 10.77.1.102 probed 21 distinct ports on 10.77.0.10 within 60s".
- **service_scan**: Simulated an nmap service/version scan of a few ports. **Missed**: no alert and none of 17 flows flagged - the detector saw this traffic as normal.
- **ssh_bruteforce**: Simulated a hydra password-guessing attack on SSH (4 threads). **Detected** in 1/1 run(s); first alert 27.2 s after the attack started (median). Correctly named (brute_force) in 0/1. 1 alert(s) (unusual_activity x1); 88.9% of 9 flows flagged (anomaly 88.9%). Reason given: "Unusual for this device (score=-0.76)".
- **syn_flood**: Simulated an hping3 SYN flood against the web server (500 pps). **Detected** in 1/1 run(s); first alert 16.1 s after the attack started (median). Correctly named (ddos/dos) in 1/1. 1 alert(s) (dos x1); 1.6% of 10000 flows flagged (ml 1.6%). Reason given: "ML: DoS (p=0.97)".
- **http_flood**: Simulated an ApacheBench HTTP request flood (20 concurrent). **Missed**: no alert and none of 3808 flows flagged - the detector saw this traffic as normal.
- **beaconing**: Simulated a compromised device calling home over HTTP every 5 s +-20 %. **Detected** in 1/1 run(s); first alert 210.3 s after the attack started (median). Correctly named (botnet) in 1/1. 1 alert(s) (botnet x1); 9.8% of 41 flows flagged (rules 9.8%). Reason given: "Regular check-ins: 10.77.1.107 contacted 100.66.0.99:80 38 times, about every 5 s (timing varies 12%) over 3 min".
- **exfiltration**: Simulated a compromised device uploading 20 MB over HTTP to an outside server. **Detected** in 1/1 run(s); first alert 21.2 s after the attack started (median). Correctly named (exfiltration) in 0/1. 1 alert(s) (unusual_activity x1); 100.0% of 20 flows flagged (anomaly 100.0%). Reason given: "Unusual for this device (score=-0.75)".
- **dns_tunnel**: Simulated data smuggled out in long hex DNS labels, 8 queries/s. **Detected** in 1/1 run(s); first alert 18.0 s after the attack started (median). Correctly named (dns_tunnel) in 1/1. 2 alert(s) (unusual_activity x1, dns_tunnel x1); 98.0% of 307 flows flagged (rules 97.1%, anomaly 1.0%). Reason given: "Unusual for this device (score=-0.76)".

## Held-out test variants (the honest score)

| Scenario | Detected | Correctly named (expected kind) | Time to detect | % flows flagged | rules / ml / anomaly % | Alerts (kinds) | Flows | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---:|
| ssh_bruteforce_slow | yes (1/1) | 0/1 (brute_force) | 27.1 s | 80.0 | 0.0 / 0.0 / 80.0 | 1 [unusual_activity x1] | 5 | 20.0 s |
| ftp_bruteforce | no (0/1) | 0/1 (brute_force) | - | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 18 | 20.4 s |
| port_scan_connect | yes (1/1) | 1/1 (network_sweep/port_scan) | 16.1 s | 98.0 | 98.0 / 0.0 / 0.0 | 1 [port_scan x1] | 1000 | 22.5 s |
| port_scan_slow | yes (1/1) | 1/1 (network_sweep/port_scan) | 25.8 s | 86.7 | 86.7 / 0.0 / 0.0 | 1 [port_scan x1] | 150 | 18.7 s |
| udp_scan | yes (1/1) | 1/1 (network_sweep/port_scan) | 19.9 s | 75.8 | 75.8 / 0.0 / 0.0 | 1 [port_scan x1] | 95 | 21.6 s |
| syn_flood_ssh | yes (1/1) | 1/1 (ddos/dos) | 16.3 s | 99.8 | 99.8 / 0.0 / 0.0 | 2 [brute_force x1, dos x1] | 6000 | 17.4 s |
| http_flood_slow | no (0/1) | 0/1 (ddos/dos/web_attack) | - | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 1501 | 23.8 s |
| beacon_slow_http | yes (1/1) | 1/1 (botnet) | 222.6 s | 22.2 | 22.2 / 0.0 / 0.0 | 1 [botnet x1] | 9 | 18.4 s |
| beacon_tls | yes (1/1) | 1/1 (botnet) | 112.8 s | 44.4 | 22.2 / 0.0 / 22.2 | 2 [unusual_activity x1, botnet x1] | 9 | 17.8 s |
| beacon_udp | yes (1/1) | 1/1 (botnet) | 46.6 s | 66.7 | 33.3 / 0.0 / 33.3 | 2 [unusual_activity x1, botnet x1] | 9 | 21.6 s |
| dns_tunnel_b32 | yes (1/1) | 1/1 (dns_tunnel) | 18.0 s | 90.4 | 83.7 / 0.0 / 6.7 | 2 [unusual_activity x1, dns_tunnel x1] | 178 | 18.4 s |
| dns_tunnel_short | yes (1/1) | 1/1 (dns_tunnel) | 29.2 s | 82.0 | 80.7 / 0.0 / 1.3 | 2 [unusual_activity x1, dns_tunnel x1] | 150 | 19.0 s |
| exfil_chunked | yes (1/1) | 1/1 (exfiltration) | 20.1 s | 100.0 | 36.7 / 0.0 / 63.3 | 3 [unusual_activity x1, botnet x1, exfiltration x1] | 30 | 21.0 s |
| exfil_drip | yes (1/1) | 0/1 (exfiltration) | 196.8 s | 28.3 | 28.3 / 0.0 / 0.0 | 1 [botnet x1] | 60 | 20.1 s |

- **ssh_bruteforce_slow**: Simulated a slow SSH brute force (1 thread, 3 s waits, other user list). **Detected** in 1/1 run(s); first alert 27.1 s after the attack started (median). Correctly named (brute_force) in 0/1. 1 alert(s) (unusual_activity x1); 80.0% of 5 flows flagged (anomaly 80.0%). Reason given: "Unusual for this device (score=-0.76)".
- **ftp_bruteforce**: Simulated a hydra brute force against the victim's FTP server. **Missed**: no alert and none of 18 flows flagged - the detector saw this traffic as normal.
- **port_scan_connect**: Simulated an nmap TCP connect() scan of the top 1000 ports. **Detected** in 1/1 run(s); first alert 16.1 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 1 alert(s) (port_scan x1); 98.0% of 1000 flows flagged (rules 98.0%). Reason given: "Port scan (vertical): 10.77.1.112 probed 21 distinct ports on 10.77.0.10 within 60s".
- **port_scan_slow**: Simulated a slow nmap -T2 SYN scan of the top 150 ports. **Detected** in 1/1 run(s); first alert 25.8 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 1 alert(s) (port_scan x1); 86.7% of 150 flows flagged (rules 86.7%). Reason given: "Port scan (vertical): 10.77.1.113 probed 21 distinct ports on 10.77.0.10 within 60s".
- **udp_scan**: Simulated an nmap UDP scan of the top 50 ports. **Detected** in 1/1 run(s); first alert 19.9 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 1 alert(s) (port_scan x1); 75.8% of 95 flows flagged (rules 75.8%). Reason given: "Port scan (vertical): 10.77.1.114 probed 21 distinct ports on 10.77.0.10 within 60s".
- **syn_flood_ssh**: Simulated an hping3 SYN flood against SSH at 250 pps. **Detected** in 1/1 run(s); first alert 16.3 s after the attack started (median). Correctly named (ddos/dos) in 1/1. 2 alert(s) (brute_force x1, dos x1); 99.8% of 6000 flows flagged (rules 99.8%). Reason given: "Password guessing: 50 login attempts from 10.77.1.115 to 10.77.0.10:22 (SSH) in 2 min".
- **http_flood_slow**: Simulated a lighter HTTP flood (4 concurrent, other page). **Missed**: no alert and none of 1501 flows flagged - the detector saw this traffic as normal.
- **beacon_slow_http**: Simulated HTTP beaconing every 30 s +-10 %. **Detected** in 1/1 run(s); first alert 222.6 s after the attack started (median). Correctly named (botnet) in 1/1. 1 alert(s) (botnet x1); 22.2% of 9 flows flagged (rules 22.2%). Reason given: "Regular check-ins: 10.77.1.117 contacted 100.66.0.99:80 8 times, about every 29 s (timing varies 3%) over 3 min".
- **beacon_tls**: Simulated HTTPS-like TCP/443 beaconing every 30 s +-10 %. **Detected** in 1/1 run(s); first alert 112.8 s after the attack started (median). Correctly named (botnet) in 1/1. 2 alert(s) (unusual_activity x1, botnet x1); 44.4% of 9 flows flagged (rules 22.2%, anomaly 22.2%). Reason given: "Unusual for this device (score=-0.76)".
- **beacon_udp**: Simulated UDP beaconing to port 4500 every 30 s +-10 %. **Detected** in 1/1 run(s); first alert 46.6 s after the attack started (median). Correctly named (botnet) in 1/1. 2 alert(s) (unusual_activity x1, botnet x1); 66.7% of 9 flows flagged (rules 33.3%, anomaly 33.3%). Reason given: "Unusual for this device (score=-0.75)".
- **dns_tunnel_b32**: Simulated DNS tunnelling with base32 TXT queries under another domain, 2 queries/s. **Detected** in 1/1 run(s); first alert 18.0 s after the attack started (median). Correctly named (dns_tunnel) in 1/1. 2 alert(s) (unusual_activity x1, dns_tunnel x1); 90.4% of 178 flows flagged (rules 83.7%, anomaly 6.7%). Reason given: "Unusual for this device (score=-0.76)".
- **dns_tunnel_short**: Simulated DNS tunnelling with short 20-char labels and mixed query types, 1 query/s. **Detected** in 1/1 run(s); first alert 29.2 s after the attack started (median). Correctly named (dns_tunnel) in 1/1. 2 alert(s) (unusual_activity x1, dns_tunnel x1); 82.0% of 150 flows flagged (rules 80.7%, anomaly 1.3%). Reason given: "Unusual for this device (score=-0.76)".
- **exfil_chunked**: Simulated 60 MB exfiltrated in 2 MB HTTP POSTs over 5 min to port 8080. **Detected** in 1/1 run(s); first alert 20.1 s after the attack started (median). Correctly named (exfiltration) in 1/1. 3 alert(s) (unusual_activity x1, botnet x1, exfiltration x1); 100.0% of 30 flows flagged (rules 36.7%, anomaly 63.3%). Reason given: "Unusual for this device (score=-0.75)".
- **exfil_drip**: Simulated a slow drip: ~15 MB as 256 KB HTTPS-like uploads every ~4 s. **Detected** in 1/1 run(s); first alert 196.8 s after the attack started (median). Correctly named (exfiltration) in 0/1. 1 alert(s) (botnet x1); 28.3% of 60 flows flagged (rules 28.3%). Reason given: "Regular check-ins: 10.77.1.123 contacted 100.66.1.123:443 44 times, about every 4 s (timing varies 25%) over 3 min".

## Benign traffic and look-alikes (false positives)

| Scenario | FP flows | % flows flagged | rules / ml / anomaly % | FP alerts (kinds) | Export lag p50 |
|---|---|---:|---|---|---:|
| benign_web | 13/19 | 68.4 | 0.0 / 0.0 / 68.4 | 1 [unusual_activity x1] | 20.3 s |
| benign_ssh | 0/5 | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 25.8 s |
| benign_periodic | 0/10 | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 18.6 s |
| benign_backup | 4/4 | 100.0 | 0.0 / 0.0 / 100.0 | 1 [unusual_activity x1] | 29.0 s |
| benign_dns_heavy | 6/399 | 1.5 | 0.0 / 0.0 / 1.5 | 1 [unusual_activity x1] | 17.6 s |
| benign_ssh_admin | 0/5 | 0.0 | 0.0 / 0.0 / 0.0 | 0 [-] | 19.6 s |

- **benign_web**: Simulated a family member browsing the home web server. **False positives**: 13 of 19 flows flagged (anomaly 68.4%), 1 alert(s) (unusual_activity x1).
- **benign_ssh**: Simulated the owner logging in over SSH with the right password, 5 times in ~30 s. No false alarms: none of 5 flows was flagged.
- **benign_periodic**: Simulated clock sync (NTP every 64 s) + an update check every ~3 min to a cloud host. No false alarms: none of 10 flows was flagged.
- **benign_backup**: Simulated an 80 MB cloud backup upload to an outside backup host. **False positives**: 4 of 4 flows flagged (anomaly 100.0%), 1 alert(s) (unusual_activity x1).
- **benign_dns_heavy**: Simulated heavy browsing: 200 distinct normal domain names resolved in ~100 s. **False positives**: 6 of 399 flows flagged (anomaly 1.5%), 1 alert(s) (unusual_activity x1).
- **benign_ssh_admin**: Simulated 5 legitimate admin SSH logins spread over 2 minutes. No false alarms: none of 5 flows was flagged.

## How to read this

- **Dev vs test.** Dev variants are the ones detectors may be tuned against; test variants use other rates, intervals, ports, protocols, domains and wordlists and are only for final scoring. Report the *test* numbers (with `--repeat 3`); a large dev/test gap means over-fitting.
- *Detected* = at least one alert of an attack kind whose src or dst is the run's unique source alias, raised from the run's start until the alert horizon after its end. *Correctly named* = one of those alerts has the kind expected for the attack family (scan -> port_scan/network_sweep, brute force -> brute_force, flood -> dos/ddos, beaconing -> botnet, exfiltration -> exfiltration, DNS tunnel -> dns_tunnel).
- *% flagged* = share of the run's flows scored `suspicious`/`malicious`, split by deciding tier.
- *Time to detect* = first attack alert `created_at` minus the run start (includes the agent's 15 s nfstream idle timeout, so ~20 s is the floor). With several repeats: mean ± sd over runs.
- *Benign* rows: every flagged flow and every alert is a false positive. The look-alikes (periodic, backup, dns_heavy, ssh_admin) deliberately resemble beaconing, exfiltration, DNS tunnelling and brute force.
- Per-run rows: `results.csv` / `results.json` (`runs`, `summary`, `sets`). Windows: `attack_log.csv`.
