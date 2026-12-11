# CyberTron scenario benchmark

- Run: 2026-12-11T15:00:56.027Z -> 2026-12-11T15:13:23.826Z (UTC), console `http://localhost:8080`, flow source `postgres`
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- Sets: dev; repeats: 1 (highest repeat octet 1); seed base 10102
- Flows outside any scenario window (warm-up, clock ticker, IPv6 chatter): 855 (5 flagged).

## Summary per variant set

| Set | Scenarios | Runs | Traffic time | Attack runs detected | Correctly named | Median time to detect | Benign FP flows | Benign FP alerts |
|---|---:|---:|---:|---|---|---:|---|---|
| dev | 10 | 10 | 7.1 min | 10/10 (100.0%) | 9/10 (90.0%) | 64.8 s | - | - |

## Dev variants (used for tuning - not a fair score)

| Scenario | Detected | Correctly named (expected kind) | Time to detect | % flows flagged | rules / ml / anomaly % | Alerts (kinds) | Flows | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---:|
| port_scan | yes (1/1) | 1/1 (network_sweep/port_scan) | 62.8 s | 99.5 | 99.5 / 0.0 / 0.0 | 1 [port_scan x1] | 1000 | 67.6 s |
| service_scan | yes (1/1) | 1/1 (network_sweep/port_scan) | 68.8 s | 52.9 | 35.3 / 0.0 / 17.6 | 2 [unusual_activity x1, port_scan x1] | 17 | 66.4 s |
| ssh_bruteforce | yes (1/1) | 1/1 (brute_force) | 74.9 s | 66.7 | 66.7 / 0.0 / 0.0 | 1 [brute_force x1] | 9 | 62.6 s |
| syn_flood | yes (1/1) | 1/1 (ddos/dos) | 64.0 s | 99.0 | 98.8 / 0.3 / 0.0 | 2 [dos x2] | 10000 | 66.2 s |
| http_flood | yes (1/1) | 1/1 (ddos/dos/web_attack) | 61.9 s | 95.3 | 94.8 / 0.0 / 0.5 | 2 [unusual_activity x1, dos x1] | 3817 | 69.8 s |
| beaconing | yes (1/1) | 1/1 (botnet) | 247.8 s | 12.2 | 9.8 / 0.0 / 2.4 | 1 [botnet x1] | 41 | 65.7 s |
| exfiltration | yes (1/1) | 0/1 (exfiltration) | 62.8 s | 100.0 | 0.0 / 0.0 / 100.0 | 1 [unusual_activity x1] | 20 | 62.5 s |
| dns_tunnel | yes (1/1) | 1/1 (dns_tunnel) | 65.5 s | 97.1 | 97.1 / 0.0 / 0.0 | 1 [dns_tunnel x1] | 308 | 63.6 s |
| ftp_bruteforce_fast | yes (1/1) | 1/1 (brute_force) | 78.4 s | 81.2 | 81.2 / 0.0 / 0.0 | 1 [brute_force x1] | 16 | 62.6 s |
| http_flood_sustained | yes (1/1) | 1/1 (ddos/dos/web_attack) | 62.9 s | 78.4 | 65.4 / 0.0 / 13.0 | 2 [unusual_activity x1, dos x1] | 575 | 66.0 s |

- **port_scan**: Simulated an nmap SYN scan of the top 1000 ports. **Detected** in 1/1 run(s); first alert 62.8 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 1 alert(s) (port_scan x1); 99.5% of 1000 flows flagged (rules 99.5%). Reason given: "Service probe: 10.77.1.102 checked 6 ports on 10.77.0.10 within 60 s with only tiny exchanges (6 refused or empty connections)".
- **service_scan**: Simulated an nmap service/version scan of a few ports. **Detected** in 1/1 run(s); first alert 68.8 s after the attack started (median). Correctly named (network_sweep/port_scan) in 1/1. 2 alert(s) (unusual_activity x1, port_scan x1); 52.9% of 17 flows flagged (rules 35.3%, anomaly 17.6%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".
- **ssh_bruteforce**: Simulated a hydra password-guessing attack on SSH (4 threads). **Detected** in 1/1 run(s); first alert 74.9 s after the attack started (median). Correctly named (brute_force) in 1/1. 1 alert(s) (brute_force x1); 66.7% of 9 flows flagged (rules 66.7%). Reason given: "Password guessing: about 10 login attempts from 10.77.1.104 to 10.77.0.10:22 (SSH) over 4 connections in 2 min".
- **syn_flood**: Simulated an hping3 SYN flood against the web server (500 pps). **Detected** in 1/1 run(s); first alert 64.0 s after the attack started (median). Correctly named (ddos/dos) in 1/1. 2 alert(s) (dos x2); 99.0% of 10000 flows flagged (rules 98.8%, ml 0.3%). Reason given: "ML: DoS (p=0.97)".
- **http_flood**: Simulated an ApacheBench HTTP request flood (20 concurrent). **Detected** in 1/1 run(s); first alert 61.9 s after the attack started (median). Correctly named (ddos/dos/web_attack) in 1/1. 2 alert(s) (unusual_activity x1, dos x1); 95.3% of 3817 flows flagged (rules 94.8%, anomaly 0.5%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".
- **beaconing**: Simulated a compromised device calling home over HTTP every 5 s +-20 %. **Detected** in 1/1 run(s); first alert 247.8 s after the attack started (median). Correctly named (botnet) in 1/1. 1 alert(s) (botnet x1); 12.2% of 41 flows flagged (rules 9.8%, anomaly 2.4%). Reason given: "Regular check-ins: 10.77.1.107 contacted 100.66.0.99:80 38 times, about every 5 s (timing varies 12%) over 3 min".
- **exfiltration**: Simulated a compromised device uploading 20 MB over HTTP to an outside server. **Detected** in 1/1 run(s); first alert 62.8 s after the attack started (median). Correctly named (exfiltration) in 0/1. 1 alert(s) (unusual_activity x1); 100.0% of 20 flows flagged (anomaly 100.0%). Reason given: "Anomaly: unlike normal traffic (score=-0.68)".
- **dns_tunnel**: Simulated data smuggled out in long hex DNS labels, 8 queries/s. **Detected** in 1/1 run(s); first alert 65.5 s after the attack started (median). Correctly named (dns_tunnel) in 1/1. 1 alert(s) (dns_tunnel x1); 97.1% of 308 flows flagged (rules 97.1%). Reason given: "Possible DNS tunnel: 10.77.1.109 looked up 30 different names under exfil-lab.test in 2 min, long random-looking names (average 58 characters)".
- **ftp_bruteforce_fast**: Simulated a hydra password-guessing attack on FTP (4 threads, dev wordlists). **Detected** in 1/1 run(s); first alert 78.4 s after the attack started (median). Correctly named (brute_force) in 1/1. 1 alert(s) (brute_force x1); 81.2% of 16 flows flagged (rules 81.2%). Reason given: "Password guessing: about 12 login attempts from 10.77.1.128 to 10.77.0.10:21 (FTP) over 4 connections in 2 min".
- **http_flood_sustained**: Simulated a sustained HTTP connection flood (~15-20 new connections/s for ~40 s). **Detected** in 1/1 run(s); first alert 62.9 s after the attack started (median). Correctly named (ddos/dos/web_attack) in 1/1. 2 alert(s) (unusual_activity x1, dos x1); 78.4% of 575 flows flagged (rules 65.4%, anomaly 13.0%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".

## How to read this

- **Dev vs test.** Dev variants are the ones detectors may be tuned against; test variants use other rates, intervals, ports, protocols, domains and wordlists and are only for final scoring. Report the *test* numbers (with `--repeat 3`); a large dev/test gap means over-fitting.
- *Detected* = at least one alert of an attack kind whose src or dst is the run's unique source alias, raised from the run's start until the alert horizon after its end. *Correctly named* = one of those alerts has the kind expected for the attack family (scan -> port_scan/network_sweep, brute force -> brute_force, flood -> dos/ddos, beaconing -> botnet, exfiltration -> exfiltration, DNS tunnel -> dns_tunnel).
- *% flagged* = share of the run's flows scored `suspicious`/`malicious`, split by deciding tier.
- *Time to detect* = first attack alert `created_at` minus the run start (includes the agent's 15 s nfstream idle timeout, so ~20 s is the floor). With several repeats: mean ± sd over runs.
- *Benign* rows: every flagged flow and every alert is a false positive. The look-alikes (periodic, backup, dns_heavy, ssh_admin) deliberately resemble beaconing, exfiltration, DNS tunnelling and brute force.
- Per-run rows: `results.csv` / `results.json` (`runs`, `summary`, `sets`). Windows: `attack_log.csv`.
