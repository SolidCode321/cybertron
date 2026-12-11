# CyberTron scenario benchmark

- Run: 2026-12-11T11:50:47.680Z -> 2026-12-11T14:42:15.474Z (UTC), console `http://localhost:8080`, flow source `postgres`
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- Sets: test_v2, benign_v2; repeats: 2 (highest repeat octet 2); seed base 10131
- Flows outside any scenario window (warm-up, clock ticker, IPv6 chatter): 10792 (466 flagged).

## Summary per variant set

| Set | Scenarios | Runs | Traffic time | Attack runs detected | Correctly named | Median time to detect | Benign FP flows | Benign FP alerts |
|---|---:|---:|---:|---|---|---:|---|---|
| test_v2 | 17 | 34 | 100.6 min | 30/34 (88.2%); per repeat 88.2% | 14/34 (41.2%); per repeat 41.2 ± 8.3% | 30.1 s | - | - |
| benign_v2 | 6 | 12 | 44.1 min | - | - | - | 220/222 (99.1%) | 16 (per repeat 8.0) |

## Blind held-out set test_v2 (built without looking at the detectors - the final score)

| Scenario | Detected | Correctly named (expected kind) | Time to detect | % flows flagged | rules / ml / anomaly % | Alerts (kinds) | Flows | Export lag p50 |
|---|---|---|---:|---:|---|---|---:|---:|
| t2_telnet_sweep | yes (2/2) | 2/2 (network_sweep/port_scan) | 17.0 ± 0.1 s | 100.0 | 99.5 / 0.0 / 0.5 | 4 (2.0/run) [unusual_activity x2, network_sweep x2] | 16386 | 17.1 s |
| t2_ping_sweep | no (0/2) | 0/2 (network_sweep/port_scan) | - | 0.0 | 0.0 / 0.0 / 0.0 | 0 (0.0/run) [-] | 46 | 20.8 s |
| t2_lateral_smb | yes (2/2) | 2/2 (network_sweep/port_scan) | 49.8 ± 23.6 s | 6.3 ± 3.9 | 3.6 / 0.0 / 2.7 | 3 (1.5 ± 0.7/run) [unusual_activity x1, network_sweep x2] | 220 | 18.6 s |
| t2_version_light | yes (2/2) | 2/2 (network_sweep/port_scan) | 17.9 ± 0.6 s | 76.3 ± 3.7 | 68.4 / 0.0 / 7.9 | 3 (1.5 ± 0.7/run) [port_scan x2, unusual_activity x1] | 38 | 17.6 s |
| t2_slow_scan | yes (2/2) | 0/2 (network_sweep/port_scan) | 75.8 ± 23.5 s | 52.5 ± 7.6 | 0.0 / 0.0 / 52.8 | 2 (1.0/run) [unusual_activity x2] | 36 | 21.6 s |
| t2_telnet_brute | yes (2/2) | 2/2 (brute_force) | 21.2 ± 2.1 s | 100.0 | 79.5 / 0.0 / 20.5 | 4 (2.0/run) [unusual_activity x2, brute_force x2] | 88 | 19.9 s |
| t2_webadmin_brute | yes (2/2) | 0/2 (brute_force) | 17.9 ± 0.8 s | 99.4 ± 0.8 | 0.0 / 0.0 / 99.4 | 2 (1.0/run) [unusual_activity x2] | 506 | 17.6 s |
| t2_imap_spray | yes (2/2) | 0/2 (brute_force) | 80.1 ± 0.5 s | 100.0 | 37.5 / 0.0 / 62.5 | 4 (2.0/run) [unusual_activity x2, botnet x2] | 16 | 23.9 s |
| t2_udp_flood | yes (2/2) | 2/2 (ddos/dos) | 16.8 ± 0.5 s | 100.0 | 98.6 / 0.0 / 1.4 | 4 (2.0/run) [unusual_activity x2, dos x2] | 29833 | 17.1 s |
| t2_slowloris | yes (2/2) | 1/2 (ddos/dos/web_attack) | 69.7 ± 10.8 s | 100.0 | 12.9 / 0.0 / 87.1 | 4 (2.0 ± 1.4/run) [unusual_activity x3, dos x1] | 1030 | 17.4 s |
| t2_icmp_flood | no (0/2) | 0/2 (ddos/dos) | - | 100.0 | 0.0 / 0.0 / 100.0 | 0 (0.0/run) [-] | 2 | 26.6 s |
| t2_dns_beacon | yes (2/2) | 0/2 (botnet) | 40.4 ± 1.0 s | 100.0 | 0.0 / 0.0 / 100.0 | 2 (1.0/run) [unusual_activity x2] | 45 | 21.6 s |
| t2_beacon_long | yes (2/2) | 1/2 (botnet) | 116.8 ± 27.7 s | 100.0 | 9.1 / 0.0 / 90.9 | 3 (1.5 ± 0.7/run) [unusual_activity x2, botnet x1] | 11 | 21.5 s |
| t2_beacon_jitter | yes (2/2) | 0/2 (botnet) | 37.4 ± 14.6 s | 100.0 | 0.0 / 0.0 / 100.0 | 2 (1.0/run) [unusual_activity x2] | 32 | 23.1 s |
| t2_exfil_dns | yes (2/2) | 2/2 (dns_tunnel/exfiltration) | 17.4 ± 0.4 s | 100.0 | 96.2 / 0.0 / 3.8 | 4 (2.0/run) [unusual_activity x2, dns_tunnel x2] | 469 | 18.1 s |
| t2_exfil_burst | yes (2/2) | 0/2 (exfiltration) | 18.7 s | 100.0 | 0.0 / 0.0 / 100.0 | 2 (1.0/run) [unusual_activity x2] | 60 | 19.7 s |
| t2_exfil_icmp | yes (2/2) | 0/2 (exfiltration) | 157.4 ± 6.9 s | 100.0 | 0.0 / 0.0 / 100.0 | 2 (1.0/run) [unusual_activity x2] | 4 | 22.4 s |

- **t2_telnet_sweep**: Simulated an infected device's masscan Telnet sweep of 4096 outside addresses (120 pps). **Detected** in 2/2 run(s); first alert 17.0 s after the attack started (median). Correctly named (network_sweep/port_scan) in 2/2. 4 alert(s) (unusual_activity x2, network_sweep x2); 100.0% of 16386 flows flagged (rules 99.5%, anomaly 0.5%). Reason given: "Anomaly: unlike normal traffic (score=-0.62)".
- **t2_ping_sweep**: Simulated a compromised device ping-sweeping the home /24. **Missed**: no alert and none of 46 flows flagged - the detector saw this traffic as normal.
- **t2_lateral_smb**: Simulated lateral movement: SMB/RDP/WinRM/SSH connect() scan of 79 LAN hosts. **Detected** in 2/2 run(s); first alert 49.8 s after the attack started (median). Correctly named (network_sweep/port_scan) in 2/2. 3 alert(s) (unusual_activity x1, network_sweep x2); 6.4% of 220 flows flagged (rules 3.6%, anomaly 2.7%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".
- **t2_version_light**: Simulated an nmap -sV --version-light scan of 8 ports. **Detected** in 2/2 run(s); first alert 17.9 s after the attack started (median). Correctly named (network_sweep/port_scan) in 2/2. 3 alert(s) (port_scan x2, unusual_activity x1); 76.3% of 38 flows flagged (rules 68.4%, anomaly 7.9%). Reason given: "Service probe: 10.77.1.134 checked 6 ports on 10.77.0.10 within 60 s with only tiny exchanges (6 refused or empty connections)".
- **t2_slow_scan**: Simulated a low-and-slow connect() scan, one port every 10-40 s. **Detected** in 2/2 run(s); first alert 75.8 s after the attack started (median). Correctly named (network_sweep/port_scan) in 0/2. 2 alert(s) (unusual_activity x2); 52.8% of 36 flows flagged (anomaly 52.8%). Reason given: "Anomaly: unlike normal traffic (score=-0.63)".
- **t2_telnet_brute**: Simulated a medusa Telnet brute force with IoT default passwords. **Detected** in 2/2 run(s); first alert 21.2 s after the attack started (median). Correctly named (brute_force) in 2/2. 4 alert(s) (unusual_activity x2, brute_force x2); 100.0% of 88 flows flagged (rules 79.5%, anomaly 20.5%). Reason given: "Unusual for this device (score=-1561.27); new service".
- **t2_webadmin_brute**: Simulated a medusa HTTP basic-auth brute force on a camera web admin page. **Detected** in 2/2 run(s); first alert 17.9 s after the attack started (median). Correctly named (brute_force) in 0/2. 2 alert(s) (unusual_activity x2); 99.4% of 506 flows flagged (anomaly 99.4%). Reason given: "Unusual for this device (score=-343.27)".
- **t2_imap_spray**: Simulated an IMAP password spray, one login per minute across 8 accounts. **Detected** in 2/2 run(s); first alert 80.1 s after the attack started (median). Correctly named (brute_force) in 0/2. 4 alert(s) (unusual_activity x2, botnet x2); 100.0% of 16 flows flagged (rules 37.5%, anomaly 62.5%). Reason given: "Unusual for this device (score=-1360.70); new service".
- **t2_udp_flood**: Simulated an hping3 UDP flood on a game-server port (~333 pps). **Detected** in 2/2 run(s); first alert 16.8 s after the attack started (median). Correctly named (ddos/dos) in 2/2. 4 alert(s) (unusual_activity x2, dos x2); 100.0% of 29833 flows flagged (rules 98.6%, anomaly 1.4%). Reason given: "First time this device used UDP port 2624".
- **t2_slowloris**: Simulated a slowloris attack holding 150 half-open HTTP requests. **Detected** in 2/2 run(s); first alert 69.7 s after the attack started (median). Correctly named (ddos/dos/web_attack) in 1/2. 4 alert(s) (unusual_activity x3, dos x1); 100.0% of 1030 flows flagged (rules 12.9%, anomaly 87.1%). Reason given: "Unusual for this device (score=-2547.14)".
- **t2_icmp_flood**: Simulated an hping3 ICMP flood with 1200-byte pings (400 pps). **Missed** (no alert), although 100.0% of 2 flows were flagged (anomaly 100.0%) - de-duplication or alert rules held them back.
- **t2_dns_beacon**: Simulated DNS C2 check-ins via the home resolver every 20 s +-15 %. **Detected** in 2/2 run(s); first alert 40.4 s after the attack started (median). Correctly named (botnet) in 0/2. 2 alert(s) (unusual_activity x2); 100.0% of 45 flows flagged (anomaly 100.0%). Reason given: "Unusual for this device (score=-465.18); new service".
- **t2_beacon_long**: Simulated HTTPS-like beaconing to :8443 every 90 s +-30 %. **Detected** in 2/2 run(s); first alert 116.8 s after the attack started (median). Correctly named (botnet) in 1/2. 3 alert(s) (unusual_activity x2, botnet x1); 100.0% of 11 flows flagged (rules 9.1%, anomaly 90.9%). Reason given: "First time this device used TCP port 8443".
- **t2_beacon_jitter**: Simulated HTTP beaconing to :8080 every 15 s +-50 %. **Detected** in 2/2 run(s); first alert 37.4 s after the attack started (median). Correctly named (botnet) in 0/2. 2 alert(s) (unusual_activity x2); 100.0% of 32 flows flagged (anomaly 100.0%). Reason given: "First time this device used TCP port 8080".
- **t2_exfil_dns**: Simulated a 32 KB file exfiltrated in base64url DNS NULL queries via the home resolver. **Detected** in 2/2 run(s); first alert 17.4 s after the attack started (median). Correctly named (dns_tunnel/exfiltration) in 2/2. 4 alert(s) (unusual_activity x2, dns_tunnel x2); 100.0% of 469 flows flagged (rules 96.2%, anomaly 3.8%). Reason given: "Unusual for this device (score=-522.48); new service".
- **t2_exfil_burst**: Simulated 45 MB uploaded to TCP 9001 in 5 bursts. **Detected** in 2/2 run(s); first alert 18.7 s after the attack started (median). Correctly named (exfiltration) in 0/2. 2 alert(s) (unusual_activity x2); 100.0% of 60 flows flagged (anomaly 100.0%). Reason given: "Unusual for this device (score=-1338.70); new service".
- **t2_exfil_icmp**: Simulated a 768 KB file smuggled out in ping payloads. **Detected** in 2/2 run(s); first alert 157.4 s after the attack started (median). Correctly named (exfiltration) in 0/2. 2 alert(s) (unusual_activity x2); 100.0% of 4 flows flagged (anomaly 100.0%). Reason given: "Unusual for this device (score=-3710.73)".

## Benign household look-alikes v2 (false positives)

| Scenario | FP flows | % flows flagged | rules / ml / anomaly % | FP alerts (kinds) | Export lag p50 |
|---|---|---:|---|---|---:|
| b2_tv_stream | 153/153 | 100.0 | 30.1 / 0.0 / 69.9 | 4 (2.0/run) [unusual_activity x2, botnet x2] | 19.9 s |
| b2_nas_sync | 23/23 | 100.0 | 0.0 / 0.0 / 100.0 | 2 (1.0/run) [unusual_activity x2] | 21.1 s |
| b2_game_udp | 20/20 | 100.0 | 0.0 / 0.0 / 100.0 | 4 (2.0/run) [unusual_activity x4] | 22.3 s |
| b2_phone_mail | 8/8 | 100.0 | 0.0 / 0.0 / 100.0 | 2 (1.0/run) [unusual_activity x2] | 25.4 s |
| b2_speaker_heartbeat | 14/14 | 100.0 | 28.6 / 0.0 / 71.4 | 4 (2.0/run) [unusual_activity x2, botnet x2] | 19.5 s |
| b2_update_download | 2/4 | 50.0 | 0.0 / 0.0 / 50.0 | 0 (0.0/run) [-] | 30.9 s |

- **b2_tv_stream**: Simulated a smart TV streaming ~110 MB of video segments from a CDN. **False positives**: 153 of 153 flows flagged (rules 30.1%, anomaly 69.9%), 4 alert(s) (unusual_activity x2, botnet x2).
- **b2_nas_sync**: Simulated a NAS sync of 400 files (~85 MB) over an SMB-like port on the LAN. **False positives**: 23 of 23 flows flagged (anomaly 100.0%), 2 alert(s) (unusual_activity x2).
- **b2_game_udp**: Simulated a game console's UDP match traffic to a game server. **False positives**: 20 of 20 flows flagged (anomaly 100.0%), 4 alert(s) (unusual_activity x4).
- **b2_phone_mail**: Simulated a phone checking two IMAP mailboxes every 5 min. **False positives**: 8 of 8 flows flagged (anomaly 100.0%), 2 alert(s) (unusual_activity x2).
- **b2_speaker_heartbeat**: Simulated a smart speaker's cloud heartbeat every 60 s. **False positives**: 14 of 14 flows flagged (rules 28.6%, anomaly 71.4%), 4 alert(s) (unusual_activity x2, botnet x2).
- **b2_update_download**: Simulated a 100 MB software update download. **False positives**: 2 of 4 flows flagged (anomaly 50.0%), 0 alert(s) (-).

## How to read this

- **Dev vs test.** Dev variants are the ones detectors may be tuned against; test variants use other rates, intervals, ports, protocols, domains and wordlists and are only for final scoring. Report the *test* numbers (with `--repeat 3`); a large dev/test gap means over-fitting.
- *Detected* = at least one alert of an attack kind whose src or dst is the run's unique source alias, raised from the run's start until the alert horizon after its end. *Correctly named* = one of those alerts has the kind expected for the attack family (scan -> port_scan/network_sweep, brute force -> brute_force, flood -> dos/ddos, beaconing -> botnet, exfiltration -> exfiltration, DNS tunnel -> dns_tunnel).
- *% flagged* = share of the run's flows scored `suspicious`/`malicious`, split by deciding tier.
- *Time to detect* = first attack alert `created_at` minus the run start (includes the agent's 15 s nfstream idle timeout, so ~20 s is the floor). With several repeats: mean ± sd over runs.
- *Benign* rows: every flagged flow and every alert is a false positive. The look-alikes (periodic, backup, dns_heavy, ssh_admin) deliberately resemble beaconing, exfiltration, DNS tunnelling and brute force.
- Per-run rows: `results.csv` / `results.json` (`runs`, `summary`, `sets`). Windows: `attack_log.csv`.
