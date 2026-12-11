# CyberTron adaptivity demo - before vs after

- Console `http://localhost:8080`, one victim agent `74b4cdc7-8093-42e9-b69e-13f00dee0d2f` for both phases, 2026-12-10T21:08:24.056Z -> 2026-12-10T21:32:29.387Z (UTC).
- Model: random_forest 2026.12.10-1 (thresholds {'malicious': 0.8, 'suspicious': 0.5, 'anomaly_score': -0.616555})
- **Attacks detected: 1/4 before -> 4/4 after.**
- **Benign flows flagged (false positives): 26/38 (68.4%) before -> 0/41 (0.0%) after;** benign alerts 2 -> 0.

## What CyberTron was taught between the two phases

1. **User feedback -> rule promotion.** Acting as the user on phase A's alert `8660d5cc-31fd-4a87-b4bd-8da631ab5a1f` (unusual_activity, 10.77.1.108 -> 10.77.0.99, "Anomaly: unlike normal traffic (score=-0.68)"), the demo clicked *Always warn me about this computer*: `POST /api/v1/alerts/8660d5cc-31fd-4a87-b4bd-8da631ab5a1f/promote` with `{"action": "deny", "field": "dst_ip", "scope": "all"}`. Result: rule `deny dst_ip=10.77.0.99` (source `promoted`, all devices), reason "Promoted from alert 8660d5cc-31fd-4a87-b4bd-8da631ab5a1f: Anomaly: unlike normal traffic (score=-0.68)".
2. **Per-device baseline learning.** The victim ran normal household traffic (web browsing + SSH logins from 10.77.0.20) for 329 s in 4 rounds, until it had 1384 eligible flows (minimum 500). Eligible = not flagged by Tier 1/2, so the lab's 1/s clock ticker and the phase-A traffic count too. The demo then ran `app.baseline.run_baseline_cycle(get_sessionmaker(), get_settings())` in the worker container. The worker runs this same cycle by itself every 15 min; calling it directly only shortens the wait. Trained on 1384 flows, threshold -0.67452 (~1% of the device's own normal flows fall below it), model version 1.
   - `GET /agents` baseline after phase A: `{"status": "learning", "eligible_flows": 173, "min_flows": 500, "progress": 0.346, "trained_at": null, "version": 0}`
   - `GET /agents` baseline after training: `{"status": "active", "eligible_flows": 1384, "min_flows": 500, "progress": 1.0, "trained_at": "2026-12-10T21:23:04.082664Z", "version": 1}`
   - The demo then waited 75 s (worker baseline cache 60 s, rule cache 30 s) before phase B.

## Before vs after

| Scenario | Before: detected | Before: % flagged | Before: alerts | After: detected | After: % flagged | After: alerts | What changed and why |
|---|---|---|---|---|---|---|---|
| benign_web (x2) | n/a (benign) | 68.4% of 38 | 2 (unusual_activity x2) | n/a (benign) | 0.0% of 41 | 0 | 68.4% -> 0.0% of flows flagged; FP alerts 2 -> 0: fewer false alarms: Tier 3 now compares this device's traffic against its own learned baseline (normal browsing of its web server) instead of the global CIC-IDS2017 model. |
| beaconing | no | 0.0% of 13 | 0 | yes | 100.0% of 12 | 1 (flagged_by_rule x1) | 0.0% -> 100.0% of flows flagged. Now caught by Tier 1: the deny rule `dst_ip=10.77.0.99` the user created from phase A's exfiltration alert (100.0% decided by rules). This is a *different* attack that happens to talk to the same C2 server. It is learning from feedback, but rule-based: anything sent to that address is flagged, whatever it looks like; the ML/anomaly models did not get smarter. |
| dns_tunnel | no | 0.0% of 307 | 0 | yes | 100.0% of 306 | 1 (flagged_by_rule x1) | 0.0% -> 100.0% of flows flagged. Now caught by Tier 1: the deny rule `dst_ip=10.77.0.99` the user created from phase A's exfiltration alert (100.0% decided by rules). This is a *different* attack that happens to talk to the same C2 server. It is learning from feedback, but rule-based: anything sent to that address is flagged, whatever it looks like; the ML/anomaly models did not get smarter. |
| exfiltration | yes | 100.0% of 20 | 1 (unusual_activity x1) | yes | 100.0% of 20 | 1 (flagged_by_rule x1) | 100.0% -> 100.0% of flows flagged. Now caught by Tier 1: the deny rule `dst_ip=10.77.0.99` the user created from phase A's exfiltration alert (100.0% decided by rules). This is the same exfiltration traffic the user confirmed. It is learning from feedback, but rule-based: anything sent to that address is flagged, whatever it looks like; the ML/anomaly models did not get smarter. |
| ssh_bruteforce | no | 0.0% of 9 | 0 | yes | 88.9% of 9 | 1 (unusual_activity x1) | 0.0% -> 88.9% of flows flagged; alerts 0 -> 1. No feedback was given for this attack: the change comes from Tier 3 judging the flows against this device's learned baseline (tiers after: anomaly 88.9%). Hydra's many short failed-login SSH connections do not look like this device's normal SSH sessions, so they fall below its threshold. It is reported as 'unusual activity', not named as a brute force. |

Deciding tier per scenario (share of flows; rules / ml / anomaly):

- **benign_web**: before 0.0 / 0.0 / 68.4%, after 0.0 / 0.0 / 0.0%. Top reasons after: -
- **beaconing**: before 0.0 / 0.0 / 0.0%, after 100.0 / 0.0 / 0.0%. Top reasons after: {'Matched user deny rule dst_ip=10.77.0.99: Promoted from aler': 12}
- **dns_tunnel**: before 0.0 / 0.0 / 0.0%, after 100.0 / 0.0 / 0.0%. Top reasons after: {'Matched user deny rule dst_ip=10.77.0.99: Promoted from aler': 306}
- **exfiltration**: before 0.0 / 0.0 / 100.0%, after 100.0 / 0.0 / 0.0%. Top reasons after: {'Matched user deny rule dst_ip=10.77.0.99: Promoted from aler': 20}
- **ssh_bruteforce**: before 0.0 / 0.0 / 0.0%, after 0.0 / 0.0 / 88.9%. Top reasons after: {'Unusual for this device (score=-0.71)': 6, 'Unusual for this device (score=-0.72)': 2}

## Honest reading

- The C2 rule catches *any* traffic to 10.77.0.99. That is the intended effect of the feedback loop (the user confirmed the C2 once; every device is now warned about it), and it is why beaconing and dns_tunnel - missed by the models in phase A - are now caught. But it is a rule, not a smarter model: the same attack against a new C2 address would be judged exactly as in phase A.
- `ssh_bruteforce` got no feedback, so any change there comes from the device baseline alone, not from a rule. Its phase-A flows were not flagged, so they were *eligible* training data: the baseline learned from the attack it missed (here only a handful of flows among the training set, so the effect was small). A long undetected attack could teach the device that it is "normal" (baseline poisoning). Detection by the baseline only says 'unusual for this device'; it does not name the attack.
- The false-positive change comes from Tier 3 switching from the global anomaly model to this device's baseline. The benign traffic is synthetic and similar to the learning traffic, so the drop is a best case; a real home has far more varied traffic.
- One run per phase (benign_web twice). Flow counts are small (tens of flows per scenario), so a few flows move a percentage by several points.
- Scored with `benchmark/score.py` unchanged: per-scenario unique source IPs, flows in [start-2 s, end+5 s], alerts up to 900 s after a run. Per-run rows: `before.csv`, `after.csv`; full scorer output under `phase_a/` and `phase_b/`; step evidence in `adaptivity_steps.json`.
