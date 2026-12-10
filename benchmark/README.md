# benchmark/ — scenario harness (Phase 1b/1c)

Placeholder. Planned contents:

- **Offline replay (1b):** CIC-IDS2017 labelled flows replayed through the detection engine
  for reproducible precision / recall / F1, false-positive rate, confusion matrix and latency.
- **`run_scenarios.sh` (1c):** controlled lab (Docker/VM attacker + victim running the agent +
  console). Launches real attacks — port scan (nmap), brute force (hydra), DoS (hping3),
  beaconing, exfiltration, a novel attack — plus benign runs, logs each attack window to
  `attack_log.csv`, then joins against console alerts to produce a per-scenario results table.
- **Adaptivity test:** novel attack → feedback / rule promotion / retrain → re-run →
  before/after comparison.

Results are written to `benchmark/results/` (gitignored).
