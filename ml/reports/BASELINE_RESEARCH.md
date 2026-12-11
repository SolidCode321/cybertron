# Per-device anomaly baseline (Tier 3): getting false alarms under 1%

Offline research, 2026-12-11. Code: `ml/cybertron_ml/baseline_research.py`, tests:
`ml/tests/test_baseline_research.py`, aggregate results: `ml/reports/baseline_research.json`.

```bash
cd ml && .venv/bin/python -m cybertron_ml.baseline_research \
    --csv data/live/aws-agent-1-flows.csv --out reports/       # ~30 s on a laptop
```

## TL;DR

| | Held-out benign flows flagged | Benign alerts / day (k=2 in 5 min) | nmap scan recall | Synthetic exfil recall (×50 / ×10) | Train | Model |
|---|---|---|---|---|---|---|
| Global IsolationForest (CIC-IDS2017) | 1.97 ± 0.93% | n/a | 0.998 | n/a | n/a | 1.2 MB |
| **Current** device baseline (IF, 1% train quantile) | 1.91 ± 1.37% | 10.7 | **0.000** | 0.13 / 0.00 | 0.12 s | 256 KB |
| **Chosen (M2)**: Mahalanobis, 0.25% val-slice quantile, **+ novel-service flag** | **0.17 ± 0.30%** | **0.0** | **0.998** | **1.00 / 1.00** | 0.01 s | 19 KB |

The selection used the tuning folds only, and **M2 met both targets** there: tuning FP
0.19 ± 0.23%, recall 0.998. On the held-out folds it flags 0.17 ± 0.30% of benign flows, which
is 11× fewer than the current device baseline. The current device baseline **does not detect
the real nmap scan at all**. The scan was caught only by Tier 1 and by the global model.
The method that does catch it is not a better outlier detector. It is one piece of context:
**"this device has never used this service before"**.

## Data and labels

- One agent (Ubuntu EC2), 11,016 flows over 13.3 h, ordered by console receive time. The
  first ~4 h contain interactive browsing, apt and DNS. The rest is steady NTP, DNS and SSH
  (~285 flows/h).
- **Attack:** 1,968 flows flagged by Tier 1 (`tier=rules`). They come from a real outbound nmap
  SYN scan, 1.2 s long, at h = 1.28, against 988 ports of one remote host.
- **Label leak found:** **30 more flows of the same scan** were flagged *only* by the global
  anomaly tier. Under the contract (anomaly-only flags stay eligible) they are therefore
  **baseline training data**. They are 1-packet SYNs to classic scan ports (21, 25, 135, 3306,
  5900, 8080 …) inside the same second. The harness relabels eligible flows of the same
  (source, remote) pair within ±30 s of a Tier-1 burst as attack. This gives 1,998 attack
  flows (`--no-relabel` turns it off; the result for M2 barely changes: recall 0.994).
- **Excluded:** 1 flow flagged by Tier 2. **Benign:** the remaining 9,017 eligible flows. These
  are *assumed* benign. Nothing was labelled by hand, and the global model flagged 145 of
  them.
- Model inputs are rebuilt exactly as the console does: a re-implementation of
  `console/app/baseline.py:flow_row_to_record`, then `cybertron_ml.features.from_flow_records`.
  A cross-check against an independent vectorised formula gives max |diff| = 0.
- **Export caveat:** the CSV lacks the four directional columns (`src2dst_packets/bytes`,
  `dst2src_packets/bytes`). The harness reconstructs them, and the reconstruction is
  byte-consistent on every row (residual 0):
  - For 43% of flows the solution is exact: `bytes = n1·m1 + n2·m2` with the per-direction
    mean payload sizes.
  - The rest use per-direction TCP flag lower bounds, or reply statistics for UDP.

  Future exports should include these columns. The loader uses them when present.

## Protocol (no peeking)

- **Rolling origin, expanding window:** fold *i* trains on every eligible flow received in
  `[0, tᵢ)` and tests on `[tᵢ, tᵢ+1.5 h)`, with tᵢ = 3, 4.5 … 12 h. That gives 7 folds with
  2.6k–8.4k training flows and 420–3,600 test flows. Only the past is ever used, as in the
  console's periodic retraining.
- **Tuning = folds 0–3** (candidate and quantile selection). **Held-out = folds 4–6**,
  reported only.
- **Strict attack recall:** the share of the scan flows flagged by a baseline trained only on
  the 826 eligible flows received *before* the scan. "Fold recall" scores the same scan with
  every fold's model, as if it happened in that window; it is a secondary number.
- **Alert level:** the console's anomaly aggregation is used: key `(agent, src_ip)`, with a
  sliding 900 s window. A **k-of-m gate** is added in front of it: an alert opens only when k
  flagged flows of the key fall within m minutes. Benign alerts/day are extrapolated from
  1.5 h windows, so 5.3/day means one alert in the 4.5 h held-out period.
- **Synthetic exfil probe:** the scan only exercises *novelty*. To check that a candidate
  still reacts to an unusual flow *shape* on a known service, the last fold's model scores
  copies of held-out benign TCP flows with ×50 (and ×10) uploaded packets/bytes over a
  ×5 (×2) longer flow. Derived features are recomputed. This is a probe, not an attack
  recording.
- **Selection rule:** among candidates with a flow-shape detector, the requirements are:
  - tuning FP mean < 1% **and** mean + 2 sd < 1% (robustness margin);
  - strict recall ≥ 0.9.

  Among those, the simplest wins, then the largest quantile. A larger quantile gives a
  threshold estimated from more than a handful of validation scores, and more sensitivity.

## Results (all candidates)

FP = share of benign test flows flagged (mean ± sd over folds). Alerts/day are given as
tuning / held-out. Train time and size are for the last fold (8,432 flows, joblib
`compress=3`).

| Candidate | Tune FP | **Held-out FP** | Strict recall | Fold recall | Exfil ×50 / ×10 | Alerts/d k=1 (held-out) | Alerts/d k=2/5 min | Alerts/d k=3/5 min | Train s | KB |
|---|---|---|---|---|---|---|---|---|---|---|
| B0 current: IF100, q=1% train | 2.95 ± 2.45% | 1.91 ± 1.37% | 0.000 | 0.43 ± 0.53 | 0.13 / 0.00 | 117.3 | 56.0 / 10.7 | 16.0 / 0.0 | 0.12 | 256 |
| T1 q=0.5% train | 1.54 ± 0.99% | 1.29 ± 0.68% | 0.000 | 0.00 ± 0.00 | 0.00 / 0.00 | 90.7 | 12.0 / 0.0 | 8.0 / 0.0 | 0.12 | 256 |
| T2 q=0.25% train | 0.90 ± 0.93% | 0.70 ± 0.69% | 0.000 | 0.00 ± 0.00 | 0.00 / 0.00 | 42.7 | 4.0 / 0.0 | 4.0 / 0.0 | 0.12 | 256 |
| T3 q=1% val-slice | 2.38 ± 1.85% | 0.30 ± 0.35% | 0.000 | 0.29 ± 0.49 | 0.00 / 0.00 | 26.7 | 40.0 / 0.0 | 12.0 / 0.0 | 0.09 | 274 |
| T4 q=0.5% val-slice | 0.98 ± 1.26% | 0.19 ± 0.17% | 0.000 | 0.14 ± 0.38 | 0.00 / 0.00 | 16.0 | 36.0 / 0.0 | 8.0 / 0.0 | 0.09 | 274 |
| T5 q=0.25% val-slice | 0.80 ± 1.04% | 0.08 ± 0.13% | 0.000 | 0.14 ± 0.38 | 0.00 / 0.00 | 5.3 | 36.0 / 0.0 | 12.0 / 0.0 | 0.09 | 274 |
| C1 ctx, q=1% train | 3.23 ± 2.35% | 2.49 ± 2.05% | 1.000 | 0.88 ± 0.32 | 0.13 / 0.13 | 133.3 | 52.0 / 21.3 | 12.0 / 0.0 | 0.13 | 284 |
| C2 ctx, q=1% val-slice | 2.08 ± 1.96% | 0.62 ± 0.36% | 0.000 | 0.31 ± 0.48 | 0.00 / 0.00 | 48.0 | 40.0 / 0.0 | 12.0 / 0.0 | 0.10 | 290 |
| C3 ctx, q=0.5% val-slice | 0.88 ± 1.00% | 0.21 ± 0.04% | 0.000 | 0.29 ± 0.49 | 0.00 / 0.00 | 16.0 | 36.0 / 0.0 | 12.0 / 0.0 | 0.10 | 290 |
| C4 ctx, q=0.25% val-slice | 0.85 ± 0.99% | 0.08 ± 0.13% | 0.000 | 0.29 ± 0.49 | 0.00 / 0.00 | 5.3 | 28.0 / 0.0 | 12.0 / 0.0 | 0.10 | 290 |
| S1 per-service (≥300), q=1% val | 4.57 ± 4.15% | 1.29 ± 0.72% | 0.000 | 0.29 ± 0.49 | 0.00 / 0.00 | 69.3 | 48.0 / 10.7 | 12.0 / 0.0 | 0.32 | 1022 |
| S2 per-service + ctx, q=0.5% val | 2.07 ± 2.59% | 1.04 ± 0.34% | 0.000 | 0.29 ± 0.49 | 0.00 / 0.00 | 64.0 | 40.0 / 10.7 | 16.0 / 0.0 | 0.35 | 1081 |
| N0 novel service only (ablation) | 0.00 ± 0.00% | 0.00 ± 0.00% | 0.998 | 1.00 ± 0.00 | 0.00 / 0.00 | 0.0 | 0.0 / 0.0 | 0.0 / 0.0 | 0.00 | 0 |
| N1 IF q=1% train + novel svc | 2.95 ± 2.45% | 1.91 ± 1.37% | 0.998 | 1.00 ± 0.00 | 0.13 / 0.00 | 117.3 | 56.0 / 10.7 | 16.0 / 0.0 | 0.12 | 257 |
| N2 IF q=0.5% val + novel svc | 0.98 ± 1.26% | 0.19 ± 0.17% | 0.998 | 1.00 ± 0.00 | 0.00 / 0.00 | 16.0 | 36.0 / 0.0 | 8.0 / 0.0 | 0.09 | 274 |
| N3 IF q=0.25% val + novel svc | 0.80 ± 1.04% | 0.08 ± 0.13% | 0.998 | 1.00 ± 0.00 | 0.00 / 0.00 | 5.3 | 36.0 / 0.0 | 12.0 / 0.0 | 0.09 | 274 |
| N4 IF&LOF q=1% val + novel svc | 0.01 ± 0.01% | 0.00 ± 0.00% | 0.998 | 1.00 ± 0.00 | 0.00 / 0.00 | 0.0 | 0.0 / 0.0 | 0.0 / 0.0 | 0.21 | 935 |
| M1 Mahal q=0.5% val + novel svc | 0.56 ± 0.40% | 0.46 ± 0.40% | 0.998 | 1.00 ± 0.00 | 1.00 / 1.00 | 37.3 | 20.0 / 0.0 | 4.0 / 0.0 | 0.01 | 19 |
| **M2 Mahal q=0.25% val + novel svc** | **0.19 ± 0.23%** | **0.17 ± 0.30%** | **0.998** | 1.00 ± 0.00 | **1.00 / 1.00** | 16.0 | **4.0 / 0.0** | **0.0 / 0.0** | 0.01 | 19 |
| M3 Mahal q=0.1% val + novel svc | 0.15 ± 0.22% | 0.11 ± 0.20% | 0.998 | 1.00 ± 0.00 | 1.00 / 1.00 | 10.7 | 0.0 / 0.0 | 0.0 / 0.0 | 0.01 | 19 |
| D1 robust z, q=1% val | 2.18 ± 2.34% | 0.91 ± 0.05% | 0.000 | 0.29 ± 0.49 | 0.00 / 0.00 | 64.0 | 40.0 / 0.0 | 12.0 / 0.0 | 0.01 | 1 |
| D2 Mahalanobis (LW), q=1% val | 2.08 ± 1.71% | 0.60 ± 0.32% | 0.000 | 0.14 ± 0.38 | 1.00 / 1.00 | 48.0 | 44.0 / 0.0 | 8.0 / 0.0 | 0.01 | 19 |
| D3 LOF (k=20), q=1% val | 1.64 ± 0.96% | 1.07 ± 0.52% | 0.000 | 0.14 ± 0.38 | 0.00 / 0.00 | 53.3 | 24.0 / 5.3 | 12.0 / 0.0 | 0.10 | 661 |
| D4 LOF + ctx, q=1% val | 0.75 ± 0.52% | 4.01 ± 5.15% | 0.000 | 0.00 ± 0.00 | 0.00 / 0.00 | 37.3 | 8.0 / 10.7 | 4.0 / 5.3 | 0.12 | 733 |
| E1 IF & LOF agree, q=1% val | 0.01 ± 0.01% | 0.00 ± 0.00% | 0.000 | 0.00 ± 0.00 | 0.00 / 0.00 | 0.0 | 0.0 / 0.0 | 0.0 / 0.0 | 0.20 | 935 |
| E2 IF & LOF agree + ctx | 0.00 ± 0.00% | 0.00 ± 0.00% | 0.000 | 0.00 ± 0.00 | 0.00 / 0.00 | 0.0 | 0.0 / 0.0 | 0.0 / 0.0 | 0.26 | 1022 |
| E3 IF & Mahal agree + ctx | 0.92 ± 1.10% | 0.08 ± 0.13% | 0.000 | 0.31 ± 0.48 | 0.00 / 0.00 | 5.3 | 32.0 / 0.0 | 8.0 / 0.0 | 0.11 | 320 |

Per-fold FP, current B0: 0.96, 6.37, 3.06, 1.41 | 3.46, 1.43, 0.86%. Chosen M2: 0.30, 0, 0,
0.47 | 0, 0, 0.51%. The global model on the same windows: tuning 3.86 ± 3.30%, held-out
1.97 ± 0.93%.

## Findings

1. **Training-score quantiles are optimistic.** The 1% training quantile produces 2–3% FP on
   the next window. Calibrating the threshold on a **validation slice** cuts held-out FP 6×
   at the same q (B0 1.91% → T3 0.30%). In this setup the model is fit on the first 80% of
   the window and the threshold is taken from the time-ordered last 20%. This change alone is
   free.
2. **No flow-statistics detector sees a 1-SYN scan probe.** 99.8% of scan flow vectors
   (1 packet, 0 payload, SYN) are *identical* to some benign flow vector of this device
   (failed or half-open TCP connects to 443/80/22). Recall is therefore 0 for IF, LOF, robust-z
   and Mahalanobis on the strict model.

   Where IF does flag the scan in some folds (B0 fold recall 0.43 ± 0.53), the folds give
   1.0 or 0.0, so this is luck of the random splits, not detection. Agreement ensembles
   (E1/E2) reach ~0% FP only because they flag almost nothing, including the scan and the
   exfil probe.
3. **Context is the signal: a "never-seen service" flag.** The service key is
   `(protocol, min(src_port, dst_port))`. With it, novel services are **0.0% of benign test
   flows in all 7 folds** and **99.8% of the scan**. Using the *lower* port matters: keyed on
   `dst_port`, 1.7–3.1% of benign flows look novel. These are SSH/TLS sessions that nfstream
   first saw mid-stream, with the server taken as initiator (src 22/443 → dst ephemeral).

   Folding the same information into IF as extra features (C1–C4) does not work. IF picks
   split features at random, so 12 context columns among 54 dilute it: recall goes back
   to 0 once FP is under 1%.
4. **IsolationForest is nearly blind to flow shape here.** It flags 13% of the ×50 exfil probe
   at its current threshold and 0% at any lower one. The Ledoit-Wolf Mahalanobis distance on
   standardised arcsinh features flags 100% of the ×50 and of the ×10 probes, at lower FP. It
   is also 13× smaller and ~10× faster to train.
5. **Per-service sub-baselines (S1/S2) are worse:** less data per model, noisier thresholds
   and 4× larger.
6. **Alert-level smoothing does most of the user-visible work.** For the current model, a
   k=3-in-5-min gate already brings held-out alerts from 117/day to 0. With M2 a k=2/5 min
   gate gives 4/day on the tuning folds (all in the browsing-heavy fold) and 0 on the
   held-out folds, and the scan still raises an alert at every k.

## Chosen method (M2)

1. **Inputs:** `arcsinh(features)` (the same 42 canonical features), standardised with the
   training mean and sd (sd 0 → 1).
2. **Detector:** squared Mahalanobis distance under a Ledoit-Wolf shrunk covariance.
   `score = −d²`, so lower means more unusual, the same convention as `score_samples`.
3. **Threshold:** fit on the oldest 80% of the training window. The threshold is the
   **0.25% quantile of scores on the newest 20%**.
4. **Novel-service flag:** a flow is also unusual if its `(protocol, min(src_port, dst_port))`
   never occurred among the training-window flows.
5. **Alerts:** gate anomaly alerts with **k = 2 flagged flows per (agent, src_ip) within
   5 min**, in front of the existing 900 s aggregation.

M1 (q = 0.5%) is the more sensitive fallback if real home devices turn out quieter. M3
(q = 0.1%) is not recommended: with a few hundred validation flows a 0.1% quantile is
essentially the single lowest score.

## Integration spec for the console

This is a specification only. Nothing under `console/` was changed by this research.

### `console/app/baseline.py`

- **Model object:** replace `build_pipeline()` with
  `Pipeline([("asinh", FunctionTransformer(np.arcsinh)), ("scale", StandardScaler()),
  ("maha", MahalanobisNovelty())])`. `MahalanobisNovelty` is a tiny estimator with
  `fit(X)` (`sklearn.covariance.LedoitWolf().fit(X)`) and `score_samples(X)`
  (`-self.cov_.mahalanobis(X)`). It must live in the shared package (e.g.
  `ml/cybertron_ml/baseline_models.py`, reference: `MahalanobisScorer` in
  `baseline_research.py`) so that joblib can unpickle it in the worker. Set
  `StandardScaler`'s zero-variance handling to the default (`scale_=1`).
- **Order:** `train_agent` queries `ORDER BY received_at DESC LIMIT BASELINE_MAX_FLOWS`.
  **Reverse to ascending** before fitting, because the validation slice must be the newest flows.
- **`fit_baseline(records, q)`:**
  - `k = round(0.8·n)`; fit on `records[:k]`;
  - `threshold = quantile(score_samples(X[k:]), q_eff)` with
    `q_eff = max(BASELINE_FPR, 1 / (n − k))`, so the quantile never relies on less than one
    validation score;
  - keep the 80% model; do not refit on 100%, because that would invalidate the threshold.
- **Settings:** `BASELINE_FPR` default **0.01 → 0.0025**. Add `BASELINE_VAL_FRACTION=0.2`.
  Consider `BASELINE_MIN_FLOWS` **500 → 2000**: with 500 flows the validation slice is
  100 flows, so `q_eff` = 1%.
- **Novel services:** store `services = sorted({(protocol, min(src_port, dst_port))})` over
  the *whole* training window. It is a few hundred pairs at most, so either put it in the
  joblib blob next to the pipeline (`{"pipeline": …, "services": …}`) or add a JSON column
  `device_baselines.services` in a new migration. Add `Flow.src_port` / `Flow.protocol` to
  `RECORD_COLUMNS` (already there).
- **Poisoning guard (new):** remove from the training set any eligible flow whose
  `(src_ip, dst_ip)` pair had a Tier-1/Tier-2 flagged flow within ±5 min. In this data 30
  anomaly-only flows of the nmap scan were otherwise learned as normal. With M2 the leak
  costs 0.4 pt of recall (0.998 → 0.994), but a slower scan would leak more.
- **Feature/version bump:** `feature_version()` → `"1+baseline2"` (or a separate
  `BASELINE_ALGO_VERSION="2"` checked in `needs_training`), so every existing baseline
  retrains once.

### `console/app/detection/engine.py` (Tier 3 with an active device baseline)

- `flag = score < threshold OR service ∉ baseline.services`. The `ActiveBaseline` cache
  carries the `services` set.
- **Reasons (UX):**
  - shape: `"Unusual for this device (score=…)"` (unchanged);
  - novelty: `"First time this device used TCP port 3306"`;
  - both: shape reason + `"; new service"`.
- **Alert gate:** `AlertAggregator.admit` for `tier == "anomaly"` opens a *new* alert only
  when ≥ `ANOMALY_ALERT_MIN_FLOWS=2` flagged flows of key `(agent, src_ip)` arrived within
  `ANOMALY_ALERT_GATE_S=300`. Keep a per-key deque of recent flag times. Repeats inside the
  existing sliding `anomaly_window_s=900` stay as they are. Flagged flows below the gate keep
  their `verdict=suspicious`/`tier=anomaly` row (visible in Flows) but raise no alert.
- **Global-model path** (no active baseline yet): unchanged, but the same alert gate applies.

### `console/app/baseline_eval.py`

- Report the novel-service rate and the validation-calibrated threshold alongside the
  current numbers.
- Replace the single 0.7 split with the rolling-origin folds of this module. The protocol is
  `evaluate()` / `make_folds()`; keep `--split` for compatibility.

## Limitations (read before quoting the numbers)

- **One device, 13 hours, cloud traffic.** An EC2 server has a small, stable set of services
  (NTP, DNS, HTTPS, SSH), which is the best case for a novel-service flag. A home laptop or
  phone adds new services more often: games, video calls (UDP 3478/8801…), P2P on random
  high ports. Expect the novelty part to fire on those.

  Mitigations:
  - the k-of-m alert gate;
  - low severity;
  - a feedback action "this device uses this service", which adds the pair to `services`
    (not an allow rule, which cannot be per-port);
  - optionally, novelty only for flows with ≤ 3 packets or no reply.

  Measure on a home agent before tuning further.
- **Small held-out sample:** 3 folds with 421–585 benign flows each (1,439 in total). M2
  flagged 3 of them (0.21% pooled); the 95% Clopper-Pearson upper bound is ~0.54%. Folds overlap in
  training data, so the sd understates the uncertainty.
- **Label uncertainty:** "benign" is every flow not flagged by Tier 1/2. Nothing was labelled
  by hand. The 30-flow leak shows the labels are imperfect, and others may remain.
- **One attack type.** The scan exercises novelty only. The exfil probe is synthetic and
  deliberately large (×10–×50). Slow, low-volume attacks on known services (beaconing, slow
  brute force) belong to the Tier-1b behaviour detectors, not to per-flow Tier 3.
- **Reconstructed directional counts:** see the export caveat above. The live console has the
  real columns.
- **Hyper-parameters not explored:** Ledoit-Wolf vs MinCovDet, IF `max_samples`/`n_estimators`
  beyond 100/200, LOF neighbours other than 20, and window lengths other than expanding.
