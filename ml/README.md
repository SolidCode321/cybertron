# ml/ — `cybertron-ml`: feature space, training and benchmark (Phase 1b)

This package is shared by training and the console:

| Module | Used by | Purpose |
|---|---|---|
| `cybertron_ml/features.py` | console + training | canonical 42-feature space (`FEATURES`, `FEATURE_VERSION`), `from_flow_records` for live agent flows, `from_cic_frame` for CIC-IDS2017, label families |
| `cybertron_ml/data.py` | training | load / clean / dedup / split CIC-IDS2017 `TrafficLabelling` CSVs |
| `cybertron_ml/train.py` | training | RandomForest vs XGBoost (Tier 2), IsolationForest (Tier 3), threshold calibration, artifacts |
| `cybertron_ml/evaluate.py` | training | benchmark report (`ml/reports/`) |

The base install only needs `numpy` (that is what the console installs); training needs the
`train` extra. Versions are pinned to match the console exactly (joblib artifacts are
version-sensitive): `numpy==2.5.5 pandas==3.1.2 scikit-learn==1.10.0 xgboost==3.4.1
joblib==1.6.0 matplotlib==3.11.2`.

## 1. Get the dataset

CIC-IDS2017 from the Canadian Institute for Cybersecurity
(<https://www.unb.ca/cic/datasets/ids-2017.html>, file `GeneratedLabelledFlows.zip`).
Unzip so that the 8 CSVs sit in `ml/data/TrafficLabelling/`:

```
ml/data/TrafficLabelling/Monday-WorkingHours.pcap_ISCX.csv
ml/data/TrafficLabelling/Tuesday-WorkingHours.pcap_ISCX.csv
... (8 files, ~1.2 GB, 85 columns incl. Flow ID / IPs / ports / Timestamp / Label)
```

`ml/data/` is gitignored. The `MachineLearningCVE` variant is not needed. The loader handles
the known quirks (space-prefixed column names, duplicated `Fwd Header Length`, 288,602 empty
rows in the Thursday-WebAttacks file, the broken `Web Attack � Brute Force` dash, inf/NaN in
rate columns). A joblib cache of the parsed CSVs is written to `ml/data/cache/`.

## 2. Install

```bash
cd ml
uv venv --python 3.12 .venv
uv pip install --python .venv -e ".[train,dev]"
```

macOS notes: xgboost needs OpenMP (`brew install libomp`). If `import cybertron_ml` fails
after the editable install, macOS hid the `.pth` file:
`chflags nohidden .venv/lib/python3.12/site-packages/*.pth`.

## 3. Train (and evaluate)

From the repo root:

```bash
ml/.venv/bin/python -m cybertron_ml.train --data ml/data --out ml/artifacts --reports ml/reports
# options: --seed 42  --sample-frac 0.05 (quick stratified subset)
#          --max-benign-train N (subsample BENIGN in the train split only)  --fast (smoke test)
```

Pipeline: load → canonical features → hold out novel labels (Heartbleed, Infiltration) →
deduplicate (exact duplicates + feature vectors with conflicting labels) → stratified
70/15/15 split → RandomForest and XGBoost, selected by validation macro-F1 (artifact kept
< 50 MB) → Tier 2 thresholds calibrated on validation → IsolationForest on BENIGN train rows,
threshold at 1% FPR on BENIGN validation → artifacts → full benchmark on the test and novel
sets. Full run on an M-series laptop: see `ml/reports/REPORT.md` §10 for the wall time.

Re-run only the benchmark (rebuilds the same test split from `ml/artifacts/train_meta.json`):

```bash
ml/.venv/bin/python -m cybertron_ml.evaluate --artifacts ml/artifacts --data ml/data --reports ml/reports
```

## 4. Outputs

`ml/artifacts/` (gitignored, published as a release asset — not committed):

| File | Content |
|---|---|
| `classifier.joblib` | Tier 2 family classifier. `predict_proba(ndarray[n,42])` → `[n, len(classes)]`; **column i ↔ `model_card.json["classes"][i]`** (trained on integer labels in that order) |
| `anomaly.joblib` | Tier 3: sklearn `Pipeline(arcsinh → IsolationForest)` fit on BENIGN only; `score_samples(X)`, higher = more normal |
| `model_card.json` | `model_version`, `feature_version`, `features`, `classes`, `classifier`, `thresholds` (`malicious`, `suspicious`, `anomaly_score`), `dataset`, `trained_at`, `metrics` (see `docs/CONTRACT.md`) |
| `cybertron-model.tar.gz` | the three files above at the archive root — the release asset |
| `SHA256SUMS` | sha256 of the tarball and of the three files (`sha256sum -c` format) — published next to the tarball |
| `train_meta.json` | split seed, hyper-parameters, validation comparison, threshold calibration (not shipped) |

`ml/reports/` (committed): `REPORT.md` (the benchmark write-up), `metrics.json`,
`confusion_matrix.png`, `confusion_matrix_counts.png`, `pr_curves.png`.

The card `metrics` are test-set numbers: `macro_f1` (Tier 2 argmax), `attack_recall` and
`benign_fpr` (full Tier 2 → Tier 3 cascade at the card thresholds), `novel_detection_rate`
(cascade on the held-out novel flows).

## 5. Publish (lead)

The `.joblib` artifacts are pickles: loading one runs code. Consoles therefore install a model
only if its sha256 matches the `SHA256SUMS` published in the **same release**
(`deploy/fetch-model.sh` fails closed otherwise). Always upload both files:

```bash
cd ml/artifacts
sha256sum -c SHA256SUMS            # written by cybertron_ml.train; macOS: shasum -a 256 -c SHA256SUMS
TAG=model-$(jq -r .model_version model_card.json)
gh release create "$TAG" cybertron-model.tar.gz SHA256SUMS --repo SolidCode321/cybertron \
  --title "CyberTron model $(jq -r .model_version model_card.json)" \
  --notes-file ../reports/REPORT.md
```

Adding the checksum to an existing release (the tarball already uploaded): regenerate it from
the exact file in the release and upload it next to it:

```bash
gh release download "$TAG" --repo SolidCode321/cybertron -p cybertron-model.tar.gz -D /tmp/rel
(cd /tmp/rel && sha256sum cybertron-model.tar.gz) > /tmp/rel/SHA256SUMS   # must match ml/artifacts/SHA256SUMS line 1
gh release upload "$TAG" /tmp/rel/SHA256SUMS --repo SolidCode321/cybertron
```

Consoles fetch it with `deploy/fetch-model.sh` / `make model-fetch` (which verify the
checksum). To pin a digest independently of the release (e.g. one recorded in your own
deployment notes): `deploy/fetch-model.sh --tag TAG --sha256 <hex>` or
`make model-fetch MODEL_TAG=TAG MODEL_SHA256=<hex>`. A running console reports the sha256 of
every artifact it loaded in `GET /api/v1/model` (`artifacts`) and in its startup log.

## 6. Tests

```bash
cd ml && .venv/bin/ruff check . && .venv/bin/pytest -q
```

Tests use a tiny synthetic CIC-like dataset (no download needed), including an end-to-end
training run that checks the artifacts against the contract.
