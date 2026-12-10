# ml/ — model training (Phase 1b)

Placeholder. In Phase 1b this directory will hold the offline training pipeline:

- `train.py` — loads CIC-IDS2017 *MachineLearningCSV* from `ml/data/` (gitignored, ~1 GB),
  maps it to the agent's flow-feature space (nfstream statistical features, see
  `docs/CONTRACT.md` → `FlowRecord.features`), handles class imbalance, and trains
  RandomForest / XGBoost (Tier 2) plus IsolationForest (Tier 3).
- Exports versioned `joblib` artifacts and a metrics report (precision, recall, F1,
  false-positive rate, confusion matrix, inference latency) that the console loads.
- Until the dataset is present the pipeline runs on synthetic data.

MLflow is intentionally not used in Phase 1.
