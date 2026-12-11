"""Loading and validation of the Tier 2/3 model artifacts (see docs/CONTRACT.md, Phase 1b).

``MODEL_DIR`` holds::

    classifier.joblib   predict_proba(X[n, 42]) -> [n, len(card["classes"])]
    anomaly.joblib      score_samples(X[n, 42]) -> [n]   (higher = more normal)
    model_card.json     metadata: feature_version, features, classes, thresholds, ...

Semantics the console relies on:
  * probability column ``i`` of ``predict_proba`` <-> ``card["classes"][i]``;
  * ``thresholds.malicious`` / ``thresholds.suspicious`` apply to the top non-BENIGN class;
  * ``thresholds.anomaly_score``: ``score_samples < threshold`` means anomalous.

The sha256 of every artifact file present is computed *before* anything is unpickled, logged
and exposed in ``GET /model`` as ``artifacts: {file: sha256}`` (CT-05), so operators can
compare it with the release's ``SHA256SUMS`` (``deploy/fetch-model.sh`` verifies that).

Every problem (missing/corrupt file, feature-space mismatch, wrong class count, ...) is
logged and disables the affected tier; the console then runs rules-only. Loading never
raises. Each tier is loaded independently, but both need a valid model card.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

CLASSIFIER_FILE = "classifier.joblib"
ANOMALY_FILE = "anomaly.joblib"
CARD_FILE = "model_card.json"
BENIGN = "BENIGN"


@dataclass
class ModelBundle:
    """What was (or was not) loaded from ``MODEL_DIR``."""

    model_dir: str | None = None
    card: dict[str, Any] | None = None
    classifier: Any = None
    anomaly: Any = None
    classes: list[str] = field(default_factory=list)
    benign_index: int | None = None
    thresholds: dict[str, float] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)  # file name -> sha256 hex

    @property
    def loaded(self) -> bool:
        return self.classifier is not None or self.anomaly is not None

    def info(self) -> dict[str, Any]:
        """Payload for ``GET /model``."""
        out: dict[str, Any] = {
            "loaded": self.loaded,
            "tiers": {"ml": self.classifier is not None, "anomaly": self.anomaly is not None},
        }
        if self.loaded and self.card is not None:
            out.update(
                model_version=self.card.get("model_version"),
                feature_version=self.card.get("feature_version"),
                classifier=self.card.get("classifier"),
                classes=self.classes or self.card.get("classes"),
                thresholds=self.thresholds,
                metrics=self.card.get("metrics"),
                trained_at=self.card.get("trained_at"),
                dataset=self.card.get("dataset"),
            )
        if self.artifacts:
            out["artifacts"] = dict(self.artifacts)
        if self.errors:
            out["errors"] = list(self.errors)
        return out


def _fail(bundle: ModelBundle, msg: str) -> None:
    log.error("model loading: %s", msg)
    bundle.errors.append(msg)


def _float_threshold(thresholds: Any, name: str) -> float | None:
    try:
        v = float(thresholds[name])
    except (KeyError, TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_joblib(path: Path) -> Any:
    import joblib  # noqa: PLC0415 - heavy import, only when an artifact exists

    return joblib.load(path)  # trusted artifact published by the project's own training


def _check_classifier(bundle: ModelBundle, clf: Any, n_features: int) -> bool:
    if not callable(getattr(clf, "predict_proba", None)):
        _fail(bundle, f"{CLASSIFIER_FILE} has no predict_proba()")
        return False
    n_in = getattr(clf, "n_features_in_", None)
    if n_in is not None and int(n_in) != n_features:
        _fail(bundle, f"{CLASSIFIER_FILE} expects {n_in} features, feature space has {n_features}")
        return False
    model_classes = getattr(clf, "classes_", None)
    if model_classes is not None:
        model_classes = list(model_classes)
        if len(model_classes) != len(bundle.classes):
            _fail(
                bundle,
                f"{CLASSIFIER_FILE} has {len(model_classes)} classes, "
                f"model card lists {len(bundle.classes)}",
            )
            return False
        # String labels (e.g. sklearn on family names) must be in card order; integer labels
        # (e.g. XGBoost on encoded targets) are mapped by position through the card.
        if all(isinstance(c, str) for c in model_classes) and model_classes != bundle.classes:
            _fail(
                bundle,
                f"{CLASSIFIER_FILE} class order {model_classes} != model card {bundle.classes}",
            )
            return False
    return True


def load_models(model_dir: str | Path | None) -> ModelBundle:
    """Load and validate the artifacts in ``model_dir``. Never raises."""
    bundle = ModelBundle(model_dir=str(model_dir) if model_dir else None)
    if not model_dir:
        return bundle
    base = Path(model_dir)
    present = [n for n in (CLASSIFIER_FILE, ANOMALY_FILE, CARD_FILE) if (base / n).is_file()]
    if not present:
        log.info("no model artifacts in %s: Tier 2/3 disabled (rules-only)", base)
        return bundle
    for name in present:
        try:
            bundle.artifacts[name] = sha256_file(base / name)
            log.info("model artifact %s sha256=%s", base / name, bundle.artifacts[name])
        except OSError as exc:
            _fail(bundle, f"cannot read {base / name}: {exc}")
    try:
        return _load(bundle, base)
    except Exception as exc:  # noqa: BLE001 - never crash the console over a model
        log.exception("unexpected error while loading models from %s", base)
        bundle.classifier = bundle.anomaly = None
        bundle.errors.append(f"unexpected error: {exc}")
        return bundle


def _load(bundle: ModelBundle, base: Path) -> ModelBundle:
    try:
        from cybertron_ml.features import FEATURE_VERSION, FEATURES  # noqa: PLC0415
    except ImportError as exc:
        _fail(bundle, f"cybertron_ml is not installed ({exc}); running rules-only")
        return bundle

    card_path = base / CARD_FILE
    if not card_path.is_file():
        _fail(bundle, f"{card_path} is missing; running rules-only")
        return bundle
    try:
        card = json.loads(card_path.read_text(encoding="utf-8"))
        if not isinstance(card, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError) as exc:
        _fail(bundle, f"{card_path} is unreadable: {exc}; running rules-only")
        return bundle
    bundle.card = card

    if str(card.get("feature_version")) != FEATURE_VERSION:
        _fail(
            bundle,
            f"model feature_version {card.get('feature_version')!r} != console "
            f"{FEATURE_VERSION!r}; running rules-only",
        )
        return bundle
    if list(card.get("features") or []) != list(FEATURES):
        _fail(bundle, "model card features differ from cybertron_ml.features.FEATURES")
        return bundle

    thresholds = card.get("thresholds") or {}
    t_mal = _float_threshold(thresholds, "malicious")
    t_sus = _float_threshold(thresholds, "suspicious")
    t_anom = _float_threshold(thresholds, "anomaly_score")
    bundle.thresholds = {
        k: v
        for k, v in (("malicious", t_mal), ("suspicious", t_sus), ("anomaly_score", t_anom))
        if v is not None
    }

    # ---- Tier 2: classifier
    clf_path = base / CLASSIFIER_FILE
    classes = card.get("classes")
    if clf_path.is_file():
        if not isinstance(classes, list) or not all(isinstance(c, str) for c in classes):
            _fail(bundle, "model card 'classes' must be a list of strings; Tier 2 disabled")
        elif BENIGN not in classes:
            _fail(bundle, f"model card classes lack {BENIGN!r}; Tier 2 disabled")
        elif t_mal is None or t_sus is None:
            _fail(bundle, "model card thresholds malicious/suspicious missing; Tier 2 disabled")
        else:
            bundle.classes = list(classes)
            bundle.benign_index = bundle.classes.index(BENIGN)
            try:
                clf = _load_joblib(clf_path)
            except Exception as exc:  # noqa: BLE001
                _fail(bundle, f"cannot load {clf_path}: {exc}; Tier 2 disabled")
            else:
                if _check_classifier(bundle, clf, len(FEATURES)):
                    bundle.classifier = clf
            if bundle.classifier is None:
                bundle.classes, bundle.benign_index = [], None
    # ---- Tier 3: anomaly
    anom_path = base / ANOMALY_FILE
    if anom_path.is_file():
        if t_anom is None:
            _fail(bundle, "model card threshold anomaly_score missing; Tier 3 disabled")
        else:
            try:
                anom = _load_joblib(anom_path)
            except Exception as exc:  # noqa: BLE001
                _fail(bundle, f"cannot load {anom_path}: {exc}; Tier 3 disabled")
            else:
                n_in = getattr(anom, "n_features_in_", None)
                if not callable(getattr(anom, "score_samples", None)):
                    _fail(bundle, f"{ANOMALY_FILE} has no score_samples(); Tier 3 disabled")
                elif n_in is not None and int(n_in) != len(FEATURES):
                    _fail(bundle, f"{ANOMALY_FILE} expects {n_in} features; Tier 3 disabled")
                else:
                    bundle.anomaly = anom

    if bundle.loaded:
        log.info(
            "models loaded from %s: version=%s classifier=%s anomaly=%s",
            base,
            card.get("model_version"),
            card.get("classifier") if bundle.classifier is not None else "off",
            "on" if bundle.anomaly is not None else "off",
        )
    return bundle


@lru_cache
def get_model_bundle() -> ModelBundle:
    """Process-wide bundle (loaded once, at first use / app startup) from ``MODEL_DIR``."""
    from app.core.config import get_settings  # noqa: PLC0415

    return load_models(get_settings().model_dir)
