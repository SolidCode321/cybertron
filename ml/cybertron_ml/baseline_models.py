"""Estimators used by the console's per-device baseline (docs/CONTRACT.md, Phase 1c-c, "M2").

Kept in the shared package so that the worker can unpickle the joblib blobs it trains. Only
numpy and scikit-learn are needed (both supplied by the console).

Pipeline (see :func:`build_baseline_pipeline`)::

    arcsinh -> StandardScaler -> MahalanobisNovelty

``MahalanobisNovelty.score_samples`` is minus the (squared) Mahalanobis distance to the
training mean under a Ledoit-Wolf shrunk covariance: higher = more normal, like
``IsolationForest.score_samples``. Reference: ``MahalanobisScorer`` in ``baseline_research.py``.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.base import BaseEstimator, OutlierMixin
from sklearn.covariance import LedoitWolf

BASELINE_ALGO = "m2"


class MahalanobisNovelty(OutlierMixin, BaseEstimator):
    """Novelty score = ``-mahalanobis(X)`` with a Ledoit-Wolf covariance estimate.

    ``fit`` stores the fitted :class:`~sklearn.covariance.LedoitWolf` as ``cov_``.
    ``predict`` (sklearn convention: +1 normal, -1 outlier) uses ``threshold_`` when set,
    otherwise every sample is called normal; the console uses ``score_samples`` directly.
    """

    def __init__(self, threshold: float | None = None) -> None:
        self.threshold = threshold

    def fit(self, X: Any, y: Any = None) -> MahalanobisNovelty:  # noqa: N803 - ML convention
        X = np.asarray(X, dtype=float)  # noqa: N806
        if X.ndim != 2 or X.shape[0] < 2:
            raise ValueError("MahalanobisNovelty needs a 2-D array with at least 2 samples")
        self.cov_ = LedoitWolf().fit(X)
        self.n_features_in_ = X.shape[1]
        return self

    def score_samples(self, X: Any) -> np.ndarray:  # noqa: N803
        X = np.asarray(X, dtype=float)  # noqa: N806
        if X.ndim != 2 or X.shape[1] != self.n_features_in_:
            raise ValueError(f"expected {self.n_features_in_} features, got shape {X.shape}")
        return -self.cov_.mahalanobis(X)

    def decision_function(self, X: Any) -> np.ndarray:  # noqa: N803
        t = 0.0 if self.threshold is None else float(self.threshold)
        return self.score_samples(X) - t

    def predict(self, X: Any) -> np.ndarray:  # noqa: N803
        if self.threshold is None:
            return np.ones(np.asarray(X).shape[0], dtype=int)
        return np.where(self.score_samples(X) < self.threshold, -1, 1)


def build_baseline_pipeline():
    """``Pipeline(arcsinh -> StandardScaler -> MahalanobisNovelty)``, unfitted."""
    from sklearn.pipeline import Pipeline  # noqa: PLC0415
    from sklearn.preprocessing import FunctionTransformer, StandardScaler  # noqa: PLC0415

    return Pipeline(
        [
            ("asinh", FunctionTransformer(np.arcsinh)),
            ("scale", StandardScaler()),
            ("maha", MahalanobisNovelty()),
        ]
    )


def service_key(protocol: Any, src_port: Any, dst_port: Any) -> tuple[int, int] | None:
    """``(protocol, min(src_port, dst_port))``: the service a flow belongs to (None if unknown).

    The lower port is the service side; robust to the capture taking the server as the
    initiator of a connection first seen mid-stream.
    """
    try:
        return int(protocol), min(int(src_port), int(dst_port))
    except (TypeError, ValueError):
        return None
