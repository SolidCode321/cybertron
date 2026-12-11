"""Tests for the console's device-baseline estimator (MahalanobisNovelty, pipeline M2)."""

from __future__ import annotations

import io

import joblib
import numpy as np
import pytest
from sklearn.covariance import LedoitWolf

from cybertron_ml.baseline_models import (
    BASELINE_ALGO,
    MahalanobisNovelty,
    build_baseline_pipeline,
    service_key,
)


def _data(n: int = 800, d: int = 6, seed: int = 0) -> np.ndarray:
    rng = np.random.default_rng(seed)
    a = rng.normal(size=(d, d))
    return rng.normal(size=(n, d)) @ a + 5.0


def test_score_is_minus_ledoit_wolf_mahalanobis():
    X = _data()  # noqa: N806
    m = MahalanobisNovelty().fit(X)
    ref = LedoitWolf().fit(X)
    np.testing.assert_allclose(m.score_samples(X[:50]), -ref.mahalanobis(X[:50]))
    assert m.n_features_in_ == X.shape[1]
    assert (m.score_samples(X) <= 0).all()


def test_outliers_score_lower_than_inliers():
    X = _data(seed=1)  # noqa: N806
    m = MahalanobisNovelty().fit(X)
    far = X.mean(axis=0) + 50 * X.std(axis=0)
    assert m.score_samples(far[None, :])[0] < np.quantile(m.score_samples(X), 0.001)


def test_predict_uses_threshold():
    X = _data(seed=2)  # noqa: N806
    m = MahalanobisNovelty().fit(X)
    assert (m.predict(X) == 1).all()  # no threshold: everything normal
    t = float(np.quantile(m.score_samples(X), 0.1))
    m.threshold = t
    p = m.predict(X)
    assert set(np.unique(p)) == {-1, 1}
    assert (p == -1).mean() == pytest.approx(0.1, abs=0.01)
    np.testing.assert_allclose(m.decision_function(X), m.score_samples(X) - t)


def test_input_validation():
    with pytest.raises(ValueError):
        MahalanobisNovelty().fit(np.zeros((1, 3)))
    m = MahalanobisNovelty().fit(_data(d=4))
    with pytest.raises(ValueError):
        m.score_samples(np.zeros((2, 5)))


def test_constant_column_does_not_break_the_pipeline():
    X = _data(d=5, seed=3)  # noqa: N806
    X[:, 2] = 7.0  # zero variance: StandardScaler keeps scale_=1, Ledoit-Wolf shrinks
    pipe = build_baseline_pipeline().fit(X)
    s = pipe.score_samples(X)
    assert np.isfinite(s).all()
    assert [name for name, _ in pipe.steps] == ["asinh", "scale", "maha"]


def test_pipeline_round_trips_through_joblib():
    X = _data(seed=4)  # noqa: N806
    pipe = build_baseline_pipeline().fit(X)
    buf = io.BytesIO()
    joblib.dump(pipe, buf, compress=3)
    loaded = joblib.load(io.BytesIO(buf.getvalue()))
    np.testing.assert_allclose(loaded.score_samples(X), pipe.score_samples(X))
    assert BASELINE_ALGO == "m2"


def test_service_key():
    assert service_key(6, 51000, 443) == (6, 443)
    assert service_key(17, 123, 40000) == (17, 123)
    assert service_key(6, None, 80) is None
