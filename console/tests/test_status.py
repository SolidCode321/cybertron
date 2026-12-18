"""Public GET /status (docs/CONTRACT.md "Status")."""

import time

import pytest

from app.api import status as status_api
from app.detection.models import get_model_bundle
from app.main import app


@pytest.fixture(autouse=True)
def fresh_cache():
    status_api._cache.clear()
    yield
    status_api._cache.clear()


class _Bundle:
    loaded = True

    def info(self):
        return {"loaded": True, "model_version": "2026.12.10-1"}


def test_status_ok_shape_without_auth(client, redis_client):
    redis_client.set("worker:heartbeat", int(time.time()))
    app.dependency_overrides[get_model_bundle] = lambda: _Bundle()
    r = client.get("/api/v1/status")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"status", "components", "model_version", "checked_at"}
    assert body["status"] == "ok"
    assert body["components"] == {
        "api": "ok",
        "database": "ok",
        "queue": "ok",
        "worker": "ok",
        "detection_model": "ok",
    }
    assert body["model_version"] == "2026.12.10-1"


def test_status_degraded_without_worker_and_cached(client, redis_client):
    app.dependency_overrides[get_model_bundle] = lambda: _Bundle()
    redis_client.set("worker:heartbeat", int(time.time()) - 300)  # stale
    body = client.get("/api/v1/status").json()
    assert body["status"] == "degraded" and body["components"]["worker"] == "down"
    redis_client.set("worker:heartbeat", int(time.time()))
    assert client.get("/api/v1/status").json() == body  # cached for 10 s


def test_worker_step_writes_heartbeat(redis_client):
    from app.notifier import heartbeat

    heartbeat(redis_client)
    assert abs(int(redis_client.get("worker:heartbeat")) - time.time()) < 5
    assert 0 < redis_client.ttl("worker:heartbeat") <= 120
