"""Security round 4 regressions (docs/security/round-4.md)."""
# ruff: noqa: S108 - paths are test data

import json

import pytest

from app.analyst import actions as a
from tests.conftest import enroll_agent, make_flow, register_and_login
from tests.test_analyst import setup_api
from tests.test_host import proc

API = "/api/v1"


def test_ct4_01_ingest_byte_budget_per_agent(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "ingest_bytes_per_minute", 50_000)
    h = register_and_login(client, "flood@example.com")
    flooder = {"Authorization": f"Bearer {enroll_agent(client, h, 'f')['api_key']}"}
    other = {"Authorization": f"Bearer {enroll_agent(client, h, 'o')['api_key']}"}
    body = json.dumps({"events": [proc(pid=i, cmdline="y" * 900) for i in range(20)]})
    hdr = {**flooder, "Content-Type": "application/json"}
    codes = [
        client.post(f"{API}/ingest/host", content=body, headers=hdr).status_code for _ in range(4)
    ]
    assert codes[:2] == [202, 202] and codes[-1] == 429
    # flows share the same budget; another agent has its own
    r = client.post(f"{API}/ingest/batch", json={"flows": [make_flow()]}, headers=flooder)
    assert r.status_code == 429 and r.headers["Retry-After"]
    assert (
        client.post(f"{API}/ingest/batch", json={"flows": [make_flow()]}, headers=other).status_code
        == 202
    )


@pytest.mark.parametrize(
    "ip", ["64:ff9b::a00:1", "64:ff9b::808:808", "::ffff:45.33.32.156", "2001:0:4136:e378::1"]
)
def test_ct4_02_ipv4_embedding_ipv6_never_blocked(ip):
    with pytest.raises(a.Unsafe):
        a.validate("block_ip", {"ip": ip})


def test_ct4_03_agent_install_never_quarantined():
    for path in ("/opt/cybertron/venv/bin/cybertron-agent", "/opt/cybertron"):
        with pytest.raises(a.Unsafe):
            a.validate("quarantine_file", {"path": path})
    assert (
        a.validate("quarantine_file", {"path": "/opt/cybertron2/x"})["path"] == "/opt/cybertron2/x"
    )


def _quarantine_done(client, db, detail):
    h, agent_h, inc, *_ = setup_api(client, db)
    det = client.get(f"{API}/incidents/{inc.id}", headers=h).json()
    rec = next(r for r in det["report"]["recommended_actions"] if r["kind"] == "quarantine_file")
    q = client.post(f"{API}/incidents/{inc.id}/actions", json={"action_id": rec["id"]}, headers=h)
    client.get(f"{API}/agent/actions", headers=agent_h)
    r = client.post(
        f"{API}/agent/actions/{q.json()['id']}/result",
        json={"status": "done", "detail": detail},
        headers=agent_h,
    )
    assert r.status_code == 200
    return h, inc, q.json()["id"]


def test_ct4_04_undo_uses_the_reported_fingerprint_not_one_in_the_path(client, db):
    old, new = "aa" * 32, "bb" * 32
    h, _inc, aid = _quarantine_done(client, db, f"quarantined /tmp/{old}/bash as {new}")
    assert client.post(f"{API}/actions/{aid}/undo", headers=h).json()["params"] == {"sha256": new}


def test_ct4_05_agent_result_detail_is_bounded(client, db):
    h, inc, _aid = _quarantine_done(client, db, {"x": "A" * 100_000, "sha256": "cc" * 32})
    act = client.get(f"{API}/incidents/{inc.id}", headers=h).json()["actions"][0]
    assert len(json.dumps(act["result"])) < 1000 and act["result"]["sha256"] == "cc" * 32
