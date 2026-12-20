import io
import json
import os
import tarfile
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import update

from app.models import Agent, Alert, EnrollmentToken
from tests.conftest import enroll_agent, make_flow, register_and_login


def test_enrollment_token_install_command(client, user_headers):
    r = client.post("/api/v1/agents/enrollment-tokens", json={}, headers=user_headers)
    assert r.status_code == 201
    body = r.json()
    assert body["token"].startswith("cte_")
    assert body["install_command"] == (
        "curl -fsSL https://console.test/install.sh | sudo bash -s -- "
        f"--console https://console.test --token {body['token']}"
    )
    cmds = body["install_commands"]
    assert cmds["linux"] == cmds["macos"] == body["install_command"]
    assert cmds["windows"].endswith(
        "& ([scriptblock]::Create((irm https://console.test/install.ps1))) "
        f"-Console https://console.test -Token {body['token']}"
    )


def test_enroll_ingest_batch_reaches_stream(client, user_headers, redis_client, settings):
    creds = enroll_agent(client, user_headers)
    assert creds["api_key"].startswith("ctk_")
    assert creds["ingest_url"] == "https://console.test/api/v1/ingest/batch"
    key = {"Authorization": f"Bearer {creds['api_key']}"}

    flows = [make_flow(dst_port=443), make_flow(dst_port=80, unknown_field="ignored")]
    r = client.post("/api/v1/ingest/batch", json={"flows": flows}, headers=key)
    assert r.status_code == 202, r.text
    assert r.json() == {"accepted": 2}

    r = client.post("/api/v1/ingest", json=make_flow(), headers=key)
    assert r.status_code == 202
    assert r.json() == {"accepted": 1}

    entries = redis_client.xrange(settings.flow_stream)
    assert len(entries) == 2
    fields = entries[0][1]
    assert fields["agent_id"] == creds["agent_id"]
    payload = json.loads(fields["flows"])
    assert len(payload) == 2 and "unknown_field" not in payload[1]

    agents = client.get("/api/v1/agents", headers=user_headers).json()
    assert len(agents) == 1
    assert agents[0]["online"] is True
    assert creds["api_key"].startswith(agents[0]["key_prefix"])


def test_ingest_validation(client, agent_creds):
    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    bad = make_flow()
    del bad["src_ip"]
    assert (
        client.post("/api/v1/ingest/batch", json={"flows": [bad]}, headers=key).status_code == 422
    )
    assert client.post("/api/v1/ingest/batch", json={"flows": []}, headers=key).status_code == 422
    assert client.post("/api/v1/ingest/batch", json={"flows": [make_flow()]}).status_code == 401
    bogus = {"Authorization": "Bearer ctk_doesnotexist"}
    assert client.post("/api/v1/ingest", json=make_flow(), headers=bogus).status_code == 401


def test_reused_token_401(client, user_headers):
    token = client.post("/api/v1/agents/enrollment-tokens", json={}, headers=user_headers).json()[
        "token"
    ]
    assert (
        client.post("/api/v1/agents/enroll", json={"token": token, "name": "a"}).status_code == 201
    )
    assert (
        client.post("/api/v1/agents/enroll", json={"token": token, "name": "b"}).status_code == 401
    )
    assert (
        client.post("/api/v1/agents/enroll", json={"token": "cte_nope", "name": "c"}).status_code
        == 401
    )


def test_expired_token_401(client, user_headers, db):
    token = client.post("/api/v1/agents/enrollment-tokens", json={}, headers=user_headers).json()[
        "token"
    ]
    db.execute(update(EnrollmentToken).values(expires_at=datetime.now(UTC) - timedelta(minutes=1)))
    db.commit()
    assert (
        client.post("/api/v1/agents/enroll", json={"token": token, "name": "a"}).status_code == 401
    )


def test_revoked_agent_key_401(client, user_headers, agent_creds):
    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    assert client.post("/api/v1/ingest", json=make_flow(), headers=key).status_code == 202
    r = client.delete(f"/api/v1/agents/{agent_creds['agent_id']}", headers=user_headers)
    assert r.status_code == 204
    assert client.post("/api/v1/ingest", json=make_flow(), headers=key).status_code == 401
    agent = client.get("/api/v1/agents", headers=user_headers).json()[0]
    assert agent["revoked_at"] is not None and agent["online"] is False


def test_ingest_503_when_redis_down(client, agent_creds, redis_client, monkeypatch):
    import redis

    def boom(*a, **k):
        raise redis.ConnectionError("down")

    monkeypatch.setattr(redis_client, "xadd", boom)
    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    assert client.post("/api/v1/ingest", json=make_flow(), headers=key).status_code == 503


def test_tenant_isolation(client, user_headers, agent_creds, db):
    agent = db.get(Agent, uuid.UUID(agent_creds["agent_id"]))
    alert = Alert(
        user_id=agent.user_id,
        agent_id=agent.id,
        severity="high",
        verdict="malicious",
        confidence=1.0,
        tier="rules",
        reason="test",
    )
    db.add(alert)
    db.commit()
    assert len(client.get("/api/v1/alerts", headers=user_headers).json()) == 1

    bob = register_and_login(client, "bob@example.com")
    assert client.get("/api/v1/agents", headers=bob).json() == []
    assert client.get("/api/v1/alerts", headers=bob).json() == []
    assert client.get("/api/v1/flows", headers=bob).json() == []
    assert (
        client.delete(f"/api/v1/agents/{agent_creds['agent_id']}", headers=bob).status_code == 404
    )
    r = client.patch(f"/api/v1/alerts/{alert.id}", json={"status": "resolved"}, headers=bob)
    assert r.status_code == 404
    assert client.get("/api/v1/stats", headers=bob).json() == {
        "agents": 0,
        "agents_online": 0,
        "flows_24h": 0,
        "alerts_open": 0,
    }
    # owner can still use the key and patch the alert
    key = {"Authorization": f"Bearer {agent_creds['api_key']}"}
    assert client.post("/api/v1/ingest", json=make_flow(), headers=key).status_code == 202
    r = client.patch(
        f"/api/v1/alerts/{alert.id}", json={"status": "acknowledged"}, headers=user_headers
    )
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"


def test_health(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "db": True, "redis": True}


def test_install_and_download_endpoints(client, settings, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "agent_dist_dir", str(tmp_path))
    assert client.get("/install.sh").status_code == 404
    assert client.get("/downloads/cybertron-agent.tar.gz").status_code == 404
    (tmp_path / "install.sh").write_text("#!/bin/bash\necho hi\n")
    r = client.get("/install.sh")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/x-shellscript")
    assert "echo hi" in r.text
    assert client.get("/install.ps1").status_code == 404
    (tmp_path / "install.ps1").write_text("Write-Host hi\n")
    r = client.get("/install.ps1")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")


def test_agent_version_endpoint(client, settings, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "agent_dist_dir", str(tmp_path))
    assert client.get("/downloads/agent-version.txt").status_code == 404

    def write(init: bytes) -> None:
        with tarfile.open(tmp_path / "cybertron-agent.tar.gz", "w:gz") as tf:
            ti = tarfile.TarInfo("agent/cybertron_agent/__init__.py")
            ti.size = len(init)
            tf.addfile(ti, io.BytesIO(init))

    write(b'"""doc"""\n\n__version__ = "0.9.12"\n')
    r = client.get("/downloads/agent-version.txt")
    assert r.status_code == 200 and r.text == "0.9.12\n"
    assert r.headers["content-type"].startswith("text/plain")
    write(b'__version__ = "1.0; rm -rf /"\n')  # junk is never published as a version
    os.utime(tmp_path / "cybertron-agent.tar.gz", ns=(1, 1))
    assert client.get("/downloads/agent-version.txt").status_code == 404
    (tmp_path / "cybertron-agent.tar.gz").write_bytes(b"not a tarball")
    assert client.get("/downloads/agent-version.txt").status_code == 404
