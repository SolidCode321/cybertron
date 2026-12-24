import json
import os
import stat

import pytest

from cybertron_agent import __version__, cli
from cybertron_agent.config import AgentConfig, save_config
from tests.conftest import FakeResponse, FakeSession


@pytest.fixture
def session(monkeypatch):
    s = FakeSession()
    monkeypatch.setattr(cli, "make_session", lambda: s)
    monkeypatch.setattr(cli, "local_ips", lambda: ["192.0.2.10"])
    monkeypatch.setattr("cybertron_agent.heartbeat.local_ips", lambda: ["192.0.2.10"])
    return s


def test_enroll_saves_key_and_does_not_print_it(tmp_path, session, capsys):
    session.responses = [
        FakeResponse(201, {"agent_id": "agt-123", "api_key": "ctk_SECRET", "ingest_url": "x"})
    ]
    cfg_path = tmp_path / "agent.json"
    rc = cli.main(
        [
            "enroll",
            "--console",
            "https://c.example/",
            "--token",
            "cte_tok",
            "--name",
            "lab-box",
            "--interface",
            "eth0",
            "--config",
            str(cfg_path),
        ]
    )
    assert rc == 0
    out = capsys.readouterr()
    assert "agt-123" in out.out
    assert "ctk_SECRET" not in out.out + out.err
    data = json.loads(cfg_path.read_text())
    assert data["api_key"] == "ctk_SECRET" and data["agent_id"] == "agt-123"
    assert data["console_url"] == "https://c.example" and data["interface"] == "eth0"
    assert data["verify_tls"] is True
    assert os.name != "posix" or stat.S_IMODE(os.stat(cfg_path).st_mode) == 0o640
    call = session.calls[0]
    assert call["url"] == "https://c.example/api/v1/agents/enroll"
    body = call["json"]
    assert body["token"] == "cte_tok" and body["name"] == "lab-box"
    assert body["agent_version"] == __version__ and body["hostname"] and body["os"]
    hb = session.calls[1]
    assert hb["url"] == "https://c.example/api/v1/agents/heartbeat"
    assert hb["headers"]["Authorization"] == "Bearer ctk_SECRET"
    assert hb["json"]["ips"] == ["192.0.2.10"]


def test_enroll_succeeds_when_heartbeat_404(tmp_path, session):
    session.responses = [FakeResponse(201, {"agent_id": "a", "api_key": "k"}), FakeResponse(404)]
    cfg_path = tmp_path / "agent.json"
    args = ["enroll", "--console", "http://c", "--token", "t", "--config", str(cfg_path)]
    assert cli.main(args) == 0
    assert session.calls[1]["url"] == "http://c/api/v1/agents/heartbeat"


def test_enroll_insecure_and_default_name(tmp_path, session):
    session.responses = [FakeResponse(201, {"agent_id": "a", "api_key": "k"})]
    cfg_path = tmp_path / "agent.json"
    assert (
        cli.main(
            [
                "enroll",
                "--console",
                "https://c",
                "--token",
                "t",
                "--insecure",
                "--config",
                str(cfg_path),
            ]
        )
        == 0
    )
    assert session.calls[0]["verify"] is False
    assert session.calls[0]["json"]["name"] == session.calls[0]["json"]["hostname"]
    assert json.loads(cfg_path.read_text())["verify_tls"] is False


def test_enroll_bad_token(tmp_path, session, capsys):
    session.responses = [FakeResponse(401, {"detail": "invalid"})]
    cfg_path = tmp_path / "agent.json"
    assert (
        cli.main(["enroll", "--console", "https://c", "--token", "bad", "--config", str(cfg_path)])
        == 1
    )
    assert "rejected" in capsys.readouterr().err
    assert not cfg_path.exists()


def test_enroll_preserves_tuning(tmp_path, session):
    cfg_path = tmp_path / "agent.json"
    save_config(AgentConfig("http://old", "k0", "0", batch_size=123), cfg_path)
    session.responses = [FakeResponse(201, {"agent_id": "new", "api_key": "k1"})]
    assert (
        cli.main(["enroll", "--console", "http://new", "--token", "t", "--config", str(cfg_path)])
        == 0
    )
    data = json.loads(cfg_path.read_text())
    assert data["batch_size"] == 123 and data["agent_id"] == "new"


def test_status(tmp_path, session, capsys):
    cfg_path = tmp_path / "agent.json"
    save_config(
        AgentConfig(
            "http://c", "ctk_SECRET", "agt-1", interface="eth0", buffer_path=str(tmp_path / "b.db")
        ),
        cfg_path,
    )
    session.responses = [FakeResponse(200, {"status": "ok"})]
    assert cli.main(["status", "--config", str(cfg_path)]) == 0
    out = capsys.readouterr().out
    assert "agt-1" in out and "eth0" in out and "ok" in out
    assert "local IPs:  192.0.2.10" in out
    assert "ctk_SECRET" not in out
    assert session.calls[0]["url"] == "http://c/api/v1/health"


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_console_traffic_filter():
    from cybertron_agent.cli import _console_endpoints, _is_console_traffic

    eps = _console_endpoints("http://127.0.0.1:8080")
    assert ("127.0.0.1", 8080) in eps
    up = {"src_ip": "10.0.0.2", "src_port": 5555, "dst_ip": "127.0.0.1", "dst_port": 8080}
    other = {"src_ip": "10.0.0.2", "src_port": 5555, "dst_ip": "127.0.0.1", "dst_port": 443}
    assert _is_console_traffic(up, eps)
    assert not _is_console_traffic(other, eps)
    assert _console_endpoints("https://203.0.113.9") == {("203.0.113.9", 443)}


def test_unenroll_uses_own_key_and_tolerates_already_removed(tmp_path, session, capsys):
    path = tmp_path / "agent.json"
    save_config(AgentConfig(console_url="https://c.example", api_key="ctk_k", agent_id="a1"), path)
    session.responses = [FakeResponse(204), FakeResponse(401), FakeResponse(500)]
    session.responses.append(cli.requests.ConnectionError("offline"))
    # Offline and refused are reported, never a traceback: the uninstaller carries on.
    assert [cli.main(["unenroll", "--config", str(path)]) for _ in range(4)] == [0, 0, 1, 1]
    assert session.calls[0]["url"] == "https://c.example/api/v1/agents/unenroll"
    assert session.calls[0]["headers"]["Authorization"] == "Bearer ctk_k"
