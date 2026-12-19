import json
import os
import stat
from pathlib import Path

import pytest

from cybertron_agent.config import (
    AgentConfig,
    load_config,
    resolve_config_path,
    save_config,
)
from cybertron_agent.platforms import current

POSIX = os.name == "posix"  # Windows has no 0o640 modes (ACLs protect the config dir)


def test_save_load_roundtrip_and_mode(tmp_path):
    path = tmp_path / "sub" / "agent.json"
    cfg = AgentConfig(console_url="https://c.example/", api_key="ctk_x", agent_id="a1")
    save_config(cfg, path)
    assert not POSIX or stat.S_IMODE(os.stat(path).st_mode) == 0o640
    loaded = load_config(path)
    assert loaded == cfg
    assert loaded.console_url == "https://c.example"
    assert loaded.interface is None and loaded.verify_tls is True
    assert loaded.buffer_path == os.path.join(current.STATE_DIR, "buffer.db")
    assert not [p for p in path.parent.iterdir() if p.name.endswith(".tmp")]


def test_overwrite_keeps_mode(tmp_path):
    path = tmp_path / "agent.json"
    save_config(AgentConfig("http://a", "k1", "1"), path)
    os.chmod(path, 0o666)
    save_config(AgentConfig("http://a", "k2", "1"), path)
    assert not POSIX or stat.S_IMODE(os.stat(path).st_mode) == 0o640
    assert json.loads(path.read_text())["api_key"] == "k2"


def test_unknown_keys_ignored_and_missing_rejected(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text(
        json.dumps({"console_url": "http://a", "api_key": "k", "agent_id": "1", "future": 1})
    )
    assert load_config(path).agent_id == "1"
    path.write_text(json.dumps({"console_url": "http://a"}))
    with pytest.raises(ValueError):
        load_config(path)
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "nope.json")


def test_resolve_path(monkeypatch):
    monkeypatch.delenv("CYBERTRON_CONFIG", raising=False)
    assert str(resolve_config_path()) == str(Path(current.CONFIG_PATH))
    monkeypatch.setenv("CYBERTRON_CONFIG", "/tmp/x.json")
    assert resolve_config_path() == Path("/tmp/x.json")
    assert resolve_config_path("/y.json") == Path("/y.json")
