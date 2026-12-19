"""Agent configuration: a small JSON file, by default /etc/cybertron/agent.json
(Windows: %ProgramData%\\CyberTron\\agent.json)."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from cybertron_agent.platforms import current as _plat

DEFAULT_CONFIG_PATH = _plat.CONFIG_PATH
CONFIG_ENV_VAR = "CYBERTRON_CONFIG"
CONFIG_FILE_MODE = 0o640


@dataclass
class AgentConfig:
    console_url: str
    api_key: str
    agent_id: str
    interface: str | None = None  # None = auto-detect the default-route interface
    verify_tls: bool = True
    batch_size: int = 500
    flush_interval_s: float = 5
    # nfstream flow expiry: a flow is exported after this many seconds without packets
    # (idle) or after this total duration (active). Lower = faster alerts, more split flows.
    idle_timeout_s: int = 15
    active_timeout_s: int = 120
    buffer_path: str = os.path.join(_plat.STATE_DIR, "buffer.db")
    max_buffer_rows: int = 200_000
    host_monitoring: bool = True  # process + file telemetry (see README)
    response_actions: bool = True  # execute one-click response actions from the console

    def __post_init__(self) -> None:
        self.console_url = self.console_url.rstrip("/")

    @classmethod
    def from_dict(cls, data: dict) -> AgentConfig:
        known = {f.name for f in fields(cls)}
        missing = [k for k in ("console_url", "api_key", "agent_id") if not data.get(k)]
        if missing:
            raise ValueError(f"config is missing required keys: {', '.join(missing)}")
        return cls(**{k: v for k, v in data.items() if k in known})

    def to_dict(self) -> dict:
        return asdict(self)


def resolve_config_path(cli_path: str | None = None) -> Path:
    """--config wins, then $CYBERTRON_CONFIG, then the default path."""
    return Path(cli_path or os.environ.get(CONFIG_ENV_VAR) or DEFAULT_CONFIG_PATH)


def load_config(path: str | os.PathLike) -> AgentConfig:
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise FileNotFoundError(
            f"config file not found: {p} (run 'cybertron-agent enroll' first)"
        ) from None
    return AgentConfig.from_dict(json.loads(raw))


def save_config(cfg: AgentConfig, path: str | os.PathLike) -> Path:
    """Atomically write the config with mode 0640 (it contains the agent API key)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".agent.", suffix=".json.tmp", dir=str(p.parent))
    try:
        if hasattr(os, "fchmod"):  # Windows: the installer's ACL on the directory protects it
            os.fchmod(fd, CONFIG_FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg.to_dict(), fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    os.chmod(p, CONFIG_FILE_MODE)
    return p
