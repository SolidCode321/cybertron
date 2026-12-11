"""Console configuration, loaded from environment variables (see docs/CONTRACT.md)."""

from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_SECRET_KEY = "dev-insecure-secret-key-change-me"  # noqa: S105 - dev only, refused in prod


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    env: Literal["dev", "prod"] = "dev"
    database_url: str = "postgresql+psycopg://cybertron:cybertron@localhost:5432/cybertron"
    redis_url: str = "redis://localhost:6379/0"
    secret_key: str = DEFAULT_SECRET_KEY
    public_url: str = "http://localhost"
    allow_registration: bool = True
    jwt_expire_minutes: int = 720
    enroll_token_ttl_minutes: int = 60
    agent_dist_dir: str = "/srv/agent-dist"
    model_dir: str = "/srv/models"

    # Invites (contract: single-use, 7-day TTL)
    invite_ttl_days: int = 7

    # Rate limits (Redis fixed windows; contract defaults). Fail open if Redis is down.
    rate_limit_login_per_minute: int = 10  # per client IP
    rate_limit_login_failures: int = 5  # failed logins per (email, client IP) ...
    rate_limit_login_failures_per_email: int = 50  # ... and per email from all IPs ...
    rate_limit_login_failure_window_s: int = 900  # ... per 15 minutes
    rate_limit_register_per_hour: int = 5  # per client IP
    rate_limit_enroll_per_hour: int = 20  # per client IP

    # Data retention (worker cleanup)
    flow_retention_days: int = 30
    alert_retention_days: int = 365
    token_retention_days: int = 7  # used/expired enrollment tokens and invites
    cleanup_interval_s: int = 3600

    # Per-device adaptive anomaly baseline (docs/CONTRACT.md, Phase 1c-c)
    baseline_interval_min: float = 15
    baseline_window_days: int = 7
    baseline_min_flows: int = 500
    baseline_retrain_hours: float = 24
    baseline_max_flows: int = 20_000
    baseline_fpr: float = 0.01
    baseline_cache_ttl_s: float = 60

    # Ingest stream (contract: XADD cybertron:flows MAXLEN ~200000, group "scorers")
    flow_stream: str = "cybertron:flows"
    flow_stream_maxlen: int = 200_000
    consumer_group: str = "scorers"
    # Poison messages (CT-01): retried this many times, then moved to the dead-letter stream.
    flow_dead_letter_stream: str = "cybertron:flows:dead"
    flow_max_deliveries: int = 5

    # Reverse proxies whose X-Forwarded-For is honoured (CT-03). Comma-separated IPs/CIDRs.
    # Default: loopback + Docker's default bridge address pools (the compose network Caddy
    # lives on). The api port is never published, so only containers can be direct peers.
    trusted_proxies: str = "127.0.0.1/32,::1/128,172.16.0.0/12,192.168.0.0/16"

    @model_validator(mode="after")
    def _check_prod_secret(self) -> "Settings":
        if self.env == "prod" and (
            self.secret_key == DEFAULT_SECRET_KEY or len(self.secret_key) < 32
        ):
            raise ValueError(
                "SECRET_KEY must be set to a random value of at least 32 chars when ENV=prod "
                "(e.g. `openssl rand -hex 32`)"
            )
        return self

    @property
    def public_base(self) -> str:
        return self.public_url.rstrip("/")

    @property
    def cookie_secure(self) -> bool:
        return self.public_url.lower().startswith("https://")


@lru_cache
def get_settings() -> Settings:
    return Settings()
