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

    # Outgoing email (docs/CONTRACT.md "Email"). smtp_host empty = log instead of send.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "CyberTron <no-reply@cybertron.local>"
    smtp_starttls: bool = True

    # Operator accounts: comma list of emails made admin at login (docs/CONTRACT.md "Admin").
    admin_emails: str = ""

    # Folder URL with CyberTron.dmg and CyberTron-Setup.exe built for this console (desktop/).
    # Empty = the dashboard only offers the install commands.
    desktop_app_url: str = ""

    # Who runs this console (GDPR Art. 13): shown in the public privacy notice and terms.
    controller_name: str = ""
    privacy_email: str = ""
    hosting_region: str = ""  # e.g. "Paris, France (AWS)"
    email_provider: str = ""  # who delivers SMTP mail; "" = not named in the notice

    # Sign in with Google (OpenID Connect). Empty client id = feature off.
    google_client_id: str = ""
    google_client_secret: str = ""

    # Invites (contract: single-use, 7-day TTL)
    invite_ttl_days: int = 7

    # Rate limits (Redis fixed windows; contract defaults). Fail open if Redis is down.
    rate_limit_login_per_minute: int = 10  # per client IP
    rate_limit_login_failures: int = 5  # failed logins per (email, client IP) ...
    rate_limit_login_failures_per_email: int = 50  # ... and per email from all IPs ...
    rate_limit_login_failure_window_s: int = 900  # ... per 15 minutes
    rate_limit_register_per_hour: int = 5  # per client IP
    # CT4-01: request bytes one agent may ingest per minute (flows + host events together), so
    # a single agent key cannot fill the shared Redis buffer and 503 every other tenant.
    ingest_bytes_per_minute: int = 10 * 1024 * 1024
    # CT4-10: the same budget per tenant (all of a user's agents), and global backpressure:
    # ingest answers 429 while Redis used_memory is above this share of maxmemory.
    ingest_bytes_per_minute_user: int = 30 * 1024 * 1024
    ingest_high_water: float = 0.8
    rate_limit_enroll_per_hour: int = 20  # per client IP

    # Data retention (worker cleanup)
    flow_retention_days: int = 30
    alert_retention_days: int = 365
    token_retention_days: int = 7  # used/expired enrollment tokens, invites, email tokens
    audit_retention_days: int = 365
    cleanup_interval_s: int = 3600

    # Per-device adaptive anomaly baseline (docs/CONTRACT.md, Phase 1c-c)
    baseline_interval_min: float = 15
    baseline_window_days: int = 7
    baseline_min_flows: int = 500  # 2000 recommended: the validation slice is 20% of it
    baseline_retrain_hours: float = 24
    baseline_max_flows: int = 20_000
    baseline_fpr: float = 0.0025
    baseline_val_fraction: float = 0.2  # newest share of the training window = threshold slice
    baseline_poison_margin_s: float = 300  # +-5 min around Tier-1/2 flags of the same pair
    baseline_cache_ttl_s: float = 60
    # Anomaly alert gate: an anomaly-tier alert opens only after this many flagged flows of the
    # same (agent, src_ip) within ANOMALY_ALERT_GATE_S (1 = no gate).
    anomaly_alert_min_flows: int = 2
    anomaly_alert_gate_s: float = 300

    # Behaviour detectors, Tier 1b (docs/CONTRACT.md "Model-improvement loop"). Contract
    # defaults; see app/detection/behaviour.py for the exact semantics of each threshold.
    detect_local_networks: str = ""  # CIDRs treated as "inside the home"; "" = private ranges
    behaviour_max_keys: int = 10_000  # per detector, per worker (oldest key evicted)
    behaviour_max_events: int = 128  # per key (oldest event dropped)
    bruteforce_ports: str = "22,21,23,3389,5900,445,3306,5432,1433,110,143,993,995,25,587"
    bruteforce_min_attempts: int = 10
    bruteforce_malicious_attempts: int = 50
    bruteforce_window_s: float = 120
    bruteforce_max_packets: int = 30  # ports without a built-in login profile only
    bruteforce_min_sessions: int = 3
    bruteforce_fail_delay_s: float = 1.0
    bruteforce_cooldown_s: float = 600
    beacon_min_connections: int = 6
    beacon_malicious_connections: int = 20
    beacon_min_span_s: float = 180
    beacon_max_cv: float = 0.25
    beacon_malicious_cv: float = 0.10
    beacon_max_median_s: float = 900
    beacon_window_s: float = 7200
    beacon_max_clock_skew_s: float = 300
    beacon_cooldown_s: float = 3600
    dns_tunnel_window_s: float = 120
    dns_tunnel_min_names: int = 30
    dns_tunnel_malicious_names: int = 100
    dns_tunnel_min_label_len: float = 25
    dns_tunnel_min_entropy: float = 3.5
    dns_tunnel_min_long_names: int = 10
    dns_tunnel_cooldown_s: float = 600
    exfil_min_bytes: int = 50_000_000
    exfil_malicious_bytes: int = 200_000_000
    exfil_min_ratio: float = 10
    exfil_window_s: float = 600
    exfil_new_destination_only: bool = True
    exfil_familiar_ttl_s: float = 86_400
    exfil_cooldown_s: float = 1800
    flood_window_s: float = 30
    flood_min_connections: int = 200
    flood_malicious_connections: int = 1000
    flood_min_half_open: int = 100
    flood_cooldown_s: float = 600
    probe_window_s: float = 60
    probe_min_ports: int = 6
    probe_min_empty_ports: int = 3
    probe_max_packets: int = 12
    probe_max_bytes: int = 4096
    probe_cooldown_s: float = 300

    # Ingest stream (contract: XADD cybertron:flows MAXLEN ~200000, group "scorers")
    flow_stream: str = "cybertron:flows"
    flow_stream_maxlen: int = 200_000
    consumer_group: str = "scorers"
    # Poison messages (CT-01): retried this many times, then moved to the dead-letter stream.
    flow_dead_letter_stream: str = "cybertron:flows:dead"
    flow_max_deliveries: int = 5

    # Host (process + file) events: separate stream, same worker (docs/CONTRACT.md, Phase 3).
    host_stream: str = "ct:host"
    host_dead_letter_stream: str = "ct:host:dead"
    host_learning_hours: int = 24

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
