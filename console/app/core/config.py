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

    # Ingest stream (contract: XADD cybertron:flows MAXLEN ~200000, group "scorers")
    flow_stream: str = "cybertron:flows"
    flow_stream_maxlen: int = 200_000
    consumer_group: str = "scorers"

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
