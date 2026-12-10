"""Pydantic request/response models mirroring docs/CONTRACT.md."""

import re
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

from app.models.base import as_utc

# Deliberately lenient (accepts e.g. demo@cybertron.local, which EmailStr rejects).
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")

UTCDateTime = Annotated[datetime, AfterValidator(as_utc)]

Verdict = Literal["benign", "suspicious", "malicious", "unknown"]
AlertStatus = Literal["open", "acknowledged", "resolved", "false_positive"]


# ---------------------------------------------------------------- auth
class Credentials(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(min_length=1, max_length=1024)

    @field_validator("email")
    @classmethod
    def _normalise_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not _EMAIL_RE.match(v):
            raise ValueError("invalid email address")
        return v


class RegisterRequest(Credentials):
    password: str = Field(min_length=8, max_length=1024)


class LoginRequest(Credentials):
    pass


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    created_at: UTCDateTime


class TokenOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105


# ---------------------------------------------------------------- agents
class EnrollmentTokenOut(BaseModel):
    token: str
    expires_at: UTCDateTime
    install_command: str


class EnrollRequest(BaseModel):
    token: str = Field(min_length=1, max_length=256)
    name: str = Field(min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default=None, max_length=64)


class EnrollResponse(BaseModel):
    agent_id: uuid.UUID
    api_key: str
    ingest_url: str


class AgentOut(BaseModel):
    id: uuid.UUID
    name: str
    hostname: str | None
    os: str | None
    agent_version: str | None
    key_prefix: str
    created_at: UTCDateTime
    last_seen_at: UTCDateTime | None
    revoked_at: UTCDateTime | None
    online: bool


# ---------------------------------------------------------------- ingest
class FlowRecord(BaseModel):
    """Agent → console flow record (the stable contract). Unknown fields are ignored."""

    model_config = ConfigDict(extra="ignore")

    flow_start_ms: int = Field(ge=0)
    flow_end_ms: int = Field(ge=0)
    src_ip: str = Field(min_length=1, max_length=45)
    src_port: int = Field(ge=0, le=65535)
    dst_ip: str = Field(min_length=1, max_length=45)
    dst_port: int = Field(ge=0, le=65535)
    protocol: int = Field(ge=0, le=255)
    ip_version: int | None = None
    src_mac: str | None = Field(default=None, max_length=17)
    bidirectional_packets: int = Field(ge=0)
    bidirectional_bytes: int = Field(ge=0)
    src2dst_packets: int | None = Field(default=None, ge=0)
    src2dst_bytes: int | None = Field(default=None, ge=0)
    dst2src_packets: int | None = Field(default=None, ge=0)
    dst2src_bytes: int | None = Field(default=None, ge=0)
    duration_ms: int | None = Field(default=None, ge=0)
    application_name: str | None = Field(default=None, max_length=128)
    requested_server_name: str | None = Field(default=None, max_length=255)
    features: dict[str, float] | None = None


class IngestBatch(BaseModel):
    flows: list[FlowRecord] = Field(min_length=1, max_length=2000)


class IngestAccepted(BaseModel):
    accepted: int


# ---------------------------------------------------------------- read APIs
class FlowOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    agent_id: uuid.UUID
    flow_start: UTCDateTime
    flow_end: UTCDateTime
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: int
    packets: int
    bytes: int
    duration_ms: int | None
    application: str | None
    server_name: str | None
    verdict: str
    confidence: float
    reason: str | None


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    agent_id: uuid.UUID
    flow_id: int | None
    created_at: UTCDateTime
    severity: str
    verdict: str
    confidence: float
    tier: str
    reason: str
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    status: str


class AlertPatch(BaseModel):
    status: AlertStatus


class StatsOut(BaseModel):
    agents: int
    agents_online: int
    flows_24h: int
    alerts_open: int


class HealthOut(BaseModel):
    status: str
    db: bool
    redis: bool
