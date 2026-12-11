"""Pydantic request/response models mirroring docs/CONTRACT.md."""

import ipaddress
import re
import time
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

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
    # Length/deny-list policy is enforced in the endpoint (app.core.passwords) so the API can
    # answer with a stable error code instead of a validation-error list.
    password: str = Field(min_length=1, max_length=1024)
    invite_code: str | None = Field(default=None, max_length=128)


class RegistrationOut(BaseModel):
    open: bool


class InviteCreated(BaseModel):
    code: str
    expires_at: UTCDateTime
    invite_url: str


class InviteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    expires_at: UTCDateTime
    created_at: UTCDateTime


class DeleteAccountRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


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


class BaselineOut(BaseModel):
    """Per-device anomaly baseline status (docs/CONTRACT.md, Phase 1c-c)."""

    status: Literal["learning", "active"] = "learning"
    eligible_flows: int = 0
    min_flows: int = 0
    progress: float = Field(default=0.0, ge=0.0, le=1.0)
    trained_at: UTCDateTime | None = None
    version: int = 0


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
    ips: list[str] = Field(default_factory=list)
    baseline: BaselineOut = Field(default_factory=BaselineOut)


MAX_HEARTBEAT_IPS = 32


class HeartbeatRequest(BaseModel):
    """Agent heartbeat (docs/CONTRACT.md, Phase 1c-a). Unknown fields are ignored."""

    model_config = ConfigDict(extra="ignore")

    hostname: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default=None, max_length=64)
    ips: list[StrictStr] = Field(max_length=MAX_HEARTBEAT_IPS)

    @field_validator("ips")
    @classmethod
    def _valid_ips(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            try:
                ip = str(ipaddress.ip_address(raw.strip()))
            except ValueError:
                raise ValueError(f"invalid IP address: {raw!r}") from None
            if ip not in out:
                out.append(ip)
        return out


class HeartbeatOut(BaseModel):
    ok: bool = True


class ConsoleInfoOut(BaseModel):
    public_url: str
    public_ips: list[str]


# ---------------------------------------------------------------- ingest
# Bounds that keep every accepted record storable and scoreable (CT-01): finite numbers only,
# timestamps in a sane range, counts that fit Postgres BIGINT / JSON doubles exactly.
MIN_FLOW_TS_MS = 946_684_800_000  # 2000-01-01T00:00:00Z
FLOW_TS_FUTURE_SLACK_MS = 86_400_000  # accept clocks up to one day ahead
MAX_COUNT = 2**53 - 1
MAX_FEATURES = 256
MAX_FEATURE_KEY_LEN = 64

Count = Annotated[int, Field(ge=0, le=MAX_COUNT)]
FiniteFloat = Annotated[float, Field(allow_inf_nan=False)]
FeatureKey = Annotated[str, Field(min_length=1, max_length=MAX_FEATURE_KEY_LEN)]


def _now_ms() -> int:
    return int(time.time() * 1000)


class FlowRecord(BaseModel):
    """Agent → console flow record (the stable contract). Unknown fields are ignored."""

    model_config = ConfigDict(extra="ignore")

    flow_start_ms: int
    flow_end_ms: int
    src_ip: str = Field(min_length=1, max_length=45)
    src_port: int = Field(ge=0, le=65535)
    dst_ip: str = Field(min_length=1, max_length=45)
    dst_port: int = Field(ge=0, le=65535)
    protocol: int = Field(ge=0, le=255)
    ip_version: int | None = Field(default=None, ge=0, le=255)
    src_mac: str | None = Field(default=None, max_length=17)
    bidirectional_packets: Count
    bidirectional_bytes: Count
    src2dst_packets: Count | None = None
    src2dst_bytes: Count | None = None
    dst2src_packets: Count | None = None
    dst2src_bytes: Count | None = None
    duration_ms: Count | None = None
    application_name: str | None = Field(default=None, max_length=128)
    requested_server_name: str | None = Field(default=None, max_length=255)
    features: dict[FeatureKey, FiniteFloat] | None = Field(default=None, max_length=MAX_FEATURES)

    @field_validator("src_ip", "dst_ip", "src_mac", "application_name", "requested_server_name")
    @classmethod
    def _no_nul(cls, v: str | None) -> str | None:
        # Postgres text cannot store NUL: such a value would fail at the worker's commit.
        if v is not None and "\x00" in v:
            raise ValueError("must not contain NUL characters")
        return v

    @field_validator("features")
    @classmethod
    def _no_nul_keys(cls, v: dict[str, float] | None) -> dict[str, float] | None:
        if v is not None and any("\x00" in k for k in v):
            raise ValueError("feature names must not contain NUL characters")
        return v

    @field_validator("flow_start_ms", "flow_end_ms")
    @classmethod
    def _sane_timestamp(cls, v: int) -> int:
        if not MIN_FLOW_TS_MS <= v <= _now_ms() + FLOW_TS_FUTURE_SLACK_MS:
            raise ValueError("timestamp must be epoch ms between 2000-01-01 and now + 1 day")
        return v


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
    tier: str | None = None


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
    kind: str | None = None


class AlertPatch(BaseModel):
    status: AlertStatus


# ---------------------------------------------------------------- rules / feedback loop
RuleAction = Literal["allow", "deny"]
RuleField = Literal["dst_ip", "src_ip", "dst_port", "server_name"]
PromoteField = Literal["dst_ip", "src_ip", "server_name"]

_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalize_rule_value(field: str, value: str | int) -> str:
    """Validate + canonicalise a rule value for ``field``; raises ValueError if invalid."""
    raw = str(value).strip()
    if not raw:
        raise ValueError("value must not be empty")
    if field in ("src_ip", "dst_ip"):
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            pass
        try:
            return str(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            raise ValueError(f"{field} must be an IP address or CIDR network") from None
    if field == "dst_port":
        if isinstance(value, bool) or not re.fullmatch(r"\d{1,5}", raw) or int(raw) > 65535:
            raise ValueError("dst_port must be an integer 0-65535")
        return str(int(raw))
    if field == "server_name":
        name = raw.lower().rstrip(".")
        labels = name[2:].split(".") if name.startswith("*.") else name.split(".")
        if len(name) > 253 or not labels or not all(_LABEL_RE.match(lbl) for lbl in labels):
            raise ValueError("server_name must be a hostname or *.domain")
        return name
    raise ValueError(f"unsupported field {field!r}")


class RuleCreate(BaseModel):
    action: RuleAction
    field: RuleField
    value: StrictStr | StrictInt
    reason: str | None = Field(default=None, max_length=512)
    agent_id: uuid.UUID | None = None  # None = all of the user's devices

    @model_validator(mode="after")
    def _check_value(self) -> "RuleCreate":
        self.value = normalize_rule_value(self.field, self.value)
        return self


class RulePatch(BaseModel):
    enabled: bool


class RuleOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: uuid.UUID
    action: str
    field: str
    value: str
    reason: str | None
    source: str
    enabled: bool
    created_at: UTCDateTime
    is_global: bool = Field(alias="global")
    agent_id: uuid.UUID | None = None


PromoteScope = Literal["device", "all"]


class PromoteRequest(BaseModel):
    action: RuleAction
    field: PromoteField = "dst_ip"
    # Default: "all" for deny, "device" for allow (resolved in the endpoint).
    scope: PromoteScope | None = None


class PromoteOut(BaseModel):
    rule: RuleOut
    alert: AlertOut


class StatsOut(BaseModel):
    agents: int
    agents_online: int
    flows_24h: int
    alerts_open: int


class HealthOut(BaseModel):
    status: str
    db: bool
    redis: bool
