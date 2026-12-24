"""Pydantic request/response models mirroring docs/CONTRACT.md."""

import ipaddress
import re
import time
import unicodedata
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

# ---------------------------------------------------------------- untrusted strings (CT2-01/02)
# Postgres text cannot store NUL (CT2-01: it used to surface as a 500 at commit). Control,
# format and line-separator characters let a string reorder, break or invisibly change how the
# dashboard shows it (CT2-02: a device name that impersonates "your CyberTron server"; CT3-02:
# U+2028/U+2029 line breaks and zero-width characters that make two names look identical).
#
# Unsafe = Unicode categories Cc (C0/C1 controls), Cf (format: bidi controls, zero-width
# space/joiners U+200B-U+200D, word joiner U+2060, BOM U+FEFF, tag characters ...), Zl (U+2028)
# and Zp (U+2029). One exception keeps complex emoji intact: a ZERO WIDTH JOINER (U+200D)
# *between two emoji* (e.g. the family / profession emoji sequences) is allowed. A joiner next
# to a letter, digit, space or at either end is still unsafe. Emoji tag sequences (subdivision
# flags) use Cf tag characters and are therefore refused / lose their tags.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
_ZWJ = "\u200d"
_VS16 = "\ufe0f"


def _is_emoji_char(ch: str) -> bool:
    """Coarse emoji test without an emoji table: 'Symbol, other' (So) covers the pictographs,
    plus the skin-tone modifiers (Sk, U+1F3FB-U+1F3FF)."""
    return unicodedata.category(ch) == "So" or "\U0001f3fb" <= ch <= "\U0001f3ff"


def _emoji_joiner(v: str, i: int) -> bool:
    """True if the ZWJ at ``v[i]`` joins two emoji (emoji [VS16|modifier] ZWJ emoji)."""
    if i == 0 or i == len(v) - 1:
        return False
    prev, nxt = v[i - 1], v[i + 1]
    return (prev == _VS16 or _is_emoji_char(prev)) and _is_emoji_char(nxt)


def _unsafe_positions(v: str) -> list[int]:
    return [
        i
        for i, ch in enumerate(v)
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES
        and not (ch == _ZWJ and _emoji_joiner(v, i))
    ]


def has_unsafe(v: str) -> bool:
    return bool(_unsafe_positions(v))


def reject_nul(v: str | None) -> str | None:
    if v is not None and "\x00" in v:
        raise ValueError("must not contain NUL characters")
    return v


def reject_unsafe(v: str | None) -> str | None:
    """User-chosen display text: NFC-normalise, then refuse control, format (bidi, zero-width)
    and line-separator characters (422). Returns the normalised string."""
    v = reject_nul(v)
    if v is None:
        return None
    v = unicodedata.normalize("NFC", v)
    if has_unsafe(v):
        raise ValueError("must not contain control or text-direction characters, or invisible ones")
    return v


def strip_unsafe(v: str | None) -> str | None:
    """Machine-reported text: refuse NUL (as in round 1), silently drop other control, format
    and line-separator characters so a heartbeat / flow batch is never lost over a cosmetic
    byte (a ZWJ between two emoji is kept, as in ``reject_unsafe``)."""
    v = reject_nul(v)
    if v is None:
        return None
    drop = set(_unsafe_positions(v))
    return "".join(ch for i, ch in enumerate(v) if i not in drop) if drop else v


def _empty_to_none(v: str | None) -> str | None:
    return v if v else None


# Plain text, NUL refused (fields that are never displayed as identities, e.g. tokens).
NoNulStr = Annotated[str, AfterValidator(reject_nul)]
# Names a person types (device name, rule reason, email): control/bidi chars refused.
SafeStr = Annotated[str, AfterValidator(reject_unsafe)]
# Strings a device reports about itself (hostname, OS, SNI, nDPI app): sanitised, never fatal.
CleanStr = Annotated[str, AfterValidator(strip_unsafe)]


# Host metadata a device reports (enroll / heartbeat): sanitised; empty after cleaning = absent.
def _machine_str(max_length: int):  # noqa: ANN202
    return Annotated[
        str,
        Field(max_length=max_length),
        AfterValidator(strip_unsafe),
        AfterValidator(_empty_to_none),
    ]


HostnameStr = _machine_str(255)
OsStr = _machine_str(128)
VersionStr = _machine_str(64)
CaptureStr = _machine_str(32)
PathStr = _machine_str(512)

Verdict = Literal["benign", "suspicious", "malicious", "unknown"]
AlertStatus = Literal["open", "acknowledged", "resolved", "false_positive"]


# ---------------------------------------------------------------- auth
def _normalise_email(v: str) -> str:
    v = v.strip().lower()
    if not _EMAIL_RE.match(v):
        raise ValueError("invalid email address")
    return v


EmailAddr = Annotated[SafeStr, Field(max_length=320), AfterValidator(_normalise_email)]
Password = Annotated[str, Field(min_length=1, max_length=1024)]
# Emailed / typed secrets (tokens, codes): NUL refused, length capped.
SecretStr = Annotated[NoNulStr, Field(min_length=1, max_length=256)]


class Credentials(BaseModel):
    email: EmailAddr
    password: Password


class RegisterRequest(Credentials):
    # Length/deny-list policy is enforced in the endpoint (app.core.passwords) so the API can
    # answer with a stable error code instead of a validation-error list.
    password: str = Field(min_length=1, max_length=1024)
    invite_code: SafeStr | None = Field(default=None, max_length=128)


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
    totp: NoNulStr | None = Field(default=None, max_length=32)  # code or recovery code


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    created_at: UTCDateTime


class MeOut(UserOut):
    display_name: str | None
    email_verified: bool
    totp_enabled: bool
    google_linked: bool
    is_admin: bool
    plan: str
    role: Literal["owner", "admin", "viewer"]
    household_owner_id: uuid.UUID


class MePatch(BaseModel):
    display_name: SafeStr | None = Field(default=None, max_length=80)

    @field_validator("display_name")
    @classmethod
    def _blank_to_none(cls, v: str | None) -> str | None:
        return (v.strip() or None) if v is not None else None


class TokenRequest(BaseModel):
    token: SecretStr


class EmailRequest(BaseModel):
    email: EmailAddr


class PasswordResetConfirm(BaseModel):
    token: SecretStr
    password: Password


class PasswordChange(BaseModel):
    current_password: Password
    new_password: Password


class EmailChange(BaseModel):
    new_email: EmailAddr
    current_password: Password


class TotpSetupOut(BaseModel):
    secret: str
    otpauth_url: str


class TotpCode(BaseModel):
    code: NoNulStr = Field(min_length=1, max_length=32)


class TotpDisable(TotpCode):
    password: Password


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]


# ---------------------------------------------------------------- households / plans / audit
HouseholdRole = Literal["admin", "viewer"]
PlanName = Literal["free", "home", "family"]


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    role: HouseholdRole
    created_at: UTCDateTime


class HouseholdOwnerOut(BaseModel):
    id: uuid.UUID
    email: str


class HouseholdOut(BaseModel):
    owner: HouseholdOwnerOut
    your_role: Literal["owner", "admin", "viewer"]
    members: list[MemberOut]
    plan: str


class HouseholdInviteCreate(BaseModel):
    email: EmailAddr
    role: HouseholdRole


class HouseholdInviteCreated(BaseModel):
    id: uuid.UUID
    expires_at: UTCDateTime


class HouseholdInviteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    role: HouseholdRole
    expires_at: UTCDateTime


class JoinRequest(BaseModel):
    code: SecretStr


class MemberPatch(BaseModel):
    role: HouseholdRole


class PlanLimits(BaseModel):
    devices: int
    history_days: int
    members: int
    webhooks: bool


class PlanOut(PlanLimits):
    plan: str
    price: str


class UsageOut(BaseModel):
    plan: str
    limits: PlanLimits
    devices: int
    members: int
    flows_today: int
    flows_30d: int


class AuditOut(BaseModel):
    id: uuid.UUID
    created_at: UTCDateTime
    action: str
    actor_id: uuid.UUID | None
    actor_email: str | None
    target: str | None
    ip: str | None
    meta: dict | None


class AdminHouseholdOut(BaseModel):
    owner_id: uuid.UUID
    email: str
    plan: str
    devices: int
    members: int
    flows_24h: int
    created_at: UTCDateTime
    disabled: bool


class AdminHouseholdPatch(BaseModel):
    plan: PlanName | None = None
    disabled: bool | None = None


class TokenOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105


class GoogleTotpRequest(BaseModel):
    pending: NoNulStr = Field(min_length=1, max_length=128)
    totp: NoNulStr = Field(min_length=1, max_length=32)  # code or recovery code


class GoogleAppRequest(BaseModel):
    code: NoNulStr = Field(min_length=1, max_length=128)
    verifier: NoNulStr = Field(min_length=43, max_length=128)


class GoogleAppOut(BaseModel):
    pending: str | None = None  # set: two-step sign-in is on, finish with /auth/google/totp
    next: str


class GoogleTotpOut(TokenOut):
    next: str  # hash route to open, e.g. "#/home"


# ---------------------------------------------------------------- agents
class EnrollmentTokenOut(BaseModel):
    token: str
    expires_at: UTCDateTime
    install_command: str
    install_commands: dict[str, str]  # linux / macos / windows
    app_downloads: dict[str, str]  # macos / windows; empty if DESKTOP_APP_URL is not set


class EnrollRequest(BaseModel):
    token: NoNulStr = Field(min_length=1, max_length=256)
    # Chosen by the person (install.sh --name): refused if it carries control/bidi characters.
    name: SafeStr = Field(min_length=1, max_length=128)
    # Reported by the machine: sanitised (control/bidi characters dropped).
    hostname: HostnameStr | None = None
    os: OsStr | None = None
    agent_version: VersionStr | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("name must not be blank")
        return v


class AgentPatch(BaseModel):
    name: SafeStr = Field(min_length=1, max_length=128)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("name must not be blank")
        return v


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
    capture: dict[str, str] = Field(default_factory=dict)


MAX_HEARTBEAT_IPS = 32


class CaptureIn(BaseModel):
    """What the agent can see (agent heartbeat.CAPTURE). Values are only matched against known
    words by the dashboard, never interpreted; unknown keys are dropped."""

    model_config = ConfigDict(extra="ignore")

    flows: CaptureStr | None = None
    exec: CaptureStr | None = None
    fix_path: PathStr | None = None


class HeartbeatRequest(BaseModel):
    """Agent heartbeat (docs/CONTRACT.md, Phase 1c-a). Unknown fields are ignored."""

    model_config = ConfigDict(extra="ignore")

    hostname: HostnameStr | None = None
    os: OsStr | None = None
    agent_version: VersionStr | None = None
    ips: list[StrictStr] = Field(max_length=MAX_HEARTBEAT_IPS)
    capture: CaptureIn | None = None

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


class FlowProcess(BaseModel):
    """Process owning the flow's local socket (agent-side attribution)."""

    model_config = ConfigDict(extra="ignore")

    pid: int | None = Field(default=None, ge=0, le=2**31)
    name: CleanStr | None = Field(default=None, max_length=64)
    exe: CleanStr | None = Field(default=None, max_length=512)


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
    # Device-reported names: control/bidi characters are stripped (CT2-02), NUL refused (CT-01).
    application_name: CleanStr | None = Field(default=None, max_length=128)
    requested_server_name: CleanStr | None = Field(default=None, max_length=255)
    features: dict[FeatureKey, FiniteFloat] | None = Field(default=None, max_length=MAX_FEATURES)
    process: FlowProcess | None = None
    # How the agent saw it: "conntable" / "wfp" (Windows without a packet driver) = sizes are
    # missing or partial. ``blocked``: the firewall refused it. Detection only, not stored.
    capture: CleanStr | None = Field(default=None, max_length=32)
    blocked: bool | None = None

    @field_validator("src_ip", "dst_ip", "src_mac")
    @classmethod
    def _no_nul(cls, v: str | None) -> str | None:
        # Postgres text cannot store NUL: such a value would fail at the worker's commit.
        return reject_nul(v)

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
    resolved_host: str | None = None  # reverse-DNS name when no SNI (set by the flows endpoint)
    verdict: str
    confidence: float
    reason: str | None
    tier: str | None = None
    allowed_by_rule: bool = False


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
    # Alert aggregation v2: how many times this activity was seen, and when last.
    occurrences: int = 1
    last_seen_at: UTCDateTime | None = None
    detail: dict | None = None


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
    reject_unsafe(raw)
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


# ---------------------------------------------------------------- allow-rule breadth (CT3-01)
# An allow rule silences warnings for everything it matches, so it must stay narrow: at most
# one /24 (IPv4) or /64 (IPv6) network, one registrable domain for a wildcard website, and never
# a bare port (a port matches every computer in the world). Deny rules may be as broad as the
# person likes - warning about more is never a blind spot.
ALLOW_MAX_PREFIX = {4: 24, 6: 64}
RULE_TOO_BROAD = "rule_too_broad"
# Common two-label public suffixes ("*.co.uk" is as broad as "*.com"). Deliberately a small
# list rather than the full Public Suffix List; "*.<tld>" is always refused.
_TWO_LABEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "co.kr", "or.kr",
        "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "gov.cn",
        "com.mx", "com.ar", "com.tr", "com.tw", "com.hk", "com.sg", "com.my",
        "co.in", "net.in", "org.in", "co.za", "co.il", "com.ua", "com.pl",
        "gouv.fr", "asso.fr", "co.id", "co.th",
    }
)  # fmt: skip


def allow_rule_too_broad(field: str, value: str) -> bool:
    """True if an *allow* rule on ``field`` = ``value`` (already normalised) covers too much."""
    if field == "dst_port":
        return True
    if field in ("src_ip", "dst_ip"):
        if "/" not in value:
            return False
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return True
        return net.prefixlen < ALLOW_MAX_PREFIX[net.version]
    if field == "server_name":
        name = value.lower().rstrip(".")
        if name == "*" or name.startswith("*") and not name.startswith("*."):
            return True
        if not name.startswith("*."):
            return False
        base = name[2:]
        labels = base.split(".")
        return len(labels) < 2 or (len(labels) == 2 and base in _TWO_LABEL_SUFFIXES)
    return True


class RuleCreate(BaseModel):
    action: RuleAction
    field: RuleField
    value: StrictStr | StrictInt
    reason: SafeStr | None = Field(default=None, max_length=512)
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


class NotificationPrefsIO(BaseModel):
    email_alerts: bool = True
    digest: Literal["off", "daily", "weekly"] = "weekly"


class WebhookIn(BaseModel):
    url: str = Field(min_length=9, max_length=2048)


class WebhookCreated(BaseModel):
    url: str
    secret: str


class WebhookOut(BaseModel):
    url: str | None
    enabled: bool
    last_status: str | None
    last_sent_at: UTCDateTime | None
