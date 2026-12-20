"""Agent → console host events (docs/CONTRACT.md, Phase 3). Unknown fields are ignored."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.schemas import CleanStr, Count, FiniteFloat

S64 = Annotated[CleanStr, Field(max_length=64)]
S128 = Annotated[CleanStr, Field(max_length=128)]
S512 = Annotated[CleanStr, Field(max_length=512)]


class HostConn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    proto: S64 | None = None
    laddr: S128 | None = None
    lport: int | None = Field(default=None, ge=0, le=65535)
    raddr: S128 | None = None
    rport: int | None = Field(default=None, ge=0, le=65535)
    status: S64 | None = None


class HostEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ts_ms: Count
    kind: Literal["process", "file"]
    # process
    source: Literal["exec", "poll"] | None = None
    pid: int | None = Field(default=None, ge=0, le=2**31)
    ppid: int | None = Field(default=None, ge=0, le=2**31)
    start_ms: Count | None = None
    name: S64 | None = None
    exe: S512 | None = None
    exe_deleted: bool | None = None
    cmdline: Annotated[CleanStr, Field(max_length=1024)] | None = None
    argc: int | None = Field(default=None, ge=0, le=100_000)
    cwd: S512 | None = None
    user: S64 | None = None
    uid: int | None = Field(default=None, ge=-1, le=2**32)
    mnt_ns_host: bool | None = None
    parent_name: S64 | None = None
    parent_exe: S512 | None = None
    parent_chain: list[S64] | None = Field(default=None, max_length=8)
    threads: int | None = Field(default=None, ge=0, le=10_000_000)
    cpu_pct: FiniteFloat | None = Field(default=None, ge=0, le=100_000)
    rss_mb: FiniteFloat | None = Field(default=None, ge=0, le=1e9)
    num_fds: int | None = Field(default=None, ge=0, le=10_000_000)
    open_files: list[S512] | None = Field(default=None, max_length=20)
    connections: list[HostConn] | None = Field(default=None, max_length=20)
    children: int | None = Field(default=None, ge=0, le=10_000_000)
    # file
    path: S512 | None = None
    change: Literal["created", "modified", "deleted", "mode"] | None = None
    category: Literal["persistence", "credentials", "tmp_exec", "system_bin"] | None = None
    sha256: S64 | None = None
    size: Count | None = None
    mode: S64 | None = None
    executable: bool | None = None
    by_pid: int | None = Field(default=None, ge=0, le=2**31)
    by_name: S64 | None = None

    @model_validator(mode="after")
    def _required(self) -> "HostEvent":
        need = ("pid", "ppid", "name") if self.kind == "process" else ("path", "change", "category")
        missing = [f for f in need if getattr(self, f) is None]
        if missing:
            raise ValueError(f"{self.kind} event needs {', '.join(missing)}")
        return self


class HostBatch(BaseModel):
    events: list[HostEvent] = Field(min_length=1, max_length=1000)


class WebsiteOut(BaseModel):
    """One destination a device talked to (websites view). ``host`` is the TLS server name the
    device asked for, or a reverse-DNS name, or the bare IP. ``host`` is attacker-influenced
    (a server can send any SNI): the dashboard shows it as untrusted text."""

    host: str
    hits: int
    last_ms: int
    bytes: int
    flagged: bool = False
    resolved: bool = False  # name came from reverse DNS, not the actual request


class ProcessOut(BaseModel):
    id: int
    ts: int
    pid: int | None = None
    ppid: int | None = None
    name: str | None = None
    exe: str | None = None
    user: str | None = None
    cmdline: str | None = None
    parent_name: str | None = None
    start_ms: int | None = None
    threads: int | None = None
    connections: int = 0
    verdict: str = "unknown"
