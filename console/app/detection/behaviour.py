"""Tier 1b behaviour detectors: patterns over time that per-flow ML cannot see.

docs/CONTRACT.md, "Model-improvement loop - behaviour detectors (Tier 1b)". Six detectors
run next to the port-scan heuristics, inside the worker, on **every** flow of an agent
(including flows an allow rule marks as fine - those still never alert):

* :class:`BruteForceDetector`  -> ``brute_force``   many estimated login attempts to one login port
* :class:`FloodDetector`       -> ``dos``           connection / SYN flood against one service
* :class:`ServiceProbeDetector`-> ``port_scan``     a few ports probed with tiny / empty exchanges
* :class:`BeaconDetector`      -> ``botnet``        clockwork-regular connections to one service
* :class:`DnsTunnelDetector`   -> ``dns_tunnel``    many / long random names under one domain
* :class:`ExfilDetector`       -> ``exfiltration``  large one-way upload to a new outside address

Each returns ``suspicious`` (or ``malicious`` above a higher, documented threshold), a plain
``reason`` and its alert ``kind``. Verdicts carry ``group`` (what "the same ongoing attack" means
for the detector) and ``cooldown_s`` (its own quiet period): the engine's
:class:`~app.detection.engine.AlertAggregator` turns every further hit of the same group within
``cooldown_s`` of the previous one into an occurrence of the existing alert instead of a new one.

**Time.** Windows use the console's receive time (``now``, passed in by the engine), never the
agent-reported ``flow_start_ms`` (DG-3): a forged timestamp cannot push events out of a window.
The single exception is documented in :class:`BeaconDetector`.

**Memory.** State is in-memory and per worker process (lost on restart, so a detector may need
to see an ongoing pattern again). Every detector keeps at most ``max_keys`` keys (least recently
updated key evicted first) and at most ``max_events`` events per key (oldest dropped first);
keys idle for longer than their window are garbage-collected. With the defaults (10 000 keys x
128 events) the worst case is ~1.3 M small tuples per detector; normal homes use a few hundred.

**Local addresses.** ``DETECT_LOCAL_NETWORKS`` (comma-separated CIDRs) replaces the built-in
"private" test (RFC 1918, CGNAT 100.64/10, ULA, ...) used to decide which destinations are
inside the home. Loopback, link-local, multicast and broadcast are always local.
"""

from __future__ import annotations

import ipaddress
import math
import statistics
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from app.detection.verdict import Verdict
from app.schemas import _TWO_LABEL_SUFFIXES

KIND_BRUTE_FORCE = "brute_force"
KIND_BEACON = "botnet"
KIND_DNS_TUNNEL = "dns_tunnel"
KIND_EXFIL = "exfiltration"
KIND_DOS = "dos"
KIND_PORT_SCAN = "port_scan"  # same kind + group as the vertical-scan heuristic in engine.py

DEFAULT_AUTH_PORTS = (22, 21, 23, 3389, 5900, 445, 3306, 5432, 1433, 110, 143, 993, 995, 25, 587)
AUTH_PORT_NAMES = {
    22: "SSH",
    21: "FTP",
    23: "Telnet",
    3389: "Remote Desktop",
    5900: "VNC",
    445: "Windows file sharing",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "SQL Server",
    110: "POP3",
    143: "IMAP",
    993: "IMAP",
    995: "POP3",
    25: "SMTP",
    587: "SMTP",
}
# Periodic by design: NTP, mDNS, SSDP, DHCP, NetBIOS, LLMNR (checked on either port).
PERIODIC_SERVICE_PORTS = frozenset({123, 5353, 1900, 67, 68, 137, 138, 5355})
# Well-known public DNS resolvers a device may be configured with (port 53 to them is not a
# beacon; DNS *content* is the DNS-tunnel detector's job).
PUBLIC_RESOLVERS = frozenset(
    {
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
    }
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


# ------------------------------------------------------------------------------ config
@dataclass(frozen=True)
class BehaviourConfig:
    """Thresholds (contract defaults). Every field maps to an env var, see ``from_settings``."""

    local_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    max_keys: int = 10_000
    max_events: int = 128
    # Brute force
    bruteforce_ports: frozenset[int] = frozenset(DEFAULT_AUTH_PORTS)
    bruteforce_min_attempts: int = 10
    bruteforce_malicious_attempts: int = 50
    bruteforce_window_s: float = 120.0
    bruteforce_max_packets: int = 30  # ports without a built-in LoginProfile only
    bruteforce_min_sessions: int = 3
    bruteforce_fail_delay_s: float = 1.0
    bruteforce_cooldown_s: float = 600.0
    # Beaconing
    beacon_min_connections: int = 6
    beacon_malicious_connections: int = 20
    beacon_min_span_s: float = 180.0
    beacon_max_cv: float = 0.25
    beacon_malicious_cv: float = 0.10
    beacon_max_median_s: float = 900.0
    beacon_window_s: float = 7200.0
    beacon_max_clock_skew_s: float = 300.0
    beacon_cooldown_s: float = 3600.0
    # DNS tunnelling
    dns_tunnel_window_s: float = 120.0
    dns_tunnel_min_names: int = 30
    dns_tunnel_malicious_names: int = 100
    dns_tunnel_min_label_len: float = 25.0
    dns_tunnel_min_entropy: float = 3.5
    dns_tunnel_min_long_names: int = 10
    dns_tunnel_cooldown_s: float = 600.0
    # Exfiltration
    exfil_min_bytes: int = 50_000_000
    exfil_malicious_bytes: int = 200_000_000
    exfil_min_ratio: float = 10.0
    exfil_window_s: float = 600.0
    exfil_new_destination_only: bool = True
    exfil_familiar_ttl_s: float = 86_400.0
    exfil_cooldown_s: float = 1800.0
    # Flood / DoS
    flood_window_s: float = 30.0
    flood_min_connections: int = 200
    flood_malicious_connections: int = 1000
    flood_min_half_open: int = 100
    flood_cooldown_s: float = 600.0
    # Service probe (small service/version scan)
    probe_window_s: float = 60.0
    probe_min_ports: int = 6
    probe_min_empty_ports: int = 3
    probe_max_packets: int = 12
    probe_max_bytes: int = 4096
    probe_cooldown_s: float = 300.0

    @classmethod
    def from_settings(cls, settings: Any = None) -> BehaviourConfig:
        if settings is None:
            from app.core.config import get_settings  # noqa: PLC0415

            settings = get_settings()
        names = [f for f in cls.__dataclass_fields__ if f not in ("local_networks",)]
        kwargs: dict[str, Any] = {}
        for name in names:
            attr = name if name not in ("max_keys", "max_events") else f"behaviour_{name}"
            if hasattr(settings, attr):
                kwargs[name] = getattr(settings, attr)
        if isinstance(kwargs.get("bruteforce_ports"), str):
            kwargs["bruteforce_ports"] = parse_ports(kwargs["bruteforce_ports"])
        kwargs["local_networks"] = parse_networks(getattr(settings, "detect_local_networks", ""))
        return cls(**kwargs)


def parse_ports(value: str) -> frozenset[int]:
    return frozenset(int(p) for p in str(value).replace(" ", "").split(",") if p)


def parse_networks(value: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    parts = [v.strip() for v in str(value or "").split(",")]
    return tuple(ipaddress.ip_network(v, strict=False) for v in parts if v)


def is_local(ip: str, networks: tuple = ()) -> bool:
    """Inside the home (or not routable): never an exfiltration target / beacon resolver."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # not an address we can judge: stay quiet
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or str(addr) == "255.255.255.255"
    ):
        return True
    if networks:
        return any(addr.version == n.version and addr in n for n in networks)
    return addr.is_private or (addr.version == 4 and addr in _CGNAT)


# ------------------------------------------------------------------------------ helpers
def registrable_domain(name: str) -> str | None:
    """Last two labels, or three under a common two-label public suffix (co.uk, com.au...)."""
    labels = [x for x in name.lower().rstrip(".").split(".") if x]
    if len(labels) < 2:
        return None
    n = 3 if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES and len(labels) >= 3 else 2
    return ".".join(labels[-n:])


def shannon_entropy(s: str) -> float:
    """Bits per character of ``s`` (0 for empty)."""
    if not s:
        return 0.0
    n = len(s)
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def fmt_duration(seconds: float) -> str:
    s = max(0, int(round(seconds)))
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{round(s / 60)} min"
    return f"{round(s / 3600)} h"


def fmt_bytes(n: float) -> str:
    if n >= 1_000_000_000:
        return f"{n / 1e9:.1f} GB"
    if n >= 1_000_000:
        return f"{n / 1e6:.0f} MB"
    if n >= 1_000:
        return f"{n / 1e3:.0f} kB"
    return f"{int(n)} B"


def _int(v: Any) -> int | None:
    try:
        return None if v is None else int(v)
    except (TypeError, ValueError):
        return None


class BoundedKeys:
    """``key -> state`` with LRU eviction at ``max_keys`` and idle-key garbage collection.

    The dict is ordered by last update (oldest first), so eviction and GC pop from the front.
    """

    def __init__(self, max_keys: int) -> None:
        self.max_keys = max(1, int(max_keys))
        self._d: OrderedDict[Any, list] = OrderedDict()  # key -> [last_touch, state]
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._d)

    def __contains__(self, key: Any) -> bool:
        return key in self._d

    def peek(self, key: Any) -> Any:
        item = self._d.get(key)
        return None if item is None else item[1]

    def touch(self, key: Any, now: float, factory: Callable[[], Any]) -> Any:
        item = self._d.get(key)
        if item is None:
            item = [now, factory()]
            self._d[key] = item
            while len(self._d) > self.max_keys:
                self._d.popitem(last=False)
                self.evicted += 1
        else:
            item[0] = max(item[0], now)
            self._d.move_to_end(key)
        return item[1]

    def gc(self, horizon: float) -> None:
        """Drop keys not updated since ``horizon``."""
        while self._d:
            first = next(iter(self._d.values()))
            if first[0] >= horizon:
                break
            self._d.popitem(last=False)

    def items(self) -> Iterator[tuple[Any, Any]]:
        for k, (_, state) in self._d.items():
            yield k, state


@dataclass
class _FlowView:
    """The fields the detectors use. Byte counts are **payload** bytes (the agent runs nfstream
    with ``accounting_mode=3``, docs/CONTRACT.md), so 0 means "no data was exchanged"."""

    agent: str
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    packets: int
    up: int | None
    down: int | None
    name: str | None
    app: str
    up_packets: int | None = None
    down_packets: int | None = None
    total_bytes: int = 0
    duration_s: float | None = None
    approximate: bool = False
    blocked: bool = False

    @property
    def client_packets(self) -> int:
        """Client -> server packets (half the total when the agent did not report it)."""
        if self.up_packets is not None:
            return self.up_packets
        return (self.packets + 1) // 2

    @property
    def empty(self) -> bool:
        """No payload in either direction: a SYN that was refused, ignored or never completed."""
        if self.up is not None and self.down is not None:
            return self.up == 0 and self.down == 0
        return self.total_bytes == 0

    @property
    def half_open(self) -> bool:
        """An empty TCP flow that never got past the handshake (<= 4 packets: SYN, SYN-ACK or
        RST, maybe a retransmit). A completed but idle connection (e.g. an FTP data channel for
        an empty listing: SYN, SYN-ACK, ACK, FIN, FIN, ACK) is not half-open."""
        return self.proto == 6 and self.empty and self.packets <= 4

    @property
    def two_way_payload(self) -> bool:
        """Both sides sent data, i.e. the handshake completed and the server answered."""
        if self.up is not None and self.down is not None:
            return self.up > 0 and self.down > 0
        return False  # cannot tell: never treated as a completed login exchange


def is_approximate(flow: dict[str, Any]) -> bool:
    """Seen in the OS connection table / firewall log, not on the wire: sizes can be missing."""
    return flow.get("capture") in ("conntable", "wfp")


def _duration_s(flow: dict[str, Any]) -> float | None:
    d = _int(flow.get("duration_ms"))
    if d is None:
        start, end = _int(flow.get("flow_start_ms")), _int(flow.get("flow_end_ms"))
        if start is None or end is None:
            return None
        d = end - start
    return max(0, d) / 1000.0


def _view(agent_id: uuid.UUID | str, flow: dict[str, Any]) -> _FlowView | None:
    try:
        return _FlowView(
            agent=str(agent_id),
            src=str(flow["src_ip"]),
            dst=str(flow["dst_ip"]),
            sport=int(flow.get("src_port") or 0),
            dport=int(flow["dst_port"]),
            proto=int(flow.get("protocol", -1)),
            packets=int(flow.get("bidirectional_packets") or 0),
            up=_int(flow.get("src2dst_bytes")),
            down=_int(flow.get("dst2src_bytes")),
            name=(flow.get("requested_server_name") or None),
            app=str(flow.get("application_name") or ""),
            up_packets=_int(flow.get("src2dst_packets")),
            down_packets=_int(flow.get("dst2src_packets")),
            total_bytes=int(flow.get("bidirectional_bytes") or 0),
            duration_s=_duration_s(flow),
            approximate=is_approximate(flow),
            blocked=bool(flow.get("blocked")),
        )
    except (KeyError, TypeError, ValueError):
        return None


class _Detector:
    window_s: float = 60.0

    def __init__(self, cfg: BehaviourConfig, max_events: int | None = None) -> None:
        self.cfg = cfg
        self.keys = BoundedKeys(cfg.max_keys)
        self.max_events = max(2, int(max_events or cfg.max_events))
        self._last_gc = -math.inf

    def _maybe_gc(self, now: float) -> None:
        if now - self._last_gc >= self.window_s:
            self._last_gc = now
            self.keys.gc(now - self.window_s)


# ------------------------------------------------------------------------- brute force
@dataclass(frozen=True)
class LoginProfile:
    """How a failed-login session of one protocol family looks in flow metadata.

    ``base_client_packets``: client -> server packets of a session with a single attempt (TCP
    handshake + protocol greeting/negotiation + one credential + close). Every further attempt on
    the same connection adds about ``packets_per_attempt`` client packets, up to ``max_attempts``
    (what servers allow per connection: OpenSSH ``MaxAuthTries`` 6, vsftpd ``max_login_fails`` 3,
    Dovecot/Postfix similar). A session with more than ``max_client_packets`` client packets is a
    real working session (a shell, a file transfer, a mailbox sync), not a failed login.
    """

    name: str
    base_client_packets: int
    packets_per_attempt: int
    max_attempts: int
    max_client_packets: int

    def attempts(self, client_packets: int) -> int:
        extra = (client_packets - self.base_client_packets) // max(1, self.packets_per_attempt)
        return max(1, min(self.max_attempts, 1 + extra))


# SSH: SYN/ACK, banner, KEXINIT, key exchange, NEWKEYS, service request, auth, close ~ 10 client
# packets; each further password ~ 2 (request + ACK of the failure). Cap 20 = 6 attempts
# (MaxAuthTries); a scripted login that runs a command is already >= 20 client packets.
SSH_PROFILE = LoginProfile("ssh", 10, 2, 6, 20)
# Line-based text protocols (FTP, Telnet, POP3, IMAP, SMTP AUTH): handshake + ACK of the banner
# + one USER/PASS pair (2 commands + 2 ACKs of the server's delayed replies) + close ~ 9 client
# packets; each further pair ~ 4.
TEXT_PROFILE = LoginProfile("text", 9, 4, 6, 33)
# The same behind TLS (IMAPS/POP3S): + client hello, key exchange, finished.
TLS_TEXT_PROFILE = LoginProfile("tls-text", 12, 4, 6, 36)
# One credential per connection (RDP/NLA, VNC, SMB session setup, database logins): count
# connections. The cap is generous because the negotiation alone can take ~20 packets.
SINGLE_PROFILE = LoginProfile("single", 1, 1, 1, 30)
LOGIN_PROFILES: dict[int, LoginProfile] = {
    22: SSH_PROFILE,
    21: TEXT_PROFILE,
    23: TEXT_PROFILE,
    25: TEXT_PROFILE,
    110: TEXT_PROFILE,
    143: TEXT_PROFILE,
    587: TEXT_PROFILE,
    993: TLS_TEXT_PROFILE,
    995: TLS_TEXT_PROFILE,
    3389: SINGLE_PROFILE,
    5900: SINGLE_PROFILE,
    445: SINGLE_PROFILE,
    3306: SINGLE_PROFILE,
    5432: SINGLE_PROFILE,
    1433: SINGLE_PROFILE,
}


class BruteForceDetector(_Detector):
    """Estimated *login attempts* from one src to one dst on an auth port within the window.

    Tools reuse a connection for several guesses (hydra: ~3 per SSH or FTP connection), so the
    detector estimates attempts per session instead of counting connections:

    1. Only **completed login exchanges** count: TCP, payload in both directions (the handshake
       completed and the server answered). A SYN flood or a port scan's half-open probes on port
       22 are therefore never login attempts.
    2. Only **login-sized** sessions count: at most the protocol family's
       ``max_client_packets`` (see :class:`LoginProfile`; ports without a profile use one
       attempt per connection and ``bruteforce_max_packets`` total packets). A real working
       session - an interactive shell, a transfer, a scripted login running commands - is larger.
    3. **Attempts per session** = 1 + the extra client packets beyond the single-attempt profile,
       but each extra attempt must also be paid for in time: servers delay every failed login
       (PAM ~2 s, vsftpd 1 s), so a session is credited at most
       ``1 + duration / bruteforce_fail_delay_s`` attempts. A fast successful login (< 1 s) is
       always one attempt, whatever its packet count; when a server does not delay failures
       this degrades to counting connections (the previous behaviour).
    4. A device **without packet capture** (:func:`is_approximate`) often reports no sizes. Such a
       connection to a login port on the home network, not refused by the firewall, counts as one
       attempt; the reason then says "possible". Cloud mail/git/database servers are left out:
       many connections to those are normal and their size is what tells them apart.

    Fires at >= ``bruteforce_min_attempts`` estimated attempts over >= ``bruteforce_min_sessions``
    sessions within ``bruteforce_window_s``; malicious at ``bruteforce_malicious_attempts``.
    """

    def __init__(self, cfg: BehaviourConfig) -> None:
        super().__init__(cfg, max(cfg.max_events, cfg.bruteforce_malicious_attempts + 1))
        self.window_s = cfg.bruteforce_window_s
        self.generic = LoginProfile("generic", 1, 1, 1, max(1, cfg.bruteforce_max_packets // 2))

    def profile(self, port: int) -> LoginProfile:
        return LOGIN_PROFILES.get(port, self.generic)

    def session_attempts(self, f: _FlowView) -> int:
        """Estimated login attempts in this flow (0 = not a login exchange)."""
        cfg = self.cfg
        if f.proto != 6 or f.dport not in cfg.bruteforce_ports:
            return 0
        if not f.two_way_payload:
            return int(f.approximate and not f.blocked and is_local(f.dst, cfg.local_networks))
        prof = self.profile(f.dport)
        client = f.client_packets
        if prof is self.generic:
            if f.packets > cfg.bruteforce_max_packets:
                return 0
        elif client > prof.max_client_packets:
            return 0
        n = prof.attempts(client)
        if n > 1:
            delay = max(0.01, cfg.bruteforce_fail_delay_s)
            paid = 1 + int((f.duration_s or 0.0) / delay)
            n = min(n, paid)
        return n

    def observe(self, f: _FlowView, now: float) -> Verdict | None:
        cfg = self.cfg
        attempts = self.session_attempts(f)
        if attempts == 0:
            return None
        self._maybe_gc(now)
        events: deque = self.keys.touch(
            (f.agent, f.src, f.dst, f.dport), now, lambda: deque(maxlen=self.max_events)
        )
        events.append((now, attempts, not f.two_way_payload))
        horizon = now - self.window_s
        while events and events[0][0] < horizon:
            events.popleft()
        sessions = len(events)
        n = sum(e[1] for e in events)
        if n < cfg.bruteforce_min_attempts or sessions < cfg.bruteforce_min_sessions:
            return None
        malicious = n >= cfg.bruteforce_malicious_attempts
        service = AUTH_PORT_NAMES.get(f.dport)
        target = f"{f.dst}:{f.dport}" + (f" ({service})" if service else "")
        count = f"{n} login attempts" if sessions == n else f"about {n} login attempts"
        over = f" over {sessions} connections" if sessions != n else ""
        reason = f"Password guessing: {count} from {f.src} to {target}{over} "
        if any(e[2] for e in events):
            reason = f"Possible password guessing: {sessions} connections from {f.src} to {target} "
        return Verdict(
            "malicious" if malicious else "suspicious",
            0.95 if malicious else 0.8,
            reason + f"in {fmt_duration(self.window_s)}",
            "rules",
            key=KIND_BRUTE_FORCE,
            kind=KIND_BRUTE_FORCE,
            group=(f.src, f.dst, f.dport),
            cooldown_s=cfg.bruteforce_cooldown_s,
        )


# --------------------------------------------------------------------------- beaconing
class BeaconDetector(_Detector):
    """Clockwork-regular *new connections* from one src to one (dst, port, protocol).

    Fires when, within ``beacon_window_s``, there are >= ``beacon_min_connections`` connections
    spanning >= ``beacon_min_span_s`` whose inter-arrival times have a coefficient of variation
    (stdev / mean) <= ``beacon_max_cv`` and a median <= ``beacon_max_median_s``. Malicious at
    >= ``beacon_malicious_connections`` connections with CV <= ``beacon_malicious_cv``.

    Exclusions: NTP / mDNS / SSDP / DHCP / NetBIOS / LLMNR (either port), multicast / broadcast
    destinations, and DNS (port 53) to the device's resolvers - any *local* address (which
    covers the home gateway) or a well-known public resolver.

    Re-exported flows of one long-lived connection (nfstream exports an active flow every
    ``active_timeout``, which looks perfectly periodic) are not new connections: a flow whose
    source port already appears in the key's recent history is ignored.

    Timing: which events are in the window is decided by receive time. The *spacing* between
    connections is measured on the agent's ``flow_start_ms`` only when that lies within
    ``beacon_max_clock_skew_s`` before receipt (otherwise the receive time is used): the agent
    ships in ~5 s batches after a 15 s idle timeout, so receive times alone would blur a short
    period. A forged timestamp can therefore only perturb spacing inside that bounded range -
    making a beacon look *less* regular (an evasion a malicious agent gets anyway by dropping
    flows) - and can never move events into or out of the window.
    """

    def __init__(self, cfg: BehaviourConfig) -> None:
        super().__init__(cfg, max(64, cfg.beacon_malicious_connections + 1))
        self.window_s = cfg.beacon_window_s

    def _excluded(self, f: _FlowView) -> bool:
        if f.dport in PERIODIC_SERVICE_PORTS or f.sport in PERIODIC_SERVICE_PORTS:
            return True
        try:
            addr = ipaddress.ip_address(f.dst)
        except ValueError:
            return True
        if addr.is_multicast or addr.is_unspecified or f.dst == "255.255.255.255":
            return True
        return f.dport == 53 and (
            f.dst in PUBLIC_RESOLVERS or is_local(f.dst, self.cfg.local_networks)
        )

    def _event_time(self, flow: dict[str, Any], now: float) -> float:
        try:
            t = float(flow.get("flow_start_ms")) / 1000.0
        except (TypeError, ValueError):
            return now
        if now - self.cfg.beacon_max_clock_skew_s <= t <= now:
            return t
        return now

    def observe(self, f: _FlowView, flow: dict[str, Any], now: float) -> Verdict | None:
        cfg = self.cfg
        if f.proto not in (6, 17) or self._excluded(f):
            return None
        self._maybe_gc(now)
        events: deque = self.keys.touch(
            (f.agent, f.src, f.dst, f.dport, f.proto), now, lambda: deque(maxlen=self.max_events)
        )
        # events: (receive time, event time, src port)
        horizon = now - self.window_s
        while events and events[0][0] < horizon:
            events.popleft()
        if f.sport and any(e[2] == f.sport for e in events):
            return None  # same connection exported again (active timeout), not a new one
        events.append((now, self._event_time(flow, now), f.sport))
        n = len(events)
        if n < cfg.beacon_min_connections:
            return None
        times = sorted(e[1] for e in events)
        span = times[-1] - times[0]
        if span < cfg.beacon_min_span_s:
            return None
        gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
        mean = statistics.fmean(gaps)
        if mean <= 0:
            return None
        cv = statistics.pstdev(gaps) / mean
        median = statistics.median(gaps)
        if cv > cfg.beacon_max_cv or median > cfg.beacon_max_median_s:
            return None
        malicious = n >= cfg.beacon_malicious_connections and cv <= cfg.beacon_malicious_cv
        return Verdict(
            "malicious" if malicious else "suspicious",
            0.9 if malicious else 0.7,
            f"Regular check-ins: {f.src} contacted {f.dst}:{f.dport} {n} times, about every "
            f"{fmt_duration(median)} (timing varies {cv:.0%}) over {fmt_duration(span)}",
            "rules",
            key=KIND_BEACON,
            kind=KIND_BEACON,
            group=(f.src, f.dst, f.dport),
            cooldown_s=cfg.beacon_cooldown_s,
        )


# ---------------------------------------------------------------------- DNS tunnelling
@dataclass
class _NameStats:
    names: OrderedDict = field(default_factory=OrderedDict)  # sub-name -> (t, len, entropy)


class DnsTunnelDetector(_Detector):
    """Many distinct, or long random-looking, sub-names under one registrable domain.

    For DNS flows (port 53 either way, or an nDPI ``DNS`` application) with a query name, per
    ``(agent, src, registrable domain)`` within ``dns_tunnel_window_s``:

    * >= ``dns_tunnel_min_names`` distinct sub-names, or
    * >= ``dns_tunnel_min_long_names`` distinct sub-names whose leftmost label is on average
      >= ``dns_tunnel_min_label_len`` characters with mean Shannon entropy >=
      ``dns_tunnel_min_entropy`` bits/char.

    Malicious at >= ``dns_tunnel_malicious_names`` distinct names, or when both hold. The
    registrable domain is the last two labels (three under a common two-label suffix such as
    co.uk - the list shared with the allow-rule breadth check). Reverse lookups (``.arpa``) and
    ``.local`` names are ignored. Heavy browsing touches many *different* domains with few
    names each, so it stays below the per-domain counts.
    """

    def __init__(self, cfg: BehaviourConfig) -> None:
        super().__init__(cfg, max(cfg.max_events, cfg.dns_tunnel_malicious_names + 1))
        self.window_s = cfg.dns_tunnel_window_s

    @staticmethod
    def is_dns(f: _FlowView) -> bool:
        return f.dport == 53 or f.sport == 53 or f.app.upper().startswith("DNS")

    def observe(self, f: _FlowView, now: float) -> Verdict | None:
        cfg = self.cfg
        if not f.name or not self.is_dns(f):
            return None
        name = f.name.lower().rstrip(".")
        if name.endswith((".arpa", ".local")):
            return None
        domain = registrable_domain(name)
        if domain is None or name == domain:
            return None
        sub = name[: -len(domain) - 1]
        self._maybe_gc(now)
        names: OrderedDict = self.keys.touch((f.agent, f.src, domain), now, OrderedDict)
        if sub in names:
            names.move_to_end(sub)
            _, length, ent = names[sub]
        else:
            left = sub.split(".", 1)[0]
            length, ent = len(left), shannon_entropy(left)
        names[sub] = (now, length, ent)
        horizon = now - self.window_s
        while names:
            first = next(iter(names.values()))
            if first[0] >= horizon and len(names) <= self.max_events:
                break
            names.popitem(last=False)
        n = len(names)
        many = n >= cfg.dns_tunnel_min_names
        long_random = False
        mean_len = mean_ent = 0.0
        if n >= cfg.dns_tunnel_min_long_names:
            mean_len = statistics.fmean(v[1] for v in names.values())
            mean_ent = statistics.fmean(v[2] for v in names.values())
            long_random = (
                mean_len >= cfg.dns_tunnel_min_label_len and mean_ent >= cfg.dns_tunnel_min_entropy
            )
        if not (many or long_random):
            return None
        malicious = n >= cfg.dns_tunnel_malicious_names or (many and long_random)
        detail = (
            f", long random-looking names (average {mean_len:.0f} characters)"
            if long_random
            else ""
        )
        return Verdict(
            "malicious" if malicious else "suspicious",
            0.95 if malicious else 0.75,
            f"Possible DNS tunnel: {f.src} looked up {n} different names under {domain} "
            f"in {fmt_duration(self.window_s)}{detail}",
            "rules",
            key=KIND_DNS_TUNNEL,
            kind=KIND_DNS_TUNNEL,
            group=(f.src, domain),
            cooldown_s=cfg.dns_tunnel_cooldown_s,
        )


# ----------------------------------------------------------------------- exfiltration
class ExfilDetector(_Detector):
    """Large, one-way upload from one src to one *outside* address.

    Per ``(agent, src, dst)`` within ``exfil_window_s``: uploaded bytes (``src2dst_bytes``)
    >= ``exfil_min_bytes`` and upload / download >= ``exfil_min_ratio``. Local destinations
    (see module docstring) are excluded. Malicious at >= ``exfil_malicious_bytes``.

    Cloud backups are the known false-positive risk: they are just as one-way (the download is
    only acknowledgements, ratio ~40). Decision (documented in docs/CONTRACT.md): with
    ``exfil_new_destination_only`` (default on) an upload alerts only when the destination is
    **new** - this agent had no traffic to it in the ``exfil_familiar_ttl_s`` (24 h) before the
    upload window started. A backup service the device talks to during the day is familiar
    and stays quiet; a first-ever backup to a new address does alert once (one alert, then
    counted). A sync client that downloads as much as it uploads never reaches the ratio.
    Familiarity is per worker and in memory (bounded like everything else), so it restarts
    empty.
    """

    BUCKETS = 20

    def __init__(self, cfg: BehaviourConfig) -> None:
        super().__init__(cfg, self.BUCKETS + 2)
        self.window_s = cfg.exfil_window_s
        self.bucket_s = max(1.0, cfg.exfil_window_s / self.BUCKETS)
        # (agent, dst) -> [first_seen, last_seen]
        self.familiar = BoundedKeys(cfg.max_keys * 4)
        self._last_familiar_gc = -math.inf
        # (agent, src, dst) -> last hit: an upload already flagged keeps counting even after
        # its destination has become "familiar" through the upload itself.
        self.flagged = BoundedKeys(cfg.max_keys)

    def _seen(self, f: _FlowView, now: float) -> float:
        """Record contact with ``f.dst``; returns when the current contact streak started."""
        ttl = self.cfg.exfil_familiar_ttl_s
        if now - self._last_familiar_gc >= self.window_s:
            self._last_familiar_gc = now
            self.familiar.gc(now - ttl)
        slot = self.familiar.touch((f.agent, f.dst), now, lambda: [now, now])
        if now - slot[1] > ttl:
            slot[0] = now  # silent for more than a day: new again
        slot[1] = now
        return slot[0]

    def observe(self, f: _FlowView, now: float) -> Verdict | None:
        cfg = self.cfg
        if is_local(f.dst, cfg.local_networks):
            return None
        first_seen = self._seen(f, now)
        if f.up is None:
            return None
        self._maybe_gc(now)
        buckets: deque = self.keys.touch(
            (f.agent, f.src, f.dst), now, lambda: deque(maxlen=self.max_events)
        )
        start = now - (now % self.bucket_s)
        if buckets and buckets[-1][0] == start:
            buckets[-1][1] += f.up
            buckets[-1][2] += f.down or 0
        else:
            buckets.append([start, f.up, f.down or 0])
        horizon = now - self.window_s
        while buckets and buckets[0][0] + self.bucket_s <= horizon:
            buckets.popleft()
        up = sum(b[1] for b in buckets)
        down = sum(b[2] for b in buckets)
        if up < cfg.exfil_min_bytes or up < cfg.exfil_min_ratio * max(down, 1):
            return None
        key = (f.agent, f.src, f.dst)
        last_hit = self.flagged.peek(key)
        ongoing = last_hit is not None and now - last_hit[0] < cfg.exfil_cooldown_s
        if cfg.exfil_new_destination_only and not ongoing and first_seen < buckets[0][0]:
            return None  # contacted before this upload began (within 24 h): familiar service
        self.flagged.touch(key, now, lambda: [now])[0] = now
        malicious = up >= cfg.exfil_malicious_bytes
        return Verdict(
            "malicious" if malicious else "suspicious",
            0.9 if malicious else 0.7,
            f"Large upload: {f.src} sent {fmt_bytes(up)} to {f.dst} in "
            f"{fmt_duration(self.window_s)} and received only {fmt_bytes(down)}",
            "rules",
            key=KIND_EXFIL,
            kind=KIND_EXFIL,
            group=(f.src, f.dst),
            cooldown_s=cfg.exfil_cooldown_s,
        )


# ------------------------------------------------------------------------- flood / DoS
class FloodDetector(_Detector):
    """A flood of new connections from one src to one service (dst, port, protocol).

    Per ``(agent, src, dst, dst_port, protocol)`` within ``flood_window_s`` (receive time):

    * **connection flood** - >= ``flood_min_connections`` flows (each flow is a new connection;
      nfstream re-exports a long-lived one only every ``active_timeout``, far below these
      rates): an HTTP/ApacheBench-style flood or a connection-exhaustion attack;
    * **SYN flood** - >= ``flood_min_half_open`` *half-open* TCP flows (no payload, <= 4
      packets: the handshake never completed), which a normal client produces only on the odd
      failed connect.

    Malicious at >= ``flood_malicious_connections``. Kind ``dos``.

    Benign traffic stays below because it either spreads over many services (browsing: many
    destinations, each a few connections) or reuses connections (a browser or CDN client
    fetching hundreds of objects over a handful of keep-alive connections - one flow each).
    DNS and the periodic local services (NTP, mDNS, SSDP, DHCP, NetBIOS, LLMNR) are not counted:
    their volume is the DNS-tunnel detector's business and they are one flow per query.
    Not covered: a request flood over a few keep-alive connections (indistinguishable from the
    CDN case by flow metadata) and a spoofed-source flood (one flow per fake source; Tier 2
    may still flag it as DDoS).

    Memory: per key, one ``[second, connections, empty]`` bucket per second (<= window + 1).
    """

    IGNORED_PORTS = PERIODIC_SERVICE_PORTS | {53}

    def __init__(self, cfg: BehaviourConfig) -> None:
        super().__init__(cfg, int(cfg.flood_window_s) + 2)
        self.window_s = cfg.flood_window_s

    def observe(self, f: _FlowView, now: float) -> Verdict | None:
        cfg = self.cfg
        if f.proto not in (6, 17) or f.dport in self.IGNORED_PORTS:
            return None
        if f.proto == 17 and f.sport in self.IGNORED_PORTS:
            return None
        try:
            addr = ipaddress.ip_address(f.dst)
        except ValueError:
            return None
        if addr.is_multicast or addr.is_unspecified or f.dst == "255.255.255.255":
            return None
        self._maybe_gc(now)
        buckets: deque = self.keys.touch(
            (f.agent, f.src, f.dst, f.dport, f.proto), now, lambda: deque(maxlen=self.max_events)
        )
        sec = math.floor(now)
        empty = 1 if f.half_open else 0
        if buckets and buckets[-1][0] == sec:
            buckets[-1][1] += 1
            buckets[-1][2] += empty
        else:
            buckets.append([sec, 1, empty])
        horizon = now - self.window_s
        while buckets and buckets[0][0] + 1 <= horizon:
            buckets.popleft()
        conns = sum(b[1] for b in buckets)
        half_open = sum(b[2] for b in buckets)
        syn_flood = half_open >= cfg.flood_min_half_open
        if conns < cfg.flood_min_connections and not syn_flood:
            return None
        malicious = conns >= cfg.flood_malicious_connections
        proto = "TCP" if f.proto == 6 else "UDP"
        window = fmt_duration(self.window_s)
        if syn_flood and half_open * 2 >= conns:
            reason = (
                f"SYN flood: {f.src} opened {half_open} half-open connections to "
                f"{f.dst}:{f.dport} in {window} (the handshake never completed)"
            )
        else:
            reason = (
                f"Connection flood: {f.src} opened {conns} {proto} connections to "
                f"{f.dst}:{f.dport} in {window}"
            )
        return Verdict(
            "malicious" if malicious else "suspicious",
            0.9 if malicious else 0.75,
            reason,
            "rules",
            key=KIND_DOS,
            kind=KIND_DOS,
            group=(f.src, f.dst, f.dport),
            cooldown_s=cfg.flood_cooldown_s,
        )


# ------------------------------------------------------------------------ service probe
class ServiceProbeDetector(_Detector):
    """A service/version scan of a few ports: below the vertical-scan threshold (> 20 ports).

    Per ``(agent, src, dst)`` over TCP within ``probe_window_s``, each destination port is
    classified from *all* its flows in the window:

    * **probe-only** - every flow tiny (<= ``probe_max_packets`` packets and
      <= ``probe_max_bytes`` payload each way): a banner grab, a version probe, a refused SYN;
    * **empty** - at least one half-open flow: no payload and <= 4 packets (a SYN that was
      refused, ignored or reset by the scanner itself - ``nmap -sS``/``-sV`` does this on every
      port it checks). A completed connection that carried no data (an FTP data channel for an
      empty listing) is not empty in this sense, so passive-FTP data ports never count.

    Fires (kind ``port_scan``, same alert group as the scan heuristics) when >= ``probe_min_ports``
    distinct ports are probe-only and >= ``probe_min_empty_ports`` of them had an empty flow.

    Why these numbers (not lowered blindly): normal clients talk to *services they use*, with
    real payload. A Windows PC using a NAS touches 445 + 139 (SMB, 139 often refused), 80/443
    and the admin UI 5000/5001 - but SMB, HTTPS and the UI carry real data, so at most ~3 ports
    are probe-only and one is empty. A browser, a media player or a printer uses 1-3 ports per
    host. Six probe-only ports *with* three empty connections in a minute means someone is
    knocking on doors, not using a service. Known look-alikes: a monitoring dashboard doing
    TCP-port checks (no payload) on >= 6 services of one host, or HTTP checks on >= 6 services
    while >= 3 are down - an allow rule on that monitor's address silences it.
    """

    def __init__(self, cfg: BehaviourConfig) -> None:
        super().__init__(cfg)
        self.window_s = cfg.probe_window_s

    def observe(self, f: _FlowView, now: float) -> Verdict | None:
        cfg = self.cfg
        if f.proto != 6:
            return None
        self._maybe_gc(now)
        ports: OrderedDict = self.keys.touch((f.agent, f.src, f.dst), now, OrderedDict)
        known = f.up is not None and f.down is not None
        biggest = max(f.up or 0, f.down or 0) if known else f.total_bytes
        tiny = f.packets <= cfg.probe_max_packets and biggest <= cfg.probe_max_bytes
        state = ports.get(f.dport)
        if state is None:
            state = ports[f.dport] = [now, True, False]
        state[0] = now
        state[1] = state[1] and tiny
        state[2] = state[2] or f.half_open
        ports.move_to_end(f.dport)
        horizon = now - self.window_s
        while ports:
            first = next(iter(ports.values()))
            if first[0] >= horizon and len(ports) <= self.max_events:
                break
            ports.popitem(last=False)
        probe = [p for p, st in ports.items() if st[1]]
        empty = sum(1 for p in probe if ports[p][2])
        if len(probe) < cfg.probe_min_ports or empty < cfg.probe_min_empty_ports:
            return None
        return Verdict(
            "suspicious",
            0.75,
            f"Service probe: {f.src} checked {len(probe)} ports on {f.dst} within "
            f"{fmt_duration(self.window_s)} with only tiny exchanges ({empty} refused or "
            f"empty connections)",
            "rules",
            key=KIND_PORT_SCAN,
            kind=KIND_PORT_SCAN,
            group=(f.src,),
            cooldown_s=cfg.probe_cooldown_s,
        )


# --------------------------------------------------------------------------- facade
_RANK = {"malicious": 2, "suspicious": 1}


class BehaviourDetectors:
    """All Tier 1b behaviour detectors; ``observe`` returns the strongest hit (or None)."""

    def __init__(self, config: BehaviourConfig | None = None, clock=time.time) -> None:
        self.config = config if config is not None else BehaviourConfig.from_settings()
        self.clock = clock
        self.brute = BruteForceDetector(self.config)
        self.beacon = BeaconDetector(self.config)
        self.dns = DnsTunnelDetector(self.config)
        self.exfil = ExfilDetector(self.config)
        self.flood = FloodDetector(self.config)
        self.probe = ServiceProbeDetector(self.config)

    @property
    def detectors(self) -> tuple[_Detector, ...]:
        return (self.brute, self.dns, self.exfil, self.beacon, self.flood, self.probe)

    def observe(
        self, agent_id: uuid.UUID | str, flow: dict[str, Any], now: float | None = None
    ) -> Verdict | None:
        f = _view(agent_id, flow)
        if f is None:
            return None
        t = self.clock() if now is None else now
        hits = [
            self.brute.observe(f, t),
            self.dns.observe(f, t),
            self.exfil.observe(f, t),
            self.beacon.observe(f, flow, t),
            self.flood.observe(f, t),
            self.probe.observe(f, t),
        ]
        best: Verdict | None = None
        for v in hits:
            if v is not None and (best is None or _RANK[v.verdict] > _RANK[best.verdict]):
                best = v
        return best
