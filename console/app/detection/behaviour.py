"""Tier 1b behaviour detectors: patterns over time that per-flow ML cannot see.

docs/CONTRACT.md, "Model-improvement loop - behaviour detectors (Tier 1b)". Four detectors
run next to the port-scan heuristics, inside the worker, on **every** flow of an agent
(including flows an allow rule marks as fine - those still never alert):

* :class:`BruteForceDetector`  -> ``brute_force``   many small connections to one login port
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
    bruteforce_max_packets: int = 30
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
class BruteForceDetector(_Detector):
    """>= N small TCP connections from one src to one dst on an auth port within the window.

    "Small" = at most ``bruteforce_max_packets`` packets: a failed login attempt, not a real
    working session (a normal interactive SSH/RDP session is far larger).
    """

    def __init__(self, cfg: BehaviourConfig) -> None:
        super().__init__(cfg, max(cfg.max_events, cfg.bruteforce_malicious_attempts + 1))
        self.window_s = cfg.bruteforce_window_s

    def observe(self, f: _FlowView, now: float) -> Verdict | None:
        cfg = self.cfg
        if f.proto != 6 or f.dport not in cfg.bruteforce_ports:
            return None
        if f.packets > cfg.bruteforce_max_packets:
            return None
        self._maybe_gc(now)
        events: deque = self.keys.touch(
            (f.agent, f.src, f.dst, f.dport), now, lambda: deque(maxlen=self.max_events)
        )
        events.append(now)
        horizon = now - self.window_s
        while events and events[0] < horizon:
            events.popleft()
        n = len(events)
        if n < cfg.bruteforce_min_attempts:
            return None
        malicious = n >= cfg.bruteforce_malicious_attempts
        service = AUTH_PORT_NAMES.get(f.dport)
        target = f"{f.dst}:{f.dport}" + (f" ({service})" if service else "")
        return Verdict(
            "malicious" if malicious else "suspicious",
            0.95 if malicious else 0.8,
            f"Password guessing: {n} login attempts from {f.src} to {target} "
            f"in {fmt_duration(self.window_s)}",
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

    @property
    def detectors(self) -> tuple[_Detector, ...]:
        return (self.brute, self.dns, self.exfil, self.beacon)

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
        ]
        best: Verdict | None = None
        for v in hits:
            if v is not None and (best is None or _RANK[v.verdict] > _RANK[best.verdict]):
                best = v
        return best
