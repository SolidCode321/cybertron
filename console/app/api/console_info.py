"""``GET /console-info``: the console's own public URL + IPs (docs/CONTRACT.md, Phase 1c-a).

The dashboard uses ``public_ips`` to recognise flows to the CyberTron server itself and to
warn before the user flags it.
"""

import ipaddress
import socket
import threading
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.models import User
from app.schemas import ConsoleInfoOut

router = APIRouter(tags=["console"])

CACHE_TTL_S = 300.0

_lock = threading.Lock()
_cache: dict[str, tuple[float, list[str]]] = {}


def _host_of(public_url: str) -> str | None:
    url = public_url.strip()
    if "://" not in url:
        url = "//" + url
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def resolve_host(host: str) -> list[str]:
    """Resolve ``host`` to unique IPs, IPv4 first. IP literals are returned as-is."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    seen: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip = str(sockaddr[0]).split("%", 1)[0]  # strip IPv6 zone id
        if ip not in seen:
            seen.append(ip)
    return sorted(seen, key=lambda ip: 0 if ipaddress.ip_address(ip).version == 4 else 1)


def public_ips(public_url: str, now: float | None = None) -> list[str]:
    """IPs of PUBLIC_URL's host, cached ``CACHE_TTL_S``; ``[]`` on any resolution failure."""
    host = _host_of(public_url)
    if not host:
        return []
    now = time.monotonic() if now is None else now
    with _lock:
        cached = _cache.get(host)
        if cached is not None and now - cached[0] < CACHE_TTL_S:
            return list(cached[1])
    try:
        ips = resolve_host(host)
    except (OSError, UnicodeError, ValueError):
        ips = []
    with _lock:
        _cache[host] = (now, ips)
    return list(ips)


def clear_cache() -> None:
    with _lock:
        _cache.clear()


@router.get("/console-info", response_model=ConsoleInfoOut)
def console_info(_user: User = Depends(get_current_user)) -> ConsoleInfoOut:
    settings = get_settings()
    return ConsoleInfoOut(
        public_url=settings.public_base, public_ips=public_ips(settings.public_url)
    )
