"""SSRF-safe webhook delivery (docs/CONTRACT.md "Notifications").

A webhook URL must be ``https://`` and its host must resolve **only** to public addresses, both
when it is saved and when it is sent. The send connects to the address that was vetted (pinned)
while TLS still verifies the certificate for the hostname (SNI) and ``Host`` stays the hostname,
so DNS rebinding cannot swap the address between check and connect. 5 s timeout, no redirects
(``http.client`` never follows them).
"""

import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import socket
import ssl
import threading
from urllib.parse import urlsplit

TIMEOUT_S = 5.0
MAX_URL = 2048
SIGNATURE_HEADER = "X-CyberTron-Signature"
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class UnsafeURL(ValueError):
    """The URL is not an https URL on a public host."""


def resolve(host: str, port: int) -> list[str]:
    """All addresses ``host`` resolves to (tests monkeypatch this)."""
    return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def _public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    elif ip in NAT64:  # 64:ff9b::a.b.c.d reaches a.b.c.d through a NAT64 gateway
        ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    # is_global excludes private, loopback, link-local (incl. 169.254.169.254 metadata),
    # reserved, unspecified, shared (100.64/10) and fd00:ec2::254 (ULA); multicast is not global.
    return ip.is_global and not ip.is_multicast


def check_url(url: str) -> tuple[str, int, str, str]:
    """Validate ``url`` → (host, port, path, vetted_ip). Raises ``UnsafeURL``."""
    if not isinstance(url, str) or len(url) > MAX_URL:
        raise UnsafeURL("too long")
    try:
        parts = urlsplit(url.strip())
        port = parts.port or 443
    except ValueError as exc:
        raise UnsafeURL("malformed") from exc
    host = parts.hostname
    if parts.scheme != "https" or not host or parts.username or parts.password:
        raise UnsafeURL("https only")
    try:
        addrs = resolve(host, port)
    except (OSError, UnicodeError) as exc:
        raise UnsafeURL("does not resolve") from exc
    if not addrs or not all(_public(a) for a in addrs):
        raise UnsafeURL("not a public address")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return host, port, path, addrs[0]


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a fixed IP; certificate and SNI are checked against the hostname."""

    def __init__(self, host: str, port: int, ip: str) -> None:
        super().__init__(host, port, timeout=TIMEOUT_S, context=ssl.create_default_context())
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _kill(conn: http.client.HTTPConnection) -> None:
    if conn.sock is not None:
        with contextlib.suppress(OSError):
            conn.sock.shutdown(socket.SHUT_RDWR)


def post(url: str, secret: str, payload: dict) -> tuple[bool, str]:
    """POST the signed JSON ``payload``. Never raises: → (ok, status) where status is the
    HTTP status code as text, or ``refused`` / ``error``."""
    try:
        host, port, path, ip = check_url(url)
    except UnsafeURL:
        return False, "refused"
    body = json.dumps(payload, separators=(",", ":")).encode()
    conn = _PinnedHTTPS(host, port, ip)
    # TIMEOUT_S bounds each socket read only; a server trickling bytes could hold us for hours.
    deadline = threading.Timer(2 * TIMEOUT_S, _kill, (conn,))
    deadline.start()
    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "CyberTron-Webhook",
                SIGNATURE_HEADER: sign(secret, body),
            },
        )
        status = conn.getresponse().status
        return 200 <= status < 300, str(status)
    except (OSError, http.client.HTTPException):
        return False, "error"
    finally:
        deadline.cancel()
        conn.close()
