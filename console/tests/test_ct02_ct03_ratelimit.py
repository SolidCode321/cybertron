"""CT-02 (no targeted account lockout) and CT-03 (X-Forwarded-For trust) —
docs/security/round-1.md."""

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.core import ratelimit
from app.main import app

API = "/api/v1"
PASSWORD = "correct-horse-battery-9"


def _register(client, email):
    r = client.post(f"{API}/auth/register", json={"email": email, "password": PASSWORD})
    assert r.status_code == 201, r.text


def _login(client, email, password=PASSWORD, ip=None):
    headers = {"X-Forwarded-For": ip} if ip else {}
    return client.post(
        f"{API}/auth/login", json={"email": email, "password": password}, headers=headers
    )


# ------------------------------------------------------------------ CT-02
class TestLockout:
    def test_attacker_failures_do_not_lock_owner_out(self, client, monkeypatch):
        monkeypatch.setattr(ratelimit, "now", lambda: 7_000_000.0)
        _register(client, "victim@example.com")
        attacker = "203.0.113.66"
        for _ in range(5):
            assert _login(client, "victim@example.com", "guess-guess", attacker).status_code == 401
        # the attacker's address is throttled for this account ...
        assert _login(client, "victim@example.com", "guess-guess", attacker).status_code == 429
        # ... but the owner, from their own address, logs in fine
        assert _login(client, "victim@example.com", ip="198.51.100.20").status_code == 200

    def test_per_email_global_ceiling_stops_distributed_guessing(
        self, client, settings, monkeypatch
    ):
        monkeypatch.setattr(ratelimit, "now", lambda: 8_000_000.0)
        monkeypatch.setattr(settings, "rate_limit_login_per_minute", 10_000)
        _register(client, "target@example.com")
        ceiling = settings.rate_limit_login_failures_per_email
        assert ceiling == 50
        for i in range(ceiling):
            ip = f"10.9.{i // 4}.{i % 4 + 1}"  # 4 attempts per address: under the pair limit
            assert _login(client, "target@example.com", "guess-guess", ip).status_code == 401
        r = _login(client, "target@example.com", "guess-guess", "10.99.0.1")
        assert r.status_code == 429 and "Retry-After" in r.headers


# ------------------------------------------------------------------ CT-03
def _request(peer: str | None, xff: str | None = None) -> Request:
    headers = [(b"x-forwarded-for", xff.encode())] if xff is not None else []
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": headers,
        "client": (peer, 1234) if peer else None,
    }
    return Request(scope)


class TestClientIp:
    def test_untrusted_peer_header_ignored(self):
        # a client talking to the API directly cannot choose its identity
        assert ratelimit.client_ip(_request("203.0.113.7", "1.2.3.4")) == "203.0.113.7"

    def test_trusted_proxy_rightmost_untrusted_hop(self):
        # Caddy (compose network) appends the real peer; the client-supplied left part is ignored
        req = _request("172.18.0.5", "6.6.6.6, 198.51.100.4")
        assert ratelimit.client_ip(req) == "198.51.100.4"

    def test_trusted_hops_are_skipped(self):
        req = _request("127.0.0.1", "6.6.6.6, 198.51.100.4, 172.18.0.9")
        assert ratelimit.client_ip(req) == "198.51.100.4"

    def test_no_header_or_garbage(self):
        assert ratelimit.client_ip(_request("172.18.0.5")) == "172.18.0.5"
        assert ratelimit.client_ip(_request("172.18.0.5", "not-an-ip")) == "172.18.0.5"
        assert ratelimit.client_ip(_request("172.18.0.5", "1.1.1.1, junk")) == "172.18.0.5"
        assert ratelimit.client_ip(_request(None, "1.2.3.4")) == "unknown"

    def test_ipv6_and_mapped(self):
        assert ratelimit.client_ip(_request("::1", "2001:db8::1")) == "2001:db8::1"
        assert ratelimit.client_ip(_request("::ffff:172.18.0.5", "198.51.100.4")) == "198.51.100.4"

    def test_trusted_proxies_configurable(self, settings, monkeypatch):
        monkeypatch.setattr(settings, "trusted_proxies", "10.0.0.0/8")
        assert ratelimit.client_ip(_request("172.18.0.5", "198.51.100.4")) == "172.18.0.5"
        assert ratelimit.client_ip(_request("10.1.2.3", "198.51.100.4")) == "198.51.100.4"

    @pytest.mark.parametrize("peer", ["203.0.113.50"])
    def test_spoofed_xff_from_untrusted_peer_cannot_bypass_login_limit(
        self, session_factory, redis_client, monkeypatch, peer
    ):
        """End to end: rotating X-Forwarded-For from a direct (untrusted) peer is useless."""
        from app.core.db import get_db
        from app.ingest.stream import get_redis

        def _get_db():
            with session_factory() as s:
                yield s

        monkeypatch.setattr(ratelimit, "now", lambda: 9_000_000.0)
        app.dependency_overrides[get_db] = _get_db
        app.dependency_overrides[get_redis] = lambda: redis_client
        try:
            with TestClient(app, client=(peer, 40000)) as direct:
                for i in range(10):
                    r = _login(direct, f"nobody{i}@example.com", "x", ip=f"198.51.100.{i}")
                    assert r.status_code == 401
                r = _login(direct, "nobody99@example.com", "x", ip="198.51.100.200")
                assert r.status_code == 429
        finally:
            app.dependency_overrides.clear()
