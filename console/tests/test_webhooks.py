"""SSRF-safe webhook sender (app.core.webhooks)."""

import hashlib
import hmac
import json

import pytest

from app.core import webhooks


def _dns(monkeypatch, *addrs):
    monkeypatch.setattr(webhooks, "resolve", lambda host, port: list(addrs))


@pytest.mark.parametrize(
    "addr",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fd00:ec2::254",
        "fe80::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",  # NAT64 of 10.0.0.1
    ],
)
def test_refuses_non_public_addresses(monkeypatch, addr):
    _dns(monkeypatch, addr)
    with pytest.raises(webhooks.UnsafeURL):
        webhooks.check_url("https://hook.example.com/x")


def test_refuses_if_any_address_is_private(monkeypatch):
    _dns(monkeypatch, "93.184.216.34", "127.0.0.1")
    with pytest.raises(webhooks.UnsafeURL):
        webhooks.check_url("https://hook.example.com/x")


@pytest.mark.parametrize(
    "url",
    [
        "http://hook.example.com/",
        "https://",
        "https://u:p@hook.example.com/",
        "https://hook.example.com:99999/",
        "https://" + "a" * 2050 + ".com/",
    ],
)
def test_refuses_bad_urls(monkeypatch, url):
    _dns(monkeypatch, "93.184.216.34")
    with pytest.raises(webhooks.UnsafeURL):
        webhooks.check_url(url)


def test_real_resolver_refuses_literal_private_ip():
    with pytest.raises(webhooks.UnsafeURL):
        webhooks.check_url("https://127.0.0.1/")
    with pytest.raises(webhooks.UnsafeURL):
        webhooks.check_url("https://[::1]/")


def test_accepts_public(monkeypatch):
    _dns(monkeypatch, "93.184.216.34", "2606:2800:220:1::1")
    assert webhooks.check_url("https://hook.example.com:8443/p?a=1") == (
        "hook.example.com",
        8443,
        "/p?a=1",
        "93.184.216.34",
    )


def test_post_refused_url_never_connects(monkeypatch):
    _dns(monkeypatch, "10.0.0.1")
    monkeypatch.setattr(
        webhooks.socket, "create_connection", lambda *a, **k: pytest.fail("connected")
    )
    assert webhooks.post("https://hook.example.com/", "s", {}) == (False, "refused")


def test_post_connects_to_the_vetted_ip(monkeypatch):
    """The connection goes to the address that was checked, not a fresh DNS answer."""
    _dns(monkeypatch, "93.184.216.34")
    seen = []

    def fake_connect(addr, timeout):
        seen.append((addr, timeout))
        raise OSError("no network in tests")

    monkeypatch.setattr(webhooks.socket, "create_connection", fake_connect)
    assert webhooks.post("https://hook.example.com/", "s", {"a": 1}) == (False, "error")
    assert seen == [(("93.184.216.34", 443), webhooks.TIMEOUT_S)]


def test_post_signs_body(monkeypatch):
    _dns(monkeypatch, "93.184.216.34")
    sent = {}

    class FakeConn:
        def __init__(self, host, port, ip):
            sent.update(host=host, port=port, ip=ip)

        def request(self, method, path, body, headers):
            sent.update(method=method, path=path, body=body, headers=headers)

        def getresponse(self):
            return type("R", (), {"status": 202})()

        def close(self):
            pass

    monkeypatch.setattr(webhooks, "_PinnedHTTPS", FakeConn)
    payload = {"event": "alert.created", "alert": {"id": "x"}, "url": "u"}
    assert webhooks.post("https://hook.example.com/in?k=v", "whsec_abc", payload) == (True, "202")
    assert (sent["host"], sent["ip"], sent["path"]) == (
        "hook.example.com",
        "93.184.216.34",
        "/in?k=v",
    )
    assert json.loads(sent["body"]) == payload
    expected = hmac.new(b"whsec_abc", sent["body"], hashlib.sha256).hexdigest()
    assert sent["headers"]["X-CyberTron-Signature"] == f"sha256={expected}"
