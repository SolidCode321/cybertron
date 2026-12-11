"""CT-04 (docs/security/round-1.md): password policy for new accounts."""

import pytest

from app.core.passwords import MAX_LENGTH, MIN_LENGTH, common_passwords, password_problem

API = "/api/v1"


def _register(client, email, password):
    return client.post(f"{API}/auth/register", json={"email": email, "password": password})


@pytest.mark.parametrize(
    "password,code",
    [
        ("password", "password_too_short"),  # was accepted (8 chars) before the fix
        ("abcdefghi", "password_too_short"),  # 9 chars
        ("x" * (MAX_LENGTH + 1), "password_too_long"),
        ("password123", "password_too_common"),
        ("PASSWORD123", "password_too_common"),  # case-insensitive
        ("qwertyuiop", "password_too_common"),
        ("1234567890", "password_too_common"),
        ("jane.doe.home@example.com", "password_is_email"),
        ("Jane.Doe.Home", "password_is_email"),  # the local part
    ],
)
def test_weak_passwords_rejected(client, password, code):
    r = _register(client, "jane.doe.home@example.com", password)
    assert r.status_code == 422, r.text
    assert r.json() == {"detail": code}


def test_strong_password_accepted_at_bounds(client):
    assert _register(client, "a@example.com", "kx8-mauve-tide").status_code == 201
    assert _register(client, "b@example.com", "q" * 9 + "Z").status_code == 201  # exactly 10
    assert _register(client, "c@example.com", "Zq7" + "y" * (MAX_LENGTH - 3)).status_code == 201


def test_policy_unit():
    assert MIN_LENGTH == 10 and MAX_LENGTH == 256
    assert len(common_passwords()) >= 9_000  # the bundled list ships with the code
    assert password_problem("correct horse battery", "me@example.com") is None
    assert password_problem("  ME@example.com ", "me@example.com") == "password_is_email"


def test_closed_registration_checks_invite_before_policy(client, settings, monkeypatch):
    """A closed console still answers 403 first (no policy oracle without an invite)."""
    _register(client, "first@example.com", "first-account-pass")
    monkeypatch.setattr(settings, "allow_registration", False)
    r = _register(client, "second@example.com", "short")
    assert r.status_code == 403 and r.json() == {"detail": "invite_required"}
