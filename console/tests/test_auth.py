from tests.conftest import register_and_login


def test_register_login_me(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "Bob@Example.com", "password": "hunter2-is-not-enough"},
    )
    assert r.status_code == 201
    body = r.json()
    assert body["email"] == "bob@example.com"
    assert set(body) == {"id", "email", "created_at"}

    r = client.post(
        "/api/v1/auth/login", json={"email": "bob@example.com", "password": "hunter2-is-not-enough"}
    )
    assert r.status_code == 200
    assert r.json()["token_type"] == "bearer"
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

    r = client.get("/api/v1/auth/me", headers=headers)
    assert r.status_code == 200
    assert r.json()["id"] == body["id"]


def test_duplicate_register_409(client):
    register_and_login(client, "dup@example.com")
    r = client.post(
        "/api/v1/auth/register",
        json={"email": "DUP@example.com", "password": "Tr0ub4dor-cyber-2026"},
    )
    assert r.status_code == 409


def test_short_password_422_and_bad_login_401(client):
    r = client.post("/api/v1/auth/register", json={"email": "x@example.com", "password": "short"})
    assert r.status_code == 422
    register_and_login(client, "y@example.com")
    r = client.post("/api/v1/auth/login", json={"email": "y@example.com", "password": "wrongpass"})
    assert r.status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": "nobody@x.io", "password": "wrongpass"})
    assert r.status_code == 401


def test_me_requires_valid_token(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    r = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert r.status_code == 401


def test_registration_disabled_403(client, settings, monkeypatch):
    register_and_login(client, "first@example.com")  # the first account is always allowed
    monkeypatch.setattr(settings, "allow_registration", False)
    r = client.post(
        "/api/v1/auth/register", json={"email": "z@example.com", "password": "pw123456"}
    )
    assert r.status_code == 403
    assert r.json() == {"detail": "invite_required"}


def test_prod_rejects_default_secret(monkeypatch):
    import pytest

    from app.core.config import DEFAULT_SECRET_KEY, Settings

    with pytest.raises(ValueError):
        Settings(env="prod", secret_key=DEFAULT_SECRET_KEY)
    with pytest.raises(ValueError):
        Settings(env="prod", secret_key="short")
    assert Settings(env="prod", secret_key="a" * 64).env == "prod"
