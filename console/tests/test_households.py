"""Phase 2 households: membership, roles, tenant isolation (docs/CONTRACT.md "Households")."""

import pytest
from sqlalchemy import select

from app.models import Agent, Alert, Flow, User
from tests.conftest import (
    TEST_PASSWORD,
    enroll_agent,
    mailed_secret,
    register_and_login,
    set_plan,
)
from tests.test_security import _alert, _flow

API = "/api/v1"


def invite(client, headers, email, role="viewer"):
    return client.post(
        f"{API}/household/invites", json={"email": email, "role": role}, headers=headers
    )


def join(client, headers, code):
    return client.post(f"{API}/household/join", json={"code": code}, headers=headers)


@pytest.fixture
def home(client, db, outbox):
    """alice owns a 'home' household with one device, one flow and one alert; bob is a
    viewer; carol has her own household."""
    alice = register_and_login(client, "alice@example.com")
    set_plan(db, "alice@example.com", "home")
    agent_id = enroll_agent(client, alice)["agent_id"]
    owner = db.scalar(select(User).where(User.email == "alice@example.com"))
    agent = db.scalar(select(Agent).where(Agent.user_id == owner.id))
    flow = _flow(owner.id, agent.id)
    db.add(flow)
    db.flush()
    alert = _alert(owner.id, agent.id, flow.id)
    db.add(alert)
    db.commit()

    assert invite(client, alice, "bob@example.com").status_code == 201
    code = mailed_secret(outbox, "bob@example.com", "code")
    assert code.startswith("cth_")
    bob = register_and_login(client, "bob@example.com")
    r = join(client, bob, code)
    assert r.status_code == 200, r.text
    assert r.json()["your_role"] == "viewer"
    carol = register_and_login(client, "carol@example.com")
    return {
        "alice": alice,
        "bob": bob,
        "carol": carol,
        "owner_id": str(owner.id),
        "agent_id": agent_id,
        "alert_id": str(alert.id),
        "code": code,
    }


def test_member_sees_owner_data(client, home):
    bob = home["bob"]
    assert [a["id"] for a in client.get(f"{API}/agents", headers=bob).json()] == [home["agent_id"]]
    assert [a["id"] for a in client.get(f"{API}/alerts", headers=bob).json()] == [home["alert_id"]]
    assert len(client.get(f"{API}/flows", headers=bob).json()) == 1
    assert client.get(f"{API}/stats", headers=bob).json()["alerts_open"] == 1
    me = client.get(f"{API}/auth/me", headers=bob).json()
    assert me["role"] == "viewer" and me["household_owner_id"] == home["owner_id"]
    assert me["plan"] == "home"
    hh = client.get(f"{API}/household", headers=bob).json()
    assert hh["owner"]["email"] == "alice@example.com"
    assert [m["email"] for m in hh["members"]] == ["bob@example.com"]


def test_viewer_is_read_only(client, home):
    bob, aid, alert = home["bob"], home["agent_id"], home["alert_id"]
    attempts = [
        client.post(f"{API}/agents/enrollment-tokens", json={}, headers=bob),
        client.patch(f"{API}/agents/{aid}", json={"name": "x"}, headers=bob),
        client.delete(f"{API}/agents/{aid}", headers=bob),
        client.patch(f"{API}/alerts/{alert}", json={"status": "resolved"}, headers=bob),
        client.post(
            f"{API}/alerts/{alert}/promote", json={"action": "deny", "field": "dst_ip"}, headers=bob
        ),
        client.post(
            f"{API}/rules",
            json={"action": "deny", "field": "dst_ip", "value": "1.2.3.4"},
            headers=bob,
        ),
        client.post(f"{API}/auth/invites", headers=bob),
        invite(client, bob, "x@example.com"),
        client.get(f"{API}/audit", headers=bob),
    ]
    for r in attempts:
        assert r.status_code == 403 and r.json() == {"detail": "read_only"}, r.request.url


def test_other_household_gets_404(client, home):
    carol, aid, alert = home["carol"], home["agent_id"], home["alert_id"]
    assert client.get(f"{API}/agents", headers=carol).json() == []
    assert client.get(f"{API}/alerts", headers=carol).json() == []
    assert client.get(f"{API}/flows", headers=carol).json() == []
    assert client.patch(f"{API}/agents/{aid}", json={"name": "x"}, headers=carol).status_code == 404
    assert client.delete(f"{API}/agents/{aid}", headers=carol).status_code == 404
    r = client.patch(f"{API}/alerts/{alert}", json={"status": "resolved"}, headers=carol)
    assert r.status_code == 404
    owner = home["owner_id"]
    assert client.delete(f"{API}/household/members/{owner}", headers=carol).status_code == 404


def test_admin_member_writes_into_owner_household(client, db, home, outbox):
    alice = home["alice"]
    assert invite(client, alice, "dave@example.com", "admin").status_code == 201
    code = mailed_secret(outbox, "dave@example.com", "code")
    # sign up + join in one step
    r = client.post(
        f"{API}/auth/register",
        json={"email": "dave@example.com", "password": TEST_PASSWORD, "invite_code": code},
    )
    assert r.status_code == 201, r.text
    tok = client.post(
        f"{API}/auth/login", json={"email": "dave@example.com", "password": TEST_PASSWORD}
    ).json()["access_token"]
    dave = {"Authorization": f"Bearer {tok}"}
    r = client.post(
        f"{API}/rules", json={"action": "deny", "field": "dst_ip", "value": "1.2.3.4"}, headers=dave
    )
    assert r.status_code == 201
    rules = client.get(f"{API}/rules", headers=alice).json()
    assert any(x["value"] == "1.2.3.4" and not x["global"] for x in rules)
    # admin may remove a viewer, not change roles (owner only)
    bob_id = client.get(f"{API}/auth/me", headers=home["bob"]).json()["id"]
    r = client.patch(f"{API}/household/members/{bob_id}", json={"role": "admin"}, headers=dave)
    assert r.status_code == 403
    assert client.delete(f"{API}/household/members/{bob_id}", headers=dave).status_code == 204
    assert client.get(f"{API}/agents", headers=home["bob"]).json() == []  # back home
    # owner promotes/demotes; an admin cannot remove another admin
    dave_id = client.get(f"{API}/auth/me", headers=dave).json()["id"]
    r = client.patch(f"{API}/household/members/{dave_id}", json={"role": "viewer"}, headers=alice)
    assert r.status_code == 200 and r.json()["role"] == "viewer"
    r = client.post(
        f"{API}/rules", json={"action": "deny", "field": "dst_ip", "value": "5.6.7.8"}, headers=dave
    )
    assert r.status_code == 403


def test_admin_cannot_remove_admin(client, db, home, outbox):
    alice, bob = home["alice"], home["bob"]
    bob_id = client.get(f"{API}/auth/me", headers=bob).json()["id"]
    client.patch(f"{API}/household/members/{bob_id}", json={"role": "admin"}, headers=alice)
    assert invite(client, alice, "erin@example.com", "admin").status_code == 201
    erin = register_and_login(client, "erin@example.com")
    assert join(client, erin, mailed_secret(outbox, "erin@example.com", "code")).status_code == 200
    r = client.delete(f"{API}/household/members/{bob_id}", headers=erin)
    assert r.status_code == 403 and r.json()["detail"] == "owner_only"
    assert client.delete(f"{API}/household/members/{bob_id}", headers=alice).status_code == 204


def test_leave_and_join_rules(client, home):
    bob, alice, code = home["bob"], home["alice"], home["code"]
    # single use, already a member, own household
    assert join(client, home["carol"], code).status_code == 400
    assert invite(client, alice, "z@example.com").status_code == 201
    assert join(client, bob, "cth_whatever").status_code == 409  # already_member first
    assert join(client, alice, "cth_whatever").status_code == 409  # owner with members
    bob_id = client.get(f"{API}/auth/me", headers=bob).json()["id"]
    assert client.delete(f"{API}/household/members/{bob_id}", headers=bob).status_code == 204
    me = client.get(f"{API}/auth/me", headers=bob).json()
    assert me["role"] == "owner" and me["household_owner_id"] == bob_id
    assert join(client, bob, "cth_wrong").status_code == 400


def test_member_limit_and_invites(client, db, home):
    alice = home["alice"]
    # home plan: 2 extra members; bob + one pending invite fill it
    assert invite(client, alice, "p@example.com").status_code == 201
    r = invite(client, alice, "q@example.com")
    assert r.status_code == 402 and r.json() == {"detail": "plan_member_limit"}
    pending = client.get(f"{API}/household/invites", headers=alice).json()
    assert [p["email"] for p in pending] == ["p@example.com"]
    assert client.get(f"{API}/auth/invites", headers=alice).json() == []  # registration invites
    r = client.delete(f"{API}/household/invites/{pending[0]['id']}", headers=home["carol"])
    assert r.status_code == 404
    assert (
        client.delete(f"{API}/household/invites/{pending[0]['id']}", headers=alice).status_code
        == 204
    )
    assert invite(client, alice, "q@example.com").status_code == 201
    # free plan: no extra members
    r = invite(client, home["carol"], "r@example.com")
    assert r.status_code == 402


def test_owner_deletion_returns_members_home(client, db, home):
    r = client.request(
        "DELETE", f"{API}/auth/me", json={"password": TEST_PASSWORD}, headers=home["alice"]
    )
    assert r.status_code == 204
    me = client.get(f"{API}/auth/me", headers=home["bob"]).json()
    assert me["role"] == "owner"
    assert client.get(f"{API}/agents", headers=home["bob"]).json() == []
    assert db.scalar(select(Flow)) is None and db.scalar(select(Alert)) is None


def test_invite_dies_when_inviter_joins_elsewhere(client, db, home, outbox):
    # carol invites dave, then carol joins alice's household: dave's code must not nest him
    # under someone who is now a member elsewhere.
    set_plan(db, "carol@example.com", "home")
    assert invite(client, home["carol"], "dave@example.com").status_code == 201
    dave_code = mailed_secret(outbox, "dave@example.com", "code")
    assert invite(client, home["alice"], "carol@example.com").status_code == 201
    assert (
        join(client, home["carol"], mailed_secret(outbox, "carol@example.com", "code")).status_code
        == 200
    )
    dave = register_and_login(client, "dave@example.com")
    assert join(client, dave, dave_code).status_code == 400
