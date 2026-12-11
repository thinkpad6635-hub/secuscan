"""Tests for scan types and the free/Pro heavy-scan subscription."""

from backend.app.extensions import db
from backend.app.models import User
from backend.app.subscriptions.service import (
    FREE_HEAVY_LIMIT,
    can_run_heavy,
    heavy_remaining,
)


def register(client, headers, username="alice", email=None):
    email = email or f"{username}@example.com"
    response = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": "Password1"},
        headers=headers,
    )
    assert response.status_code == 201, response.get_json()
    return response.get_json()["user"]


def start_scan(client, headers, url, scan_type="normal"):
    return client.post(
        "/api/scans",
        json={"target_url": url, "authorized": True, "scan_type": scan_type},
        headers=headers,
    )


# An unreachable local port fails fast in the background thread; these tests
# only care that the scan was accepted (202) and the quota accounting is right.
UNREACHABLE = "http://127.0.0.1:9/"


def test_free_plan_starts_with_five_heavy_scans(client, json_headers):
    register(client, json_headers)
    body = client.get("/api/subscriptions/me").get_json()
    sub = body["subscription"]
    assert sub["plan"] == "free"
    assert sub["is_pro"] is False
    assert sub["heavy_free_limit"] == FREE_HEAVY_LIMIT == 5
    assert sub["heavy_scans_used"] == 0
    assert sub["heavy_scans_remaining"] == 5
    assert sub["unlimited_heavy"] is False


def test_heavy_scan_consumes_one_free_scan(client, app, json_headers):
    user = register(client, json_headers)
    response = start_scan(client, json_headers, UNREACHABLE, scan_type="heavy")
    assert response.status_code == 202
    assert response.get_json()["scan_type"] == "heavy"

    db.session.expire_all()
    refreshed = db.session.get(User, user["user_id"])
    assert refreshed.heavy_scans_used == 1
    assert heavy_remaining(refreshed) == 4


def test_normal_scan_does_not_consume_heavy_quota(client, app, json_headers):
    user = register(client, json_headers)
    response = start_scan(client, json_headers, UNREACHABLE)
    assert response.status_code == 202

    db.session.expire_all()
    assert db.session.get(User, user["user_id"]).heavy_scans_used == 0


def test_exhausted_free_user_gets_402_but_normal_scan_still_works(
    client, app, json_headers
):
    user = register(client, json_headers)
    db.session.expire_all()
    account = db.session.get(User, user["user_id"])
    account.heavy_scans_used = FREE_HEAVY_LIMIT
    db.session.commit()
    assert can_run_heavy(account) is False

    heavy = start_scan(client, json_headers, UNREACHABLE, scan_type="heavy")
    assert heavy.status_code == 402
    body = heavy.get_json()
    assert body["upgrade_required"] is True
    assert body["subscription"]["heavy_scans_remaining"] == 0

    normal = start_scan(client, json_headers, UNREACHABLE, scan_type="normal")
    assert normal.status_code == 202


def test_demo_checkout_grants_unlimited_heavy(client, app, json_headers):
    user = register(client, json_headers)
    db.session.expire_all()
    account = db.session.get(User, user["user_id"])
    account.heavy_scans_used = 99
    db.session.commit()

    response = client.post(
        "/api/subscriptions/checkout", json={"plan": "pro"}, headers=json_headers
    )
    assert response.status_code == 200
    sub = response.get_json()["subscription"]
    assert sub["plan"] == "pro"
    assert sub["is_pro"] is True
    assert sub["unlimited_heavy"] is True
    assert sub["heavy_scans_remaining"] is None

    heavy = start_scan(client, json_headers, UNREACHABLE, scan_type="heavy")
    assert heavy.status_code == 202

    db.session.expire_all()
    refreshed = db.session.get(User, user["user_id"])
    assert refreshed.heavy_scans_used == 99  # Pro scans do not burn the free quota
    assert heavy_remaining(refreshed) is None


def test_cancel_returns_to_free_plan(client, app, json_headers):
    register(client, json_headers)
    client.post(
        "/api/subscriptions/checkout", json={"plan": "pro"}, headers=json_headers
    )
    response = client.post("/api/subscriptions/cancel", json={}, headers=json_headers)
    assert response.status_code == 200
    assert response.get_json()["subscription"]["plan"] == "free"


def test_invalid_scan_type_is_rejected(client, json_headers):
    register(client, json_headers)
    response = start_scan(client, json_headers, UNREACHABLE, scan_type="turbo")
    assert response.status_code == 400


def test_user_dict_exposes_plan_without_password_hash(client, json_headers):
    user = register(client, json_headers)
    me = client.get("/api/auth/me").get_json()["user"]
    assert me["plan"] == "free"
    assert me["heavy_scans_used"] == 0
    assert "password_hash" not in me
    assert user["user_id"] == me["user_id"]


def test_scan_detail_reports_its_type(client, json_headers):
    register(client, json_headers)
    scan_id = start_scan(client, json_headers, UNREACHABLE, scan_type="heavy").get_json()[
        "scan_id"
    ]
    body = client.get(f"/api/scans/{scan_id}").get_json()
    assert body["scan"]["scan_type"] == "heavy"


def test_admin_can_grant_and_revoke_pro(client, app, json_headers):
    from tests.test_admin import create_user, login

    admin = create_user("admin", "admin@example.com", role="admin")
    target = create_user("student", "user@example.com")
    login(client, json_headers, "admin@example.com")

    granted = client.patch(
        f"/api/admin/users/{target.user_id}",
        json={"plan": "pro"},
        headers=json_headers,
    )
    assert granted.status_code == 200
    assert granted.get_json()["user"]["plan"] == "pro"
    assert granted.get_json()["user"]["subscription_started_at"] is not None

    bad = client.patch(
        f"/api/admin/users/{target.user_id}",
        json={"plan": "enterprise"},
        headers=json_headers,
    )
    assert bad.status_code == 400
    assert admin.user_id != target.user_id
