"""Tests for the admin API and its access rules."""

from backend.app.extensions import db
from backend.app.models import Finding, Scan, User, utcnow

ADMIN_EMAIL = "admin@example.com"
USER_EMAIL = "user@example.com"


def create_user(username, email, role="user", password="Password1"):
    user = User(username=username, email=email, role=role, is_active=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user


def login(client, headers, email, password="Password1"):
    return client.post(
        "/api/auth/login", json={"email": email, "password": password}, headers=headers
    )


def seed_dataset():
    admin = create_user("admin", ADMIN_EMAIL, role="admin")
    user = create_user("student", USER_EMAIL)
    for index, severity in enumerate(["critical", "high", "medium", "low"]):
        scan = Scan(
            user_id=user.user_id,
            target_url=f"http://127.0.0.1:5000/?n={index}",
            status="completed",
            started_at=utcnow(),
            completed_at=utcnow(),
        )
        scan.findings.append(
            Finding(
                vuln_type="SQL Injection",
                severity=severity,
                location="http://127.0.0.1:5000/",
                description="sample",
            )
        )
        db.session.add(scan)
    db.session.commit()
    return admin, user


ADMIN_GET_ROUTES = ["/api/admin/stats", "/api/admin/users", "/api/admin/scans"]


def test_anonymous_gets_401(client):
    for route in ADMIN_GET_ROUTES:
        assert client.get(route).status_code == 401


def test_normal_user_gets_403(client, app, json_headers):
    seed_dataset()
    login(client, json_headers, USER_EMAIL)
    for route in ADMIN_GET_ROUTES:
        assert client.get(route).status_code == 403
    response = client.patch(
        "/api/admin/users/1", json={"role": "admin"}, headers=json_headers
    )
    assert response.status_code == 403


def test_stats_numbers_are_correct(client, app, json_headers):
    seed_dataset()
    login(client, json_headers, ADMIN_EMAIL)
    body = client.get("/api/admin/stats").get_json()
    assert body["total_users"] == 2
    assert body["total_scans"] == 4
    assert body["scans_by_severity"] == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 1,
    }
    assert body["findings_by_severity"]["critical"] == 1
    assert body["scans_last_7_days"] == 4


def test_users_list_shape_and_no_hash(client, app, json_headers):
    seed_dataset()
    login(client, json_headers, ADMIN_EMAIL)
    body = client.get("/api/admin/users?page=1&per_page=1").get_json()
    assert set(body) == {"items", "page", "per_page", "total"}
    assert body["total"] == 2
    assert len(body["items"]) == 1
    assert "password_hash" not in body["items"][0]
    assert "scan_count" in body["items"][0]


def test_scans_list_includes_username_and_filter(client, app, json_headers):
    admin, user = seed_dataset()
    login(client, json_headers, ADMIN_EMAIL)
    body = client.get("/api/admin/scans").get_json()
    assert body["total"] == 4
    assert body["items"][0]["username"] == "student"

    filtered = client.get(f"/api/admin/scans?user_id={admin.user_id}").get_json()
    assert filtered["total"] == 0


def test_admin_cannot_demote_or_deactivate_self(client, app, json_headers):
    seed_dataset()
    admin = User.query.filter_by(email=ADMIN_EMAIL).first()
    login(client, json_headers, ADMIN_EMAIL)

    demote = client.patch(
        f"/api/admin/users/{admin.user_id}",
        json={"role": "user"},
        headers=json_headers,
    )
    assert demote.status_code == 400

    deactivate = client.patch(
        f"/api/admin/users/{admin.user_id}",
        json={"is_active": False},
        headers=json_headers,
    )
    assert deactivate.status_code == 400


def test_deactivated_user_cannot_log_in(client, app, json_headers):
    seed_dataset()
    user = User.query.filter_by(email=USER_EMAIL).first()
    login(client, json_headers, ADMIN_EMAIL)
    response = client.patch(
        f"/api/admin/users/{user.user_id}",
        json={"is_active": False},
        headers=json_headers,
    )
    assert response.status_code == 200
    assert response.get_json()["user"]["is_active"] is False

    client.post("/api/auth/logout", json={}, headers=json_headers)
    blocked = login(client, json_headers, USER_EMAIL)
    assert blocked.status_code == 401


def test_invalid_role_rejected(client, app, json_headers):
    seed_dataset()
    user = User.query.filter_by(email=USER_EMAIL).first()
    login(client, json_headers, ADMIN_EMAIL)
    response = client.patch(
        f"/api/admin/users/{user.user_id}",
        json={"role": "superuser"},
        headers=json_headers,
    )
    assert response.status_code == 400
