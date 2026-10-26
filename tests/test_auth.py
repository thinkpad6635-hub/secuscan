"""Tests for registration, login, session handling and security rules."""

from backend.app.extensions import db
from backend.app.models import User
from backend.app.security import admin_required

VALID = {
    "username": "alice",
    "email": "alice@example.com",
    "password": "Password1",
}


def register(client, headers, **overrides):
    payload = {**VALID, **overrides}
    return client.post("/api/auth/register", json=payload, headers=headers)


def test_register_ok(client, json_headers):
    response = register(client, json_headers)
    assert response.status_code == 201
    body = response.get_json()
    assert body["user"]["email"] == "alice@example.com"
    assert "password_hash" not in body["user"]


def test_weak_password_rejected(client, json_headers):
    response = register(client, json_headers, password="short")
    assert response.status_code == 400
    assert "at least 8" in response.get_json()["error"]


def test_password_without_digit_rejected(client, json_headers):
    response = register(client, json_headers, password="onlyletters")
    assert response.status_code == 400


def test_overlong_password_rejected(client, json_headers):
    response = register(client, json_headers, password="A1" + "x" * 127)
    assert response.status_code == 400
    assert "128" in response.get_json()["error"]


def test_duplicate_email_returns_409(client, json_headers):
    register(client, json_headers)
    response = register(client, json_headers, username="alice2")
    assert response.status_code == 409


def test_wrong_password_returns_generic_401(client, json_headers):
    register(client, json_headers)
    client.post("/api/auth/logout", json={}, headers=json_headers)
    response = client.post(
        "/api/auth/login",
        json={"email": VALID["email"], "password": "WrongPass1"},
        headers=json_headers,
    )
    assert response.status_code == 401
    assert response.get_json()["error"] == "Incorrect email or password."


def test_correct_login_sets_session(client, json_headers):
    register(client, json_headers)
    client.post("/api/auth/logout", json={}, headers=json_headers)
    response = client.post(
        "/api/auth/login",
        json={"email": VALID["email"], "password": VALID["password"]},
        headers=json_headers,
    )
    assert response.status_code == 200
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.get_json()["user"]["username"] == "alice"


def test_me_is_401_when_anonymous(client):
    response = client.get("/api/auth/me")
    assert response.status_code == 401


def test_logout_works(client, json_headers):
    register(client, json_headers)
    response = client.post("/api/auth/logout", json={}, headers=json_headers)
    assert response.status_code == 204
    assert client.get("/api/auth/me").status_code == 401


def test_change_password_flow(client, json_headers):
    register(client, json_headers)
    response = client.patch(
        "/api/auth/me",
        json={"current_password": VALID["password"], "new_password": "NewPass123"},
        headers=json_headers,
    )
    assert response.status_code == 200
    client.post("/api/auth/logout", json={}, headers=json_headers)
    login = client.post(
        "/api/auth/login",
        json={"email": VALID["email"], "password": "NewPass123"},
        headers=json_headers,
    )
    assert login.status_code == 200


def test_change_password_requires_current_password(client, json_headers):
    register(client, json_headers)
    response = client.patch(
        "/api/auth/me",
        json={"current_password": "wrong-one", "new_password": "NewPass123"},
        headers=json_headers,
    )
    assert response.status_code == 400


def test_missing_csrf_header_rejected(client):
    response = client.post("/api/auth/login", json={"email": "a@b.com", "password": "x"})
    assert response.status_code == 403


def test_non_json_body_rejected(client, json_headers):
    response = client.post(
        "/api/auth/login", data="email=a", headers=json_headers,
        content_type="text/plain",
    )
    assert response.status_code == 400


def test_login_throttle_blocks_sixth_attempt(client, json_headers):
    register(client, json_headers)
    client.post("/api/auth/logout", json={}, headers=json_headers)
    payload = {"email": VALID["email"], "password": "WrongPass1"}
    for _ in range(5):
        response = client.post("/api/auth/login", json=payload, headers=json_headers)
        assert response.status_code == 401
    blocked = client.post("/api/auth/login", json=payload, headers=json_headers)
    assert blocked.status_code == 429


def test_password_is_hashed(client, json_headers):
    register(client, json_headers)
    user = User.query.filter_by(email=VALID["email"]).first()
    assert user.password_hash != VALID["password"]
    assert user.check_password(VALID["password"])


def test_inactive_user_cannot_log_in(client, json_headers):
    register(client, json_headers)
    user = User.query.filter_by(email=VALID["email"]).first()
    user.is_active = False
    db.session.commit()
    client.post("/api/auth/logout", json={}, headers=json_headers)
    response = client.post(
        "/api/auth/login",
        json={"email": VALID["email"], "password": VALID["password"]},
        headers=json_headers,
    )
    assert response.status_code == 401


def test_admin_decorator_blocks_normal_user(app, client, json_headers):
    def admin_only_view():
        return {"ok": True}

    app.add_url_rule(
        "/api/_admin_test", "admin_test", admin_required(admin_only_view)
    )
    register(client, json_headers)
    response = client.get("/api/_admin_test")
    assert response.status_code == 403
