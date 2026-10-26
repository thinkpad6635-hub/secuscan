"""Tests for the scan API, limits and background execution."""

import time

from backend.app.extensions import db
from backend.app.models import Scan, utcnow


def register(client, headers, username="alice", email=None):
    email = email or f"{username}@example.com"
    response = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": "Password1"},
        headers=headers,
    )
    assert response.status_code == 201, response.get_json()
    return response.get_json()["user"]


def start_scan(client, headers, url, authorized=True):
    payload = {"target_url": url}
    if authorized:
        payload["authorized"] = True
    return client.post("/api/scans", json=payload, headers=headers)


def wait_for_scan(client, scan_id, timeout=60):
    history = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get(f"/api/scans/{scan_id}")
        assert response.status_code == 200, response.get_json()
        body = response.get_json()
        history.append(body["progress"])
        if body["scan"]["status"] in ("completed", "failed"):
            return body, history
        time.sleep(0.2)
    raise AssertionError("scan did not finish in time")


def test_full_scan_flow(client, app, json_headers, vulnerable_server):
    register(client, json_headers)
    response = start_scan(client, json_headers, vulnerable_server)
    assert response.status_code == 202
    scan_id = response.get_json()["scan_id"]

    body, history = wait_for_scan(client, scan_id)
    assert body["scan"]["status"] == "completed"
    assert history == sorted(history)
    assert history[-1] == 100

    types = {finding["vuln_type"] for finding in body["findings"]}
    assert "SQL Injection" in types
    assert "Reflected XSS" in types
    assert "Outdated Library" in types
    assert "Missing Content-Security-Policy" in types

    for finding in body["findings"]:
        remediation = finding["remediation"]
        assert remediation["fix_summary"]
        assert remediation["code_example"]
        assert remediation["reference_link"]


def test_other_user_cannot_see_scan(client, app, json_headers, vulnerable_server):
    register(client, json_headers, username="alice", email="alice@example.com")
    scan_id = start_scan(client, json_headers, vulnerable_server).get_json()["scan_id"]
    wait_for_scan(client, scan_id)

    other = app.test_client()
    register(other, json_headers, username="bob", email="bob@example.com")
    response = other.get(f"/api/scans/{scan_id}")
    assert response.status_code == 404


def test_authorized_flag_is_required(client, json_headers):
    register(client, json_headers)
    response = start_scan(client, json_headers, "http://127.0.0.1:5000/", authorized=False)
    assert response.status_code == 400
    assert "authorized" in response.get_json()["error"].lower()


def test_ssrf_target_is_rejected(client, app, json_headers):
    register(client, json_headers)
    app.config["ALLOW_LOCAL_TARGETS"] = False
    try:
        response = start_scan(client, json_headers, "http://169.254.169.254/")
        assert response.status_code == 400
    finally:
        app.config["ALLOW_LOCAL_TARGETS"] = True


def test_scan_hourly_limit(client, app, json_headers, vulnerable_server):
    user = register(client, json_headers)
    for _ in range(10):
        db.session.add(
            Scan(
                user_id=user["user_id"],
                target_url="http://127.0.0.1:5000/",
                status="completed",
                started_at=utcnow(),
                completed_at=utcnow(),
            )
        )
    db.session.commit()

    response = start_scan(client, json_headers, vulnerable_server)
    assert response.status_code == 429


def test_delete_scan(client, json_headers, vulnerable_server):
    register(client, json_headers)
    scan_id = start_scan(client, json_headers, vulnerable_server).get_json()["scan_id"]
    wait_for_scan(client, scan_id)

    response = client.delete(f"/api/scans/{scan_id}", json={}, headers=json_headers)
    assert response.status_code == 204
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_history_pagination_shape(client, json_headers):
    register(client, json_headers)
    response = client.get("/api/scans?page=1&per_page=5")
    assert response.status_code == 200
    body = response.get_json()
    assert set(body) >= {"items", "page", "per_page", "total"}
    assert body["page"] == 1
    assert body["per_page"] == 5


def test_per_page_is_capped(client, json_headers):
    register(client, json_headers)
    body = client.get("/api/scans?per_page=500").get_json()
    assert body["per_page"] == 50
