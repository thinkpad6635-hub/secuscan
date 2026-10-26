"""Checks that Flask serves the plain HTML/CSS/JS frontend correctly.

The frontend has no build step, so a broken path or a missing file is a real
outage. These tests keep the asset list honest.
"""

from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = PROJECT_ROOT / "frontend"

JS_FILES = [
    "api.js",
    "ui.js",
    "landing.js",
    "auth.js",
    "scan.js",
    "results.js",
    "history.js",
    "settings.js",
    "admin.js",
    "main.js",
]


def test_index_is_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.mimetype == "text/html"
    body = response.get_data(as_text=True)
    assert "SecuScan" in body
    assert '/css/app.css' in body
    assert 'id="view-app"' in body


def test_stylesheet_is_served(client):
    response = client.get("/css/app.css")
    assert response.status_code == 200
    assert "css" in response.mimetype
    body = response.get_data(as_text=True)
    assert "--signal: #2dd4bf" in body
    assert "prefers-reduced-motion" in body


@pytest.mark.parametrize("filename", JS_FILES)
def test_every_script_is_served(client, filename):
    response = client.get(f"/js/{filename}")
    assert response.status_code == 200
    assert "javascript" in response.mimetype
    assert response.get_data(as_text=True).strip()


def test_unknown_frontend_path_falls_back_to_index(client):
    response = client.get("/app/new")
    assert response.status_code == 200
    assert response.mimetype == "text/html"
    assert 'id="view-app"' in response.get_data(as_text=True)


def test_frontend_response_has_security_headers(client):
    response = client.get("/")
    csp = response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "https://fonts.googleapis.com" in csp
    assert "frame-ancestors 'none'" in csp
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
