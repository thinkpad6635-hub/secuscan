"""Regression tests for Phase 8 hardening changes."""

from pathlib import Path

import pytest

from backend.app import create_app
from backend.app.serving import SecuScanRequestHandler

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_frontend_cannot_escape_to_a_sibling_folder(client):
    """A prefix match would treat frontend_evil/ as inside frontend/."""
    sibling = PROJECT_ROOT / "frontend_evil"
    sibling.mkdir(exist_ok=True)
    secret = sibling / "secret.txt"
    secret.write_text("must not be served", encoding="utf-8")
    try:
        response = client.get("/%2e%2e/frontend_evil/secret.txt")
        assert response.status_code == 404
        assert b"must not be served" not in response.data
    finally:
        secret.unlink(missing_ok=True)
        sibling.rmdir()


def test_api_prefix_is_never_served_as_the_spa(client):
    response = client.get("/api")
    assert response.status_code == 404
    assert response.is_json


def test_production_refuses_to_start_without_secret_key(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app("production")


def test_server_header_hides_the_runtime_version():
    assert SecuScanRequestHandler.version_string(object()) == "SecuScan"
