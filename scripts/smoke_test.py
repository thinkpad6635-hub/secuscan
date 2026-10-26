r"""End-to-end smoke test for a fresh SecuScan installation.

The script starts SecuScan and the vulnerable practice app on free localhost
ports, registers a new user, runs a real scan through the API, waits for it to
finish, and downloads the PDF report. It exits with a non-zero status if any
step fails, which makes it suitable for a release gate or CI job.

Run it with the project virtual environment:

    .\.venv\Scripts\python.exe scripts\smoke_test.py
"""

from __future__ import annotations

import logging
import os
import secrets
import sys
import tempfile
import threading
import time
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

SMOKE_PASSWORD = "SmokePass123"
HEADERS = {"X-Requested-With": "SecuScan"}
TIMEOUT_SECONDS = 90


def _fail(message: str) -> None:
    raise RuntimeError(message)


def _wait_for_health(base_url: str) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            response = requests.get(base_url + "api/health", timeout=2)
            if response.status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(0.25)
    _fail("SecuScan did not become healthy in time.")


def _register(session: requests.Session, base_url: str) -> str:
    suffix = secrets.token_hex(4)
    email = f"smoke-{suffix}@example.com"
    payload = {
        "username": f"smoke{suffix}",
        "email": email,
        "password": SMOKE_PASSWORD,
    }
    response = session.post(
        base_url + "api/auth/register", json=payload, headers=HEADERS, timeout=10
    )
    if response.status_code != 201:
        _fail(f"Registration failed: {response.status_code} {response.text}")
    return email


def _start_scan(session: requests.Session, base_url: str, target_url: str) -> int:
    response = session.post(
        base_url + "api/scans",
        json={"target_url": target_url, "authorized": True},
        headers=HEADERS,
        timeout=15,
    )
    if response.status_code != 202:
        _fail(f"Scan request failed: {response.status_code} {response.text}")
    scan_id = response.json().get("scan_id")
    if not isinstance(scan_id, int):
        _fail("Scan response did not include a numeric scan_id.")
    return scan_id


def _wait_for_scan(session: requests.Session, base_url: str, scan_id: int) -> dict:
    deadline = time.monotonic() + TIMEOUT_SECONDS
    last_status = "unknown"
    while time.monotonic() < deadline:
        response = session.get(base_url + f"api/scans/{scan_id}", timeout=10)
        if response.status_code != 200:
            _fail(f"Could not read scan {scan_id}: {response.status_code}")
        data = response.json()
        last_status = data["scan"]["status"]
        if last_status == "completed":
            return data
        if last_status == "failed":
            log = "\n".join(line["message"] for line in data.get("log", []))
            _fail(f"Scan {scan_id} failed.\n{log}")
        time.sleep(0.5)
    _fail(f"Scan {scan_id} did not finish within {TIMEOUT_SECONDS}s ({last_status}).")


def _check_report(session: requests.Session, base_url: str, scan_id: int) -> int:
    response = session.get(base_url + f"api/scans/{scan_id}/report.pdf", timeout=30)
    if response.status_code != 200:
        _fail(f"PDF download failed: {response.status_code} {response.text[:200]}")
    if response.headers.get("Content-Type") != "application/pdf":
        _fail(f"Unexpected PDF Content-Type: {response.headers.get('Content-Type')}")
    if not response.content.startswith(b"%PDF-"):
        _fail("Downloaded report is not a PDF file.")
    return len(response.content)


def main() -> int:
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    from werkzeug.serving import make_server

    from backend.app import create_app
    from backend.app.extensions import db
    from backend.app.serving import SecuScanRequestHandler
    from tests.vulnerable_app import create_app as create_fixture
    from tests.vulnerable_app import run_in_thread

    with tempfile.TemporaryDirectory(prefix="secuscan-smoke-") as temp_dir:
        db_path = Path(temp_dir) / "smoke.db"
        os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
        os.environ["ALLOW_LOCAL_TARGETS"] = "true"
        os.environ.setdefault("SECRET_KEY", "smoke-test-only-secret")

        app = create_app("development")
        server = None
        try:
            server = make_server(
                "127.0.0.1",
                0,
                app,
                threaded=True,
                request_handler=SecuScanRequestHandler,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base_url = f"http://127.0.0.1:{server.server_port}/"

            fixture_server, fixture_url = run_in_thread(create_fixture(vulnerable=True))
            try:
                _wait_for_health(base_url)

                session = requests.Session()
                email = _register(session, base_url)
                scan_id = _start_scan(session, base_url, fixture_url)
                data = _wait_for_scan(session, base_url, scan_id)

                findings = data["findings"]
                if not findings:
                    _fail("The practice target should produce at least one finding.")
                vuln_types = {finding["vuln_type"] for finding in findings}
                if "SQL Injection" not in vuln_types:
                    _fail("Expected the fixture's SQL injection finding.")
                pdf_size = _check_report(session, base_url, scan_id)

                print(f"User: {email}")
                print(f"Scan: {scan_id} completed with {len(findings)} findings")
                print("Finding types: " + ", ".join(sorted(vuln_types)))
                print(f"PDF: {pdf_size} bytes, starts with %PDF")
                print("SMOKE TEST PASSED")
                return 0
            finally:
                fixture_server.shutdown()
        finally:
            if server is not None:
                server.shutdown()
            with app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 - the smoke test must fail loudly
        print(f"SMOKE TEST FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
