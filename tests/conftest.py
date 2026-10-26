"""Shared pytest fixtures.

The `app` fixture uses the in-memory Testing configuration so each test run
starts from a clean database.
"""

import pytest

from backend.app import create_app


@pytest.fixture(autouse=True)
def reset_login_throttle():
    """Keep failed-login counters from leaking between tests."""
    from backend.app.security import login_throttle

    login_throttle.reset_all()
    yield
    login_throttle.reset_all()


@pytest.fixture()
def app():
    application = create_app("testing")
    with application.app_context():
        yield application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def json_headers():
    return {"X-Requested-With": "SecuScan"}


@pytest.fixture()
def vulnerable_server():
    """Run the intentionally vulnerable practice app on a free local port."""
    from tests.vulnerable_app import create_app, run_in_thread

    server, url = run_in_thread(create_app(vulnerable=True))
    try:
        yield url
    finally:
        server.shutdown()


@pytest.fixture()
def safe_server():
    """Run the hardened practice app, used to check for false positives."""
    from tests.vulnerable_app import create_app, run_in_thread

    server, url = run_in_thread(create_app(vulnerable=False))
    try:
        yield url
    finally:
        server.shutdown()
