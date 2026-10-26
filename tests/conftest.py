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
