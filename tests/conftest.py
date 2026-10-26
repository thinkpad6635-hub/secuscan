"""Shared pytest fixtures.

The `app` fixture uses the in-memory Testing configuration so each test run
starts from a clean database.
"""

import pytest

from backend.app import create_app


@pytest.fixture()
def app():
    application = create_app("testing")
    with application.app_context():
        yield application


@pytest.fixture()
def client(app):
    return app.test_client()
