"""Configuration classes for SecuScan.

Each class describes how the app should behave in one environment. Values come
from environment variables (loaded from .env by python-dotenv) so no secrets are
stored in the source code.
"""

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]
INSTANCE_DIR = BASE_DIR / "instance"

# Load .env once, without overriding variables that are already set.
load_dotenv(BASE_DIR / ".env", override=False)


def _database_uri() -> str:
    """Return the SQLite (default) or PostgreSQL connection string."""
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        return f"sqlite:///{(INSTANCE_DIR / 'secuscan.db').as_posix()}"
    # Some hosting providers still hand out the old postgres:// prefix.
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql://", 1)
    if url.startswith("sqlite:///") and not url.startswith("sqlite:////"):
        # Resolve relative SQLite paths against the project folder.
        relative = url[len("sqlite:///"):]
        if not Path(relative).is_absolute():
            return f"sqlite:///{(BASE_DIR / relative).as_posix()}"
    return url


def _as_bool(value: str, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class BaseConfig:
    """Settings shared by every environment."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-insecure-secret-key")
    SQLALCHEMY_DATABASE_URI = _database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    # Scanner settings
    ALLOW_LOCAL_TARGETS = _as_bool(os.environ.get("ALLOW_LOCAL_TARGETS"), True)

    # Session cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    MAX_CONTENT_LENGTH = 1024 * 1024  # 1 MB request body cap

    FRONTEND_DIR = BASE_DIR / "frontend"


class DevelopmentConfig(BaseConfig):
    """Local development: debug on, relaxed cookie secure flag."""

    DEBUG = True
    ENV = "development"
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-insecure-secret-key")
    SESSION_COOKIE_SECURE = False


class TestingConfig(BaseConfig):
    """Automated tests: in-memory database, no debug output."""

    TESTING = True
    DEBUG = False
    ENV = "testing"
    SECRET_KEY = "testing-secret-key"
    # `create_app` replaces this with a unique temporary SQLite file so the
    # background scan thread and the test thread see the same data.
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"check_same_thread": False, "timeout": 30}
    }
    SESSION_COOKIE_SECURE = False
    ALLOW_LOCAL_TARGETS = True
    WTF_CSRF_ENABLED = False


class ProductionConfig(BaseConfig):
    """Production: refuses to start without a real SECRET_KEY."""

    DEBUG = False
    ENV = "production"
    SESSION_COOKIE_SECURE = True
    # Public deployments must opt in explicitly before scanning internal hosts.
    ALLOW_LOCAL_TARGETS = _as_bool(os.environ.get("ALLOW_LOCAL_TARGETS"), False)
    # Checked by `create_app`; classes are not instantiated when Flask loads them.
    REQUIRE_SECRET_KEY = True


CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(config_name: str | None = None):
    """Pick a config class from a name or the FLASK_ENV variable."""
    name = (config_name or os.environ.get("FLASK_ENV") or "development").lower()
    return CONFIGS.get(name, DevelopmentConfig)
