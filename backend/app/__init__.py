"""SecuScan application factory.

`create_app()` builds the Flask app, loads the right configuration, connects the
database, registers the API blueprints and serves the static frontend.
"""

import os
from pathlib import Path

from flask import Flask, jsonify, send_from_directory
from flask_login import current_user

from .config import BASE_DIR, get_config
from .errors import register_error_handlers
from .extensions import db, login_manager


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure a SecuScan Flask application."""
    app = Flask(
        __name__,
        static_folder=None,  # frontend files are served explicitly below
    )
    config_class = get_config(config_name)
    app.config.from_object(config_class)
    if app.config.get("REQUIRE_SECRET_KEY") and not os.environ.get("SECRET_KEY"):
        raise RuntimeError(
            "SECRET_KEY must be set in the environment when running in production."
        )

    # Make sure the instance folder exists for the default SQLite database.
    instance_path = BASE_DIR / "instance"
    instance_path.mkdir(parents=True, exist_ok=True)

    if app.config.get("TESTING"):
        # Each test app gets its own throw-away SQLite file. A file (rather than
        # :memory:) lets the background scan thread share the same database.
        import tempfile
        import uuid

        test_db = Path(tempfile.gettempdir()) / f"secuscan_test_{uuid.uuid4().hex}.db"
        app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{test_db.as_posix()}"
        app.config["TEST_DB_FILE"] = test_db

    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_message = None
    login_manager.session_protection = "strong"

    _register_login_loader()
    _register_blueprints(app)
    register_error_handlers(app)
    _register_frontend(app)
    _register_health(app)
    _register_security_headers(app)
    _register_cli(app)

    with app.app_context():
        # Import models so SQLAlchemy knows about the tables before creating them.
        from . import models  # noqa: F401

        db.create_all()
        _add_missing_columns()
        if app.config.get("ENV") == "development":
            from .remediation.service import seed_remediations

            seed_remediations()
        _fail_stale_scans()

    return app


# Columns added after the first release. `create_all` never alters existing
# tables, so a deployed database needs these small additive migrations.
_ADDED_COLUMNS = {
    "users": {
        "plan": "VARCHAR(20) DEFAULT 'free'",
        "heavy_scans_used": "INTEGER DEFAULT 0",
        "subscription_started_at": "TIMESTAMP",
    },
    "scans": {
        "scan_type": "VARCHAR(20) DEFAULT 'normal'",
    },
}


def _add_missing_columns() -> None:
    """Add any newer columns that an existing database is missing (idempotent)."""
    from sqlalchemy import inspect, text

    inspector = inspect(db.engine)
    for table, columns in _ADDED_COLUMNS.items():
        if not inspector.has_table(table):
            continue
        existing = {column["name"] for column in inspector.get_columns(table)}
        for name, definition in columns.items():
            if name not in existing:
                db.session.execute(
                    text(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
                )
    db.session.commit()


def _register_login_loader() -> None:
    """Tell Flask-Login how to load a user from the session."""
    from . import models

    if not hasattr(models, "User"):
        return

    @login_manager.user_loader
    def load_user(user_id: str):  # pragma: no cover - simple lookup
        try:
            return db.session.get(models.User, int(user_id))
        except (TypeError, ValueError):
            return None


def _register_blueprints(app: Flask) -> None:
    from .admin.routes import bp as admin_bp
    from .auth.routes import bp as auth_bp
    from .scans.routes import bp as scans_bp
    from .subscriptions.routes import bp as subscriptions_bp

    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(scans_bp, url_prefix="/api/scans")
    app.register_blueprint(admin_bp, url_prefix="/api/admin")
    app.register_blueprint(subscriptions_bp, url_prefix="/api/subscriptions")


def _register_frontend(app: Flask) -> None:
    """Serve the plain HTML/CSS/JS frontend from the frontend/ folder."""

    frontend_dir: Path = app.config["FRONTEND_DIR"]

    @app.get("/")
    def index():
        return send_from_directory(frontend_dir, "index.html")

    @app.get("/<path:filename>")
    def frontend_files(filename: str):
        # Never allow path traversal outside the frontend folder.
        target = (frontend_dir / filename).resolve()
        root = frontend_dir.resolve()
        if not target.is_relative_to(root):
            return jsonify({"error": "Not found"}), 404
        if target.is_file():
            return send_from_directory(frontend_dir, filename)
        # Unknown non-API paths fall back to the single-page app.
        if filename != "api" and not filename.startswith("api/"):
            fallback = frontend_dir / "index.html"
            if fallback.is_file():
                return send_from_directory(frontend_dir, "index.html")
        return jsonify({"error": "Not found"}), 404


def _register_health(app: Flask) -> None:
    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok"})


def _register_security_headers(app: Flask) -> None:
    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "script-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'",
        )
        return response


def _register_cli(app: Flask) -> None:
    import click

    @app.cli.command("seed-remediations")
    def seed_remediations_command():
        """Insert or update the built-in remediation knowledge base."""
        from .remediation.service import seed_remediations

        count = seed_remediations()
        click.echo(f"Remediations seeded: {count} rows.")


def _fail_stale_scans() -> None:
    """Mark scans left running by a previous process as failed."""
    from . import models

    if not hasattr(models, "Scan"):
        return
    from datetime import datetime, timezone

    stale = models.Scan.query.filter(
        models.Scan.status.in_(["running", "queued"])
    ).all()
    for scan in stale:
        scan.status = "failed"
        scan.completed_at = datetime.now(timezone.utc)
    if stale:
        db.session.commit()
