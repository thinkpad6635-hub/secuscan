"""Database models for SecuScan.

Four tables: users, scans, findings and remediations. The column names follow
the college data dictionary exactly so the project can be marked against it.

All timestamps are stored in UTC and are timezone-aware when created.
"""

from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db


def utcnow() -> datetime:
    """Return the current UTC time as a timezone-aware datetime."""
    return datetime.now(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


class User(UserMixin, db.Model):
    """A person who can log in. Admins see every scan; users see only their own."""

    __tablename__ = "users"

    user_id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    # Subscription: "free" users get a small number of heavy scans (see the
    # subscriptions service), "pro" users run heavy scans without that cap.
    plan = db.Column(db.String(20), nullable=False, default="free")
    heavy_scans_used = db.Column(db.Integer, nullable=False, default=0)
    subscription_started_at = db.Column(db.DateTime(timezone=True), nullable=True)

    scans = db.relationship(
        "Scan", back_populates="user", cascade="all, delete-orphan", lazy="dynamic"
    )

    # Flask-Login expects a get_id() returning the primary key as a string.
    def get_id(self) -> str:
        return str(self.user_id)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def set_password(self, password: str) -> None:
        """Hash and store a password. Never store the raw password."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    def to_dict(self) -> dict:
        """Serialise the user without ever exposing the password hash."""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "created_at": _iso(self.created_at),
            "is_active": bool(self.is_active),
            "plan": self.plan or "free",
            "heavy_scans_used": int(self.heavy_scans_used or 0),
            "subscription_started_at": _iso(self.subscription_started_at),
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<User {self.user_id} {self.email}>"


class Scan(db.Model):
    """One scan request for one target URL."""

    __tablename__ = "scans"

    scan_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id"), nullable=False, index=True
    )
    target_url = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="queued", index=True)
    # "normal" (standard budgets) or "heavy" (deeper crawl, larger budget).
    scan_type = db.Column(db.String(20), nullable=False, default="normal")
    started_at = db.Column(db.DateTime(timezone=True), nullable=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", back_populates="scans")
    findings = db.relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="Finding.finding_id",
    )

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "user_id": self.user_id,
            "target_url": self.target_url,
            "status": self.status,
            "scan_type": self.scan_type or "normal",
            "started_at": _iso(self.started_at),
            "completed_at": _iso(self.completed_at),
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<Scan {self.scan_id} {self.status} {self.target_url}>"


class Finding(db.Model):
    """A single issue discovered by the scanner."""

    __tablename__ = "findings"

    finding_id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.scan_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    vuln_type = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    location = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)

    scan = db.relationship("Scan", back_populates="findings")

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "scan_id": self.scan_id,
            "vuln_type": self.vuln_type,
            "severity": self.severity,
            "location": self.location,
            "description": self.description,
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<Finding {self.finding_id} {self.vuln_type}>"


class Remediation(db.Model):
    """Plain-English fix advice for one vulnerability type."""

    __tablename__ = "remediations"

    remediation_id = db.Column(db.Integer, primary_key=True)
    vuln_type = db.Column(db.String(50), unique=True, nullable=False)
    fix_summary = db.Column(db.String(255), nullable=False)
    code_example = db.Column(db.Text, nullable=False)
    reference_link = db.Column(db.String(255), nullable=False)

    def to_dict(self) -> dict:
        return {
            "remediation_id": self.remediation_id,
            "vuln_type": self.vuln_type,
            "fix_summary": self.fix_summary,
            "code_example": self.code_example,
            "reference_link": self.reference_link,
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<Remediation {self.vuln_type}>"


class AuditLog(db.Model):
    """A small admin-visible record of important account and scan actions."""

    __tablename__ = "audit_logs"

    log_id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    actor_user_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=True, index=True)
    actor_username = db.Column(db.String(50), nullable=False, default="system")
    action = db.Column(db.String(60), nullable=False)
    target_type = db.Column(db.String(30), nullable=False, default="")
    target_id = db.Column(db.Integer, nullable=True)
    details = db.Column(db.String(255), nullable=False, default="")

    actor = db.relationship("User")

    def to_dict(self) -> dict:
        return {
            "log_id": self.log_id,
            "created_at": _iso(self.created_at),
            "actor_user_id": self.actor_user_id,
            "actor_username": self.actor_username,
            "action": self.action,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "details": self.details,
        }
