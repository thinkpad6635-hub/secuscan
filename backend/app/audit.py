"""Small audit-log helper.

Audit logs give admins a clear trail of important actions. We keep the helper
tiny on purpose: one function writes a row, routes call it after a successful
action.
"""

from __future__ import annotations

from flask_login import current_user

from .extensions import db
from .models import AuditLog


def record_audit(action: str, target_type: str = "", target_id: int | None = None, details: str = "") -> None:
    actor_id = getattr(current_user, "user_id", None) if current_user and current_user.is_authenticated else None
    actor_name = getattr(current_user, "username", "system") if current_user and current_user.is_authenticated else "system"
    db.session.add(
        AuditLog(
            actor_user_id=actor_id,
            actor_username=actor_name or "system",
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=(details or "")[:255],
        )
    )
