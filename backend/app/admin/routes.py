"""Admin API: platform statistics and user/scan management.

Every route here requires an administrator. A normal user gets 403 JSON and an
anonymous visitor gets 401 JSON.
"""

from __future__ import annotations

from datetime import timedelta

from flask import Blueprint, request
from sqlalchemy import func

from ..errors import api_error
from ..extensions import db
from ..models import Finding, Scan, User, utcnow
from ..security import admin_required, csrf_header_required, json_required

bp = Blueprint("admin", __name__)

SEVERITIES = ["critical", "high", "medium", "low"]
VALID_ROLES = {"user", "admin"}


def _pagination() -> tuple[int, int]:
    page = max(1, request.args.get("page", 1, type=int) or 1)
    per_page = max(1, min(50, request.args.get("per_page", 20, type=int) or 20))
    return page, per_page


def _scans_by_severity() -> dict[str, int]:
    """How many distinct scans contain at least one finding of each severity."""
    result = {}
    for severity in SEVERITIES:
        count = (
            db.session.query(func.count(func.distinct(Finding.scan_id)))
            .filter(Finding.severity == severity)
            .scalar()
        )
        result[severity] = int(count or 0)
    return result


def _findings_by_severity() -> dict[str, int]:
    result = {}
    for severity in SEVERITIES:
        result[severity] = Finding.query.filter_by(severity=severity).count()
    return result


@bp.get("/stats")
@admin_required
def stats():
    last_week = utcnow() - timedelta(days=7)
    return {
        "total_users": User.query.count(),
        "total_scans": Scan.query.count(),
        "scans_by_severity": _scans_by_severity(),
        "findings_by_severity": _findings_by_severity(),
        "scans_last_7_days": Scan.query.filter(Scan.started_at >= last_week).count(),
    }


@bp.get("/users")
@admin_required
def list_users():
    page, per_page = _pagination()
    query = User.query.order_by(User.user_id.asc())
    total = query.count()
    users = query.offset((page - 1) * per_page).limit(per_page).all()
    items = []
    for user in users:
        item = user.to_dict()
        item["scan_count"] = user.scans.count()
        items.append(item)
    return {"items": items, "page": page, "per_page": per_page, "total": total}


@bp.get("/scans")
@admin_required
def list_all_scans():
    page, per_page = _pagination()
    query = Scan.query.order_by(Scan.scan_id.desc())
    user_id = request.args.get("user_id", type=int)
    if user_id is not None:
        query = query.filter(Scan.user_id == user_id)
    total = query.count()
    scans = query.offset((page - 1) * per_page).limit(per_page).all()
    items = []
    for scan in scans:
        item = scan.to_dict()
        item["username"] = scan.user.username if scan.user else None
        item["finding_count"] = len(scan.findings)
        items.append(item)
    return {"items": items, "page": page, "per_page": per_page, "total": total}


@bp.patch("/users/<int:user_id>")
@admin_required
@json_required
@csrf_header_required
def update_user(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        return api_error("User not found.", 404)

    data = request.get_json(silent=True) or {}
    wants_self_change = user.user_id == request_user_id()

    if "role" in data:
        role = str(data.get("role", "")).strip().lower()
        if role not in VALID_ROLES:
            return api_error("Role must be 'user' or 'admin'.", 400)
        if wants_self_change and role != "admin":
            return api_error("You cannot remove your own admin role.", 400)
        user.role = role

    if "is_active" in data:
        if not isinstance(data["is_active"], bool):
            return api_error("is_active must be true or false.", 400)
        if wants_self_change and data["is_active"] is False:
            return api_error("You cannot deactivate your own account.", 400)
        user.is_active = data["is_active"]

    db.session.commit()
    return {"user": user.to_dict()}


def request_user_id() -> int | None:
    from flask_login import current_user

    return getattr(current_user, "user_id", None)
