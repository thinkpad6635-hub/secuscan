"""Admin API: platform statistics and user/scan management.

Every route here requires an administrator. A normal user gets 403 JSON and an
anonymous visitor gets 401 JSON.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from flask import Blueprint, Response, request
from flask_login import current_user
from sqlalchemy import func, or_

from ..audit import record_audit
from ..errors import api_error
from ..extensions import db
from ..models import AuditLog, Finding, Scan, User, utcnow
from ..reports.pdf import build_user_report
from ..security import admin_required, csrf_header_required, json_required

bp = Blueprint("admin", __name__)

SEVERITIES = ["critical", "high", "medium", "low"]
VALID_ROLES = {"user", "admin"}
VALID_PLANS = {"free", "pro"}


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
    completed = Scan.query.filter_by(status="completed").all()
    durations = []
    for scan in completed:
        if scan.started_at and scan.completed_at:
            delta = (scan.completed_at - scan.started_at).total_seconds()
            if delta >= 0:
                durations.append(delta)
    avg_seconds = round(sum(durations) / len(durations), 1) if durations else 0
    return {
        "total_users": User.query.count(),
        "total_scans": Scan.query.count(),
        "scans_by_status": {
            status: Scan.query.filter_by(status=status).count()
            for status in ("queued", "running", "completed", "failed")
        },
        "scans_by_severity": _scans_by_severity(),
        "findings_by_severity": _findings_by_severity(),
        "scans_last_7_days": Scan.query.filter(Scan.started_at >= last_week).count(),
        "avg_scan_seconds": avg_seconds,
        "active_scans": Scan.query.filter(Scan.status.in_(["queued", "running"])).count(),
    }


@bp.get("/users")
@admin_required
def list_users():
    page, per_page = _pagination()
    query = User.query.order_by(User.user_id.asc())
    search = (request.args.get("q") or "").strip()
    if search:
        like = f"%{search}%"
        query = query.filter(or_(User.username.ilike(like), User.email.ilike(like)))
    total = query.count()
    users = query.offset((page - 1) * per_page).limit(per_page).all()
    items = []
    for user in users:
        item = user.to_dict()
        item["scan_count"] = user.scans.count()
        item["finding_count"] = (
            Finding.query.join(Scan)
            .filter(Scan.user_id == user.user_id)
            .count()
        )
        last_scan = user.scans.order_by(Scan.scan_id.desc()).first()
        item["last_scan_at"] = (
            last_scan.started_at.isoformat()
            if last_scan and last_scan.started_at
            else None
        )
        items.append(item)
    return {"items": items, "page": page, "per_page": per_page, "total": total}


@bp.post("/users/bulk")
@admin_required
@json_required
@csrf_header_required
def bulk_update_users():
    data = request.get_json(silent=True) or {}
    user_ids = data.get("user_ids") or []
    action = str(data.get("action") or "").strip().lower()
    if not isinstance(user_ids, list) or not user_ids:
        return api_error("Select at least one user.", 400)
    if action not in {"activate", "deactivate"}:
        return api_error("Action must be 'activate' or 'deactivate'.", 400)
    updated = 0
    for raw in user_ids:
        try:
            uid = int(raw)
        except (TypeError, ValueError):
            continue
        user = db.session.get(User, uid)
        if user is None or user.user_id == request_user_id():
            continue
        user.is_active = action == "activate"
        updated += 1
    record_audit("users_bulk_" + action, "user", None, f"count={updated}")
    db.session.commit()
    return {"updated": updated}


@bp.get("/users/<int:user_id>")
@admin_required
def user_detail(user_id: int):
    """One user's full profile for the admin 'User details' screen.

    Everything the charts on that screen need, in one response: headline
    counts, findings by severity and type, scans by status, a 14-day
    activity timeline and the most recent scans. Never includes the
    password hash.
    """
    db.session.expire_all()
    user = db.session.get(User, user_id)
    if user is None:
        return api_error("User not found.", 404)

    scans = (
        Scan.query.filter_by(user_id=user_id)
        .order_by(Scan.scan_id.desc())
        .all()
    )
    findings = [
        finding
        for scan in scans
        for finding in scan.findings
    ]

    severity_counts = {severity: 0 for severity in SEVERITIES}
    type_counts: Counter = Counter()
    for finding in findings:
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1
        type_counts[finding.vuln_type] += 1

    status_counts = Counter(scan.status for scan in scans)
    completed = status_counts.get("completed", 0)

    # 14-day timeline, oldest first, zero-filled so the chart has no gaps.
    today = utcnow().date()
    days = [today - timedelta(days=offset) for offset in range(13, -1, -1)]
    timeline = [{"date": day.isoformat(), "scans": 0, "findings": 0} for day in days]
    by_date = {row["date"]: row for row in timeline}
    for scan in scans:
        stamp = scan.started_at or scan.completed_at
        if stamp is None:
            continue
        key = stamp.date().isoformat()
        if key in by_date:
            by_date[key]["scans"] += 1
            by_date[key]["findings"] += len(scan.findings)

    def highest(findings_for_scan):
        for severity in SEVERITIES:
            if any(f.severity == severity for f in findings_for_scan):
                return severity
        return None

    recent_scans = []
    for scan in scans[:10]:
        item = scan.to_dict()
        item["finding_count"] = len(scan.findings)
        item["highest_severity"] = highest(scan.findings)
        recent_scans.append(item)

    profile = user.to_dict()
    profile["scan_count"] = len(scans)
    profile["finding_count"] = len(findings)

    return {
        "user": profile,
        "stats": {
            "total_scans": len(scans),
            "completed_scans": completed,
            "failed_scans": status_counts.get("failed", 0),
            "active_scans": status_counts.get("running", 0)
            + status_counts.get("queued", 0),
            "total_findings": len(findings),
            "critical_high_findings": severity_counts["critical"]
            + severity_counts["high"],
            "unique_targets": len({scan.target_url for scan in scans}),
            "avg_findings_per_completed_scan": round(
                len(findings) / completed, 2
            )
            if completed
            else 0,
            "last_scan_at": scans[0].started_at.isoformat()
            if scans and scans[0].started_at
            else None,
        },
        "findings_by_severity": severity_counts,
        "scans_by_status": {
            status: status_counts.get(status, 0)
            for status in ("queued", "running", "completed", "failed")
        },
        "findings_by_type": [
            {"vuln_type": vuln_type, "count": count}
            for vuln_type, count in type_counts.most_common()
        ],
        "activity_last_14_days": timeline,
        "recent_scans": recent_scans,
    }


@bp.get("/users/<int:user_id>/report.pdf")
@admin_required
def user_report(user_id: int):
    db.session.expire_all()
    user = db.session.get(User, user_id)
    if user is None:
        return api_error("User not found.", 404)

    scans = (
        Scan.query.filter_by(user_id=user_id).order_by(Scan.scan_id.desc()).all()
    )
    pdf_bytes = build_user_report(
        user, scans, generated_by=getattr(current_user, "username", None)
    )
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="secuscan-user-report-{user_id}.pdf"'
        },
    )


@bp.get("/scans")
@admin_required
def list_all_scans():
    page, per_page = _pagination()
    query = Scan.query.order_by(Scan.scan_id.desc())
    user_id = request.args.get("user_id", type=int)
    status = (request.args.get("status") or "").strip().lower()
    search = (request.args.get("q") or "").strip()
    if user_id is not None:
        query = query.filter(Scan.user_id == user_id)
    if status in {"queued", "running", "completed", "failed"}:
        query = query.filter(Scan.status == status)
    if search:
        like = f"%{search}%"
        query = query.join(User, Scan.user_id == User.user_id).filter(
            or_(Scan.target_url.ilike(like), User.username.ilike(like), User.email.ilike(like))
        )
    total = query.count()
    scans = query.offset((page - 1) * per_page).limit(per_page).all()
    items = []
    for scan in scans:
        item = scan.to_dict()
        item["username"] = scan.user.username if scan.user else None
        item["finding_count"] = len(scan.findings)
        items.append(item)
    return {"items": items, "page": page, "per_page": per_page, "total": total}


@bp.get("/audit-logs")
@admin_required
def list_audit_logs():
    page, per_page = _pagination()
    query = AuditLog.query.order_by(AuditLog.log_id.desc())
    total = query.count()
    logs = query.offset((page - 1) * per_page).limit(per_page).all()
    return {"items": [log.to_dict() for log in logs], "page": page, "per_page": per_page, "total": total}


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

    if "plan" in data:
        plan = str(data.get("plan", "")).strip().lower()
        if plan not in VALID_PLANS:
            return api_error("Plan must be 'free' or 'pro'.", 400)
        user.plan = plan
        if plan == "pro" and user.subscription_started_at is None:
            user.subscription_started_at = utcnow()

    if "is_active" in data:
        if not isinstance(data["is_active"], bool):
            return api_error("is_active must be true or false.", 400)
        if wants_self_change and data["is_active"] is False:
            return api_error("You cannot deactivate your own account.", 400)
        user.is_active = data["is_active"]

    record_audit("user_updated", "user", user.user_id, f"role={user.role} active={user.is_active} plan={user.plan}")
    db.session.commit()
    return {"user": user.to_dict()}


def request_user_id() -> int | None:
    from flask_login import current_user

    return getattr(current_user, "user_id", None)





