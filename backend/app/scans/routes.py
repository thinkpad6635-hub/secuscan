"""Scan API: start scans, list history, read details and delete scans."""

from __future__ import annotations

from datetime import timedelta

from flask import Blueprint, Response, current_app, request
from flask_login import current_user

from ..errors import api_error
from ..audit import record_audit
from ..extensions import db
from ..models import Scan, utcnow
from ..remediation.service import get_remediation
from ..reports.pdf import build_report
from ..scanner.base import severity_rank
from ..scanner.targets import TargetNotAllowed, validate_target
from ..security import csrf_header_required, json_required, login_required_json
from ..subscriptions.service import (
    can_run_heavy,
    is_unlimited,
    subscription_state,
)
from .registry import registry
from .runner import submit_scan

bp = Blueprint("scans", __name__)

SEVERITIES = ["critical", "high", "medium", "low"]
MAX_CONCURRENT_SCANS = 3
MAX_SCANS_PER_HOUR = 10


def _allow_local() -> bool:
    return bool(current_app.config.get("ALLOW_LOCAL_TARGETS", True))


def _pagination() -> tuple[int, int]:
    page = request.args.get("page", 1, type=int) or 1
    per_page = request.args.get("per_page", 10, type=int) or 10
    page = max(1, page)
    per_page = max(1, min(50, per_page))
    return page, per_page


def _finding_counts(scan: Scan) -> tuple[dict[str, int], str | None]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in scan.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    highest = next((severity for severity in SEVERITIES if counts[severity]), None)
    return counts, highest


def _serialise_scan(scan: Scan) -> dict:
    counts, highest = _finding_counts(scan)
    return {
        **scan.to_dict(),
        "finding_counts": counts,
        "finding_total": sum(counts.values()),
        "highest_severity": highest,
    }


def _visible_scan(scan_id: int):
    """Return a scan the current user may see, or None (we return 404 either way)."""
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return None
    if scan.user_id != current_user.user_id and not current_user.is_admin:
        return None
    return scan


@bp.post("")
@login_required_json
@json_required
@csrf_header_required
def create_scan():
    data = request.get_json(silent=True) or {}
    if data.get("authorized") is not True:
        return api_error("Confirm you are authorized to test this target.", 400)

    target_url = str(data.get("target_url", "")).strip()
    try:
        normalized = validate_target(target_url, allow_local=_allow_local())
    except TargetNotAllowed as exc:
        return api_error(str(exc), 400)

    scan_type = str(data.get("scan_type", "normal") or "normal").strip().lower()
    if scan_type not in ("normal", "heavy"):
        return api_error("scan_type must be 'normal' or 'heavy'.", 400)

    db.session.expire_all()
    concurrent = Scan.query.filter(
        Scan.user_id == current_user.user_id,
        Scan.status.in_(["queued", "running"]),
    ).count()
    if concurrent >= MAX_CONCURRENT_SCANS:
        return api_error(
            "You already have 3 scans running. Wait for one to finish and try again.",
            429,
        )

    cutoff = utcnow() - timedelta(hours=1)
    recent = Scan.query.filter(
        Scan.user_id == current_user.user_id,
        db.or_(Scan.started_at >= cutoff, Scan.started_at.is_(None)),
    ).count()
    if recent >= MAX_SCANS_PER_HOUR:
        return api_error(
            "You have reached the limit of 10 scans per hour. Try again later.", 429
        )

    # Heavy scans on the free plan consume one of the included scans.
    consumes_quota = scan_type == "heavy" and not is_unlimited(current_user)
    if scan_type == "heavy" and not can_run_heavy(current_user):
        return api_error(
            "You have used all 5 free heavy scans. Upgrade to Pro for unlimited "
            "heavy scans, or run a normal scan.",
            402,
            extra={
                "upgrade_required": True,
                "subscription": subscription_state(current_user),
            },
        )

    scan = Scan(
        user_id=current_user.user_id,
        target_url=normalized,
        status="queued",
        scan_type=scan_type,
    )
    db.session.add(scan)
    if consumes_quota:
        current_user.heavy_scans_used = int(current_user.heavy_scans_used or 0) + 1
    db.session.commit()
    record_audit("scan_started", "scan", scan.scan_id, f"{scan.scan_type} {scan.target_url}")
    db.session.commit()

    submit_scan(current_app._get_current_object(), scan.scan_id)
    return {
        "scan_id": scan.scan_id,
        "scan_type": scan_type,
        "subscription": subscription_state(current_user),
    }, 202


@bp.get("")
@login_required_json
def list_scans():
    page, per_page = _pagination()
    db.session.expire_all()
    query = Scan.query.filter_by(user_id=current_user.user_id)
    status = (request.args.get("status") or "").strip().lower()
    search = (request.args.get("q") or "").strip()
    if status in {"queued", "running", "completed", "failed"}:
        query = query.filter(Scan.status == status)
    if search:
        query = query.filter(Scan.target_url.ilike(f"%{search}%"))
    query = query.order_by(Scan.scan_id.desc())
    total = query.count()
    scans = query.offset((page - 1) * per_page).limit(per_page).all()
    return {
        "items": [_serialise_scan(scan) for scan in scans],
        "page": page,
        "per_page": per_page,
        "total": total,
    }


@bp.get("/dashboard")
@login_required_json
def dashboard():
    db.session.expire_all()
    scans = (
        Scan.query.filter_by(user_id=current_user.user_id)
        .order_by(Scan.scan_id.desc())
        .all()
    )
    completed = [s for s in scans if s.status == "completed"]
    latest = completed[0] if completed else None
    previous = completed[1] if len(completed) > 1 else None
    totals = {sev: 0 for sev in SEVERITIES}
    for scan in scans:
        counts, _ = _finding_counts(scan)
        for sev in SEVERITIES:
            totals[sev] += counts[sev]
    trend = []
    for scan in list(reversed(completed[:10])):
        counts, highest = _finding_counts(scan)
        trend.append(
            {
                "scan_id": scan.scan_id,
                "target_url": scan.target_url,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "total": sum(counts.values()),
                "highest_severity": highest,
            }
        )
    comparison = None
    if latest and previous:
        latest_counts, _ = _finding_counts(latest)
        prev_counts, _ = _finding_counts(previous)
        latest_keys = {(f.vuln_type, f.location) for f in latest.findings}
        prev_keys = {(f.vuln_type, f.location) for f in previous.findings}
        comparison = {
            "latest_scan_id": latest.scan_id,
            "previous_scan_id": previous.scan_id,
            "latest_total": sum(latest_counts.values()),
            "previous_total": sum(prev_counts.values()),
            "new_issues": len(latest_keys - prev_keys),
            "resolved_issues": len(prev_keys - latest_keys),
        }
    recent_targets = []
    seen = set()
    for scan in scans:
        if scan.target_url in seen:
            continue
        seen.add(scan.target_url)
        recent_targets.append(scan.target_url)
        if len(recent_targets) >= 5:
            break
    return {
        "total_scans": len(scans),
        "completed_scans": len(completed),
        "total_findings": sum(totals.values()),
        "findings_by_severity": totals,
        "trend": trend,
        "comparison": comparison,
        "recent_targets": recent_targets,
    }


@bp.get("/<int:scan_id>")
@login_required_json
def get_scan(scan_id: int):
    db.session.expire_all()
    scan = _visible_scan(scan_id)
    if scan is None:
        return api_error("Scan not found.", 404)

    live = registry.get(scan_id)
    if live is None:
        live = {
            "percent": 100 if scan.status == "completed" else 0,
            "current_module": scan.status,
            "log": [],
        }

    findings = sorted(
        scan.findings,
        key=lambda finding: (severity_rank(finding.severity), finding.finding_id),
    )
    finding_payload = []
    for finding in findings:
        item = finding.to_dict()
        item["remediation"] = get_remediation(finding.vuln_type).to_dict()
        finding_payload.append(item)

    return {
        "scan": scan.to_dict(),
        "progress": live["percent"],
        "current_module": live["current_module"],
        "log": live["log"],
        "findings": finding_payload,
    }


@bp.get("/<int:scan_id>/report.pdf")
@login_required_json
def download_report(scan_id: int):
    db.session.expire_all()
    scan = _visible_scan(scan_id)
    if scan is None:
        return api_error("Scan not found.", 404)
    if scan.status != "completed":
        return api_error(
            "The PDF report is available only after the scan has completed.", 409
        )

    findings = sorted(
        scan.findings,
        key=lambda finding: (severity_rank(finding.severity), finding.finding_id),
    )
    pdf_bytes = build_report(scan, findings)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="secuscan-report-{scan_id}.pdf"'
        },
    )


@bp.delete("/<int:scan_id>")
@login_required_json
@json_required
@csrf_header_required
def delete_scan(scan_id: int):
    scan = _visible_scan(scan_id)
    if scan is None:
        return api_error("Scan not found.", 404)
    record_audit("scan_deleted", "scan", scan.scan_id, scan.target_url)
    db.session.delete(scan)
    db.session.commit()
    registry.remove(scan_id)
    return "", 204

