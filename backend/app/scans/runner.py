"""Background scan runner.

A small thread pool runs scans outside the HTTP request. Each job opens its own
Flask app context, updates the live registry as it goes, and saves findings to
the database. A failure is recorded on the scan instead of crashing the worker.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor

from flask import Flask

from ..extensions import db
from ..models import Finding, Scan, utcnow
from ..scanner.engine import run_scan
from .registry import registry

logger = logging.getLogger("secuscan.runner")

# Four workers means at most four scans run at once across the whole app.
# Per-user limits are enforced separately in the routes.
executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="secuscan-scan")


def submit_scan(app: Flask, scan_id: int) -> None:
    """Queue a scan for background execution."""
    executor.submit(_run_scan_job, app, scan_id)


def _run_scan_job(app: Flask, scan_id: int) -> None:
    with app.app_context():
        try:
            _execute(scan_id)
        except Exception:  # noqa: BLE001 - the worker must never die silently
            logger.exception("Scan %s crashed", scan_id)
            db.session.rollback()
            scan = db.session.get(Scan, scan_id)
            if scan is not None:
                scan.status = "failed"
                scan.completed_at = utcnow()
                db.session.commit()
            registry.log(scan_id, "Scan failed because of an unexpected error.")
            registry.finish(scan_id, status="failed")


def _execute(scan_id: int) -> None:
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        return

    scan.status = "running"
    scan.started_at = utcnow()
    db.session.commit()
    registry.start(scan_id)
    scan_type = getattr(scan, "scan_type", "normal") or "normal"
    registry.log(
        scan_id,
        f"{'Heavy' if scan_type == 'heavy' else 'Normal'} scan started for {scan.target_url}",
    )

    def on_progress(module: str, percent: int, message: str) -> None:
        registry.update(scan_id, percent, module)
        registry.log(scan_id, message)

    try:
        findings = run_scan(scan.target_url, on_progress, scan_type=scan_type)
        for raw in findings:
            db.session.add(
                Finding(
                    scan_id=scan_id,
                    vuln_type=raw.vuln_type,
                    severity=raw.severity,
                    location=raw.location[:255],
                    description=raw.description,
                )
            )
        scan.status = "completed"
        scan.completed_at = utcnow()
        db.session.commit()
        registry.finish(scan_id)
        registry.log(scan_id, f"Saved {len(findings)} finding(s).")
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        logger.exception("Scan %s failed", scan_id)
        scan = db.session.get(Scan, scan_id)
        if scan is not None:
            scan.status = "failed"
            scan.completed_at = utcnow()
            db.session.commit()
        registry.log(scan_id, f"Scan failed: {exc}")
        registry.finish(scan_id, status="failed")
