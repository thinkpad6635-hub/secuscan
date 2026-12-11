"""Scan engine: crawl once, run four modules, return sorted findings.

`run_scan` is the only function the rest of the app needs. It reports progress
through a callback with the module keys `crawl`, `sqli`, `xss`, `headers`,
`cve` and finishes at 100%.
"""

from __future__ import annotations

from typing import Callable

from flask import current_app

from . import headers, libraries, sqli, xss
from .base import RawFinding, severity_rank
from .crawler import (
    HEAVY_MAX_PAGES,
    HEAVY_MAX_REQUESTS,
    MAX_PAGES,
    MAX_REQUESTS,
    BudgetExceeded,
    RequestBudget,
    ScanFailed,
    crawl,
)
from .targets import TargetNotAllowed

ProgressCallback = Callable[[str, int, str], None]

MODULES = [
    ("sqli", 25, 50, "SQL injection", sqli.check),
    ("xss", 50, 70, "Reflected XSS", xss.check),
    ("headers", 70, 85, "Security headers", headers.check),
    ("cve", 85, 95, "Outdated libraries", libraries.check),
]


def _noop(module: str, percent: int, message: str) -> None:
    return None


def run_scan(
    target_url: str,
    on_progress: ProgressCallback | None = None,
    scan_type: str = "normal",
) -> list[RawFinding]:
    """Scan one URL and return de-duplicated findings sorted by severity.

    `scan_type="heavy"` crawls more pages with a larger request budget and
    lets each module run its extra probes. The hard caps still apply.
    """
    progress = on_progress or _noop
    try:
        allow_local = bool(current_app.config.get("ALLOW_LOCAL_TARGETS", True))
    except RuntimeError:
        allow_local = True

    heavy = scan_type == "heavy"
    progress(
        "crawl",
        0,
        f"Starting {'heavy ' if heavy else ''}scan of {target_url}",
    )
    budget = RequestBudget(
        max_requests=HEAVY_MAX_REQUESTS if heavy else MAX_REQUESTS
    )
    try:
        ctx = crawl(
            target_url,
            allow_local=allow_local,
            budget=budget,
            on_progress=progress,
            deep=heavy,
            max_pages=HEAVY_MAX_PAGES if heavy else MAX_PAGES,
        )
    except TargetNotAllowed as exc:
        raise ScanFailed(str(exc)) from exc

    progress("crawl", 25, f"Crawled {len(ctx.pages)} page(s), found {len(ctx.forms)} form(s)")

    findings: list[RawFinding] = []
    for key, start, end, label, module in MODULES:
        if budget.remaining <= 0:
            progress(key, end, "Skipped: request budget reached")
            continue
        progress(key, start, f"Checking {label.lower()}")
        try:
            findings.extend(module(ctx))
        except BudgetExceeded:
            progress(key, end, f"{label} stopped: request budget reached")
            continue
        except Exception as exc:  # noqa: BLE001 - a module must not kill the scan
            progress(key, end, f"{label} failed: {exc}")
            continue
        progress(key, end, f"{label} finished")

    unique = _dedupe(findings)
    unique.sort(key=lambda finding: (severity_rank(finding.severity), finding.vuln_type))
    progress("done", 100, f"Scan complete: {len(unique)} finding(s)")
    return unique


def _dedupe(findings: list[RawFinding]) -> list[RawFinding]:
    seen: set[tuple[str, str]] = set()
    unique: list[RawFinding] = []
    for finding in findings:
        key = (finding.vuln_type, finding.location)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
