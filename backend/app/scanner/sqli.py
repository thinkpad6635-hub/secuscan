"""SQL injection checks (non-destructive).

Techniques used:

1. Error-based: send quote probes and look for database error messages in
   the response (normal scans try `'` and `"`; heavy scans also try the
   bracketed variants `')` and `")` for inputs inside function calls).
2. Boolean differential: compare `AND 1=1` (should look like the normal page)
   with `AND 1=2` (should look different when the input reaches the query).
   Heavy scans add a second pair with quoted strings (`AND '1'='1` /
   `AND '1'='2`) for string-typed parameters.

Responses are compared by content similarity, not just length, so a page
that changes length for unrelated reasons (timestamps, adverts) does not
raise a false alarm. No UNION queries, no time delays, no data extraction.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from .base import RawFinding
from .crawler import (
    BudgetExceeded,
    Form,
    ResponseData,
    ScanContext,
    http_request,
)

ERROR_PATTERNS = [
    re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    re.compile(r"sqlstate\[", re.IGNORECASE),
    re.compile(r"sqlite3\.operationalerror", re.IGNORECASE),
    re.compile(r"unclosed quotation mark", re.IGNORECASE),
    re.compile(r"pg_query\(\)", re.IGNORECASE),
    re.compile(r"quoted string not properly terminated", re.IGNORECASE),
    re.compile(r"microsoft ole db provider for sql server", re.IGNORECASE),
    re.compile(r"syntax error at or near", re.IGNORECASE),
    re.compile(r"mysql_fetch", re.IGNORECASE),
    re.compile(r"warning:\s+mysql", re.IGNORECASE),
    re.compile(r"\bORA-\d{5}\b"),
    re.compile(r"sqlite3\.operationalerror|sqlite3\.databaseerror", re.IGNORECASE),
    re.compile(r"supplied argument is not a valid (mysql|postgresql|sqlite)", re.IGNORECASE),
    re.compile(r"mysql_(select_db|query|fetch\w*)\s*\(", re.IGNORECASE),
    re.compile(r"pg_(query|prepare|exec)\s*\(", re.IGNORECASE),
    re.compile(r"\[microsoft\]\[odbc", re.IGNORECASE),
    re.compile(r"odbc.*driver", re.IGNORECASE),
    re.compile(r"jdbc.*exception|com\.mysql\.jdbc|java\.sql\.sqlexception", re.IGNORECASE),
    re.compile(r"unclosed\s+.*quotation|unterminated quoted string", re.IGNORECASE),
    re.compile(r"syntax error.*(postgresql|sqlite|mysql)", re.IGNORECASE),
]

# Quote probes tried by every scan, plus bracketed ones for heavy scans.
ERROR_PROBES = ["'", '"']
HEAVY_ERROR_PROBES = ["')", '")', "\\'"]

# Boolean pairs: (true payload suffix, false payload suffix).
BOOLEAN_PAIRS = [(" AND 1=1", " AND 1=2")]
HEAVY_BOOLEAN_PAIRS = [(" AND '1'='1", " AND '1'='2")]

_SIMILAR_RATIO = 0.85
_DIFFERENT_RATIO = 0.70


@dataclass
class _Target:
    kind: str  # "param" or "form"
    url: str
    name: str
    baseline_value: str = "1"
    form: Form | None = None
    base_values: dict | None = None


def _has_error(text: str) -> bool:
    return any(pattern.search(text) for pattern in ERROR_PATTERNS)


def _set_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qs(parts.query, keep_blank_values=True)
    query[name] = [value]
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path or "/", urlencode(query, doseq=True), "")
    )


def _send(ctx: ScanContext, target: _Target, value: str) -> ResponseData | None:
    try:
        if target.kind == "param":
            url = _set_param(target.url, target.name, value)
            return http_request(
                ctx.session,
                "GET",
                url,
                budget=ctx.budget,
                allow_local=ctx.allow_local,
            )
        form = target.form
        values = dict(target.base_values or {})
        values[target.name] = value
        if form.method == "post":
            return http_request(
                ctx.session,
                "POST",
                form.action,
                data=values,
                budget=ctx.budget,
                allow_local=ctx.allow_local,
            )
        url = form.action + ("&" if "?" in form.action else "?") + urlencode(values)
        return http_request(
            ctx.session, "GET", url, budget=ctx.budget, allow_local=ctx.allow_local
        )
    except BudgetExceeded:
        raise
    except Exception:  # noqa: BLE001 - one bad target must never stop the scan
        return None


def _build_targets(ctx: ScanContext) -> list[_Target]:
    targets: list[_Target] = []
    for param in ctx.params:
        current = parse_qs(urlsplit(param.url).query).get(param.name, ["1"])
        targets.append(
            _Target(
                kind="param",
                url=param.url,
                name=param.name,
                baseline_value=current[0] if current else "1",
            )
        )
    for form in ctx.forms:
        for field in form.inputs:
            base_values = {name: "1" for name in form.inputs}
            targets.append(
                _Target(
                    kind="form",
                    url=form.action,
                    name=field,
                    form=form,
                    base_values=base_values,
                )
            )
    return targets


def _content_ratio(a: ResponseData, b: ResponseData) -> float:
    """How alike two responses are (1.0 = identical), ignoring our own probe."""
    text_a = a.text or ""
    text_b = b.text or ""
    if not text_a and not text_b:
        return 1.0
    # Cap the work on very large pages; the first bytes are what differ.
    return difflib.SequenceMatcher(None, text_a[:20000], text_b[:20000]).ratio()


def _materially_different(a: ResponseData, b: ResponseData) -> bool:
    if a.status != b.status:
        return True
    return _content_ratio(a, b) < _DIFFERENT_RATIO


def _similar(a: ResponseData, b: ResponseData) -> bool:
    if a.status != b.status:
        return False
    return _content_ratio(a, b) >= _SIMILAR_RATIO


def check(ctx: ScanContext) -> list[RawFinding]:
    """Run the SQL injection checks and return any findings."""
    deep = getattr(ctx, "deep", False)
    probes = ERROR_PROBES + (HEAVY_ERROR_PROBES if deep else [])
    pairs = BOOLEAN_PAIRS + (HEAVY_BOOLEAN_PAIRS if deep else [])
    findings: list[RawFinding] = []
    for target in _build_targets(ctx):
        if ctx.budget.remaining < 3:
            break
        try:
            baseline = _send(ctx, target, target.baseline_value)
            if baseline is None:
                continue

            error_hit = False
            for probe in probes:
                if ctx.budget.remaining < 1:
                    break
                response = _send(ctx, target, target.baseline_value + probe)
                if response is not None and _has_error(response.text):
                    error_hit = True
                    break
            if error_hit:
                findings.append(_finding(target, "database error messages"))
                continue

            for true_suffix, false_suffix in pairs:
                if ctx.budget.remaining < 2:
                    break
                true_resp = _send(ctx, target, target.baseline_value + true_suffix)
                false_resp = _send(ctx, target, target.baseline_value + false_suffix)
                if (
                    true_resp
                    and false_resp
                    and _similar(true_resp, baseline)
                    and _materially_different(false_resp, baseline)
                ):
                    findings.append(_finding(target, "boolean response difference"))
                    break
        except BudgetExceeded:
            break
    return _dedupe(findings)


def _finding(target: _Target, evidence: str) -> RawFinding:
    where = "form field" if target.kind == "form" else "parameter"
    return RawFinding(
        vuln_type="SQL Injection",
        severity="critical",
        location=f"{target.url} ({where}: {target.name})",
        description=(
            f"Input in the {where} '{target.name}' looks like it reaches a SQL query "
            f"(detected by {evidence}). An attacker could change the query and read "
            "or modify database data."
        ),
    )


def _dedupe(findings: list[RawFinding]) -> list[RawFinding]:
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.vuln_type, finding.location)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique
