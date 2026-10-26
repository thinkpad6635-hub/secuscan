"""Tests for the scanning engine, its modules and the SSRF guard."""

import pytest

from backend.app.scanner import headers, libraries, sqli, xss
from backend.app.scanner.crawler import (
    RequestBudget,
    build_session,
    crawl,
    http_request,
)
from backend.app.scanner.engine import run_scan
from backend.app.scanner.targets import TargetNotAllowed, validate_target


# ---------------------------------------------------------------------------
# SSRF guard
# ---------------------------------------------------------------------------

def test_blocks_cloud_metadata_address():
    with pytest.raises(TargetNotAllowed):
        validate_target("http://169.254.169.254/latest/meta-data/", allow_local=False)


def test_blocks_private_address():
    with pytest.raises(TargetNotAllowed):
        validate_target("http://10.0.0.1/", allow_local=False)


def test_blocks_credentials_in_url():
    with pytest.raises(TargetNotAllowed):
        validate_target("http://user:pass@127.0.0.1/")


def test_blocks_non_http_schemes():
    with pytest.raises(TargetNotAllowed):
        validate_target("file:///etc/passwd")


def test_allows_local_when_enabled():
    assert validate_target("http://127.0.0.1:5000/", allow_local=True).startswith(
        "http://127.0.0.1:5000/"
    )


def test_ipv6_host_keeps_its_brackets():
    assert validate_target("http://[::1]:5000/", allow_local=True) == (
        "http://[::1]:5000/"
    )


def test_rejects_overlong_target_url():
    with pytest.raises(TargetNotAllowed, match="too long"):
        validate_target("http://127.0.0.1/" + "a" * 300, allow_local=True)


def test_redirect_target_is_revalidated(vulnerable_server):
    session = build_session()
    budget = RequestBudget(max_requests=5)
    with pytest.raises(TargetNotAllowed):
        http_request(
            session,
            "GET",
            vulnerable_server + "redirect?to=file:///etc/passwd",
            budget=budget,
            allow_local=True,
        )


# ---------------------------------------------------------------------------
# Version comparison
# ---------------------------------------------------------------------------

def test_version_parsing_and_comparison():
    assert libraries.parse_version("1.8.3") == (1, 8, 3)
    assert libraries.parse_version("not-a-version") is None
    assert libraries.compare_versions((1, 8, 3), (3, 5, 0)) == -1
    assert libraries.compare_versions((3, 5, 0), (3, 5, 0)) == 0
    assert libraries.compare_versions((4, 0, 0), (3, 5, 0)) == 1


# ---------------------------------------------------------------------------
# Crawler and budget
# ---------------------------------------------------------------------------

def test_crawler_collects_pages_forms_and_params(app, vulnerable_server):
    ctx = crawl(vulnerable_server, allow_local=True)
    assert len(ctx.pages) >= 3
    assert any(form.inputs for form in ctx.forms)
    assert any(param.name == "q" for param in ctx.params)


def test_budget_stops_the_crawl(app, vulnerable_server):
    budget = RequestBudget(max_requests=2)
    ctx = crawl(vulnerable_server, allow_local=True, budget=budget)
    assert ctx.budget.used <= 2
    assert len(ctx.pages) <= 2


# ---------------------------------------------------------------------------
# Modules: positive cases
# ---------------------------------------------------------------------------

def test_sqli_finds_injection(app, vulnerable_server):
    ctx = crawl(vulnerable_server, allow_local=True)
    findings = sqli.check(ctx)
    assert any(f.vuln_type == "SQL Injection" for f in findings)


def test_xss_finds_reflection(app, vulnerable_server):
    ctx = crawl(vulnerable_server, allow_local=True)
    findings = xss.check(ctx)
    assert any(f.vuln_type == "Reflected XSS" for f in findings)


def test_headers_finds_missing_protections(app, vulnerable_server):
    ctx = crawl(vulnerable_server, allow_local=True)
    types = {f.vuln_type for f in headers.check(ctx)}
    assert "Missing Content-Security-Policy" in types
    assert "Missing X-Frame-Options" in types
    assert "Insecure Cookie Flags" in types
    assert "Server Version Disclosure" in types


def test_libraries_finds_old_jquery(app, vulnerable_server):
    ctx = crawl(vulnerable_server, allow_local=True)
    findings = libraries.check(ctx)
    assert any(
        f.vuln_type == "Outdated Library" and "jQuery" in f.description
        for f in findings
    )


# ---------------------------------------------------------------------------
# Modules: negative cases (no false positives)
# ---------------------------------------------------------------------------

def test_no_false_positives_on_safe_app(app, safe_server):
    ctx = crawl(safe_server, allow_local=True)
    assert sqli.check(ctx) == []
    assert xss.check(ctx) == []
    assert headers.check(ctx) == []
    assert libraries.check(ctx) == []


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

def test_engine_full_run_finds_all_four_categories(app, vulnerable_server):
    findings = run_scan(vulnerable_server)
    types = {finding.vuln_type for finding in findings}
    assert "SQL Injection" in types
    assert "Reflected XSS" in types
    assert "Missing Content-Security-Policy" in types
    assert "Outdated Library" in types
    for finding in findings:
        assert finding.severity in {"critical", "high", "medium", "low"}


def test_engine_reports_progress_to_100(app, vulnerable_server):
    events = []
    run_scan(vulnerable_server, lambda key, pct, msg: events.append((key, pct)))
    assert events
    assert events[-1] == ("done", 100)
    percentages = [pct for _, pct in events]
    assert percentages == sorted(percentages)
