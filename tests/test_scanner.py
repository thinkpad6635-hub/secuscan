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


# ---------------------------------------------------------------------------
# Improved module checks (unit-level, no network needed)
# ---------------------------------------------------------------------------

def _ctx(base_url, page):
    from backend.app.scanner.crawler import Page, ScanContext, build_session

    return ScanContext(
        base_url=base_url,
        session=build_session(),
        pages=[page],
        allow_local=True,
    )


def _page(url, headers=None, text="<html><body>hi</body></html>", cookies=None):
    from backend.app.scanner.crawler import Page

    return Page(
        url=url,
        status=200,
        headers={k.lower(): v for k, v in (headers or {}).items()},
        text=text,
        set_cookie=cookies or [],
    )


def test_headers_flags_weak_csp_and_short_hsts():
    page = _page(
        "https://example.com/",
        headers={
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
            "Strict-Transport-Security": "max-age=3600",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        },
    )
    types = {f.vuln_type for f in headers.check(_ctx("https://example.com/", page))}
    assert "Weak Content-Security-Policy" in types
    assert "Weak Strict-Transport-Security" in types
    assert "Missing Content-Security-Policy" not in types
    assert "Missing Strict-Transport-Security" not in types


def test_headers_flags_samesite_none_without_secure_and_prefix_violations():
    cookies = [
        "session=abc; Path=/; SameSite=None",
        "__Host-token=abc; Path=/",
        "__Secure-id=xyz; Path=/; HttpOnly; SameSite=Lax",
    ]
    page = _page("https://example.com/", cookies=cookies)
    findings = [f for f in headers.check(_ctx("https://example.com/", page)) if f.vuln_type == "Insecure Cookie Flags"]
    descriptions = " ".join(f.description for f in findings)
    assert "SameSite=None" in descriptions
    assert "__Host-" in descriptions
    assert "__Secure-" in descriptions


def test_headers_flags_mixed_content_on_https_only():
    text = '<html><script src="http://cdn.example.com/x.js"></script></html>'
    page = _page("https://example.com/", text=text)
    types = {f.vuln_type for f in headers.check(_ctx("https://example.com/", page))}
    assert "Mixed Content" in types

    http_page = _page("http://127.0.0.1/", text=text)
    http_types = {f.vuln_type for f in headers.check(_ctx("http://127.0.0.1/", http_page))}
    assert "Mixed Content" not in http_types


def test_headers_clean_config_has_no_weak_findings():
    page = _page(
        "https://example.com/",
        headers={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        },
        cookies=["session=abc; Secure; HttpOnly; SameSite=Lax; Path=/"],
    )
    types = {f.vuln_type for f in headers.check(_ctx("https://example.com/", page))}
    assert types == set()


def test_xss_reflection_context_classification():
    payload = "secuscanabc\"'<x>"
    script_page = f"<html><script>var q = '{payload}';</script></html>"
    attr_page = f'<html><input value="{payload}"></html>'
    text_page = f"<html><body>{payload}</body></html>"
    assert "script" in xss.reflection_context(script_page, payload)
    assert "attribute" in xss.reflection_context(attr_page, payload)
    assert "plain page text" in xss.reflection_context(text_page, payload)


def test_sqli_error_patterns_cover_more_databases():
    assert sqli._has_error("... sqlite3.OperationalError: near \"'\": syntax error")
    assert sqli._has_error("pg_query(): Query failed: error near '''")
    assert sqli._has_error("ORA-00933: SQL command not properly ended")
    assert not sqli._has_error("a perfectly ordinary results page")


def test_libraries_detect_cdn_path_and_query_versions():
    cdn = '<html><script src="https://cdn.example.com/jquery/1.12.4/jquery.min.js"></script></html>'
    assert libraries.detect_libraries(cdn, "https://example.com/") == {"jquery": "1.12.4"}

    query = '<html><script src="/js/bootstrap.min.js?v=3.3.7"></script></html>'
    assert libraries.detect_libraries(query, "https://example.com/") == {"bootstrap": "3.3.7"}

    npm = '<html><script src="https://cdn.example.com/lodash@4.17.20/lodash.min.js"></script></html>'
    assert libraries.detect_libraries(npm, "https://example.com/") == {"lodash": "4.17.20"}


def test_engine_reports_progress_to_100(app, vulnerable_server):
    events = []
    run_scan(vulnerable_server, lambda key, pct, msg: events.append((key, pct)))
    assert events
    assert events[-1] == ("done", 100)
    percentages = [pct for _, pct in events]
    assert percentages == sorted(percentages)
