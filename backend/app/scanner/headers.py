"""Security header and cookie checks.

We inspect the response headers from the site's start page once and report
missing protections per site rather than per page.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .base import RawFinding
from .crawler import ScanContext


def _cookie_flags(raw: str) -> tuple[str, set[str]]:
    """Return (cookie name, lower-cased attribute flags) for a Set-Cookie value."""
    name = raw.split("=", 1)[0].strip()
    attributes = {part.strip().lower() for part in raw.split(";") if part.strip()}
    return name, attributes


def check(ctx: ScanContext) -> list[RawFinding]:
    """Check headers, cookies and version disclosure on the start page."""
    if not ctx.pages:
        return []

    page = ctx.pages[0]
    headers = page.headers
    base = ctx.base_url
    scheme = urlsplit(base).scheme
    csp = headers.get("content-security-policy", "")
    findings: list[RawFinding] = []

    if not csp:
        findings.append(
            RawFinding(
                vuln_type="Missing Content-Security-Policy",
                severity="medium",
                location=base,
                description=(
                    "No Content-Security-Policy header was sent. A CSP limits which "
                    "scripts and resources a page may load and reduces the impact of XSS."
                ),
            )
        )

    if not headers.get("x-frame-options") and "frame-ancestors" not in csp.lower():
        findings.append(
            RawFinding(
                vuln_type="Missing X-Frame-Options",
                severity="medium",
                location=base,
                description=(
                    "The page can be embedded in a frame on another site, which makes "
                    "clickjacking attacks possible."
                ),
            )
        )

    if not headers.get("x-content-type-options"):
        findings.append(
            RawFinding(
                vuln_type="Missing X-Content-Type-Options",
                severity="low",
                location=base,
                description=(
                    "Without 'X-Content-Type-Options: nosniff' browsers may guess a "
                    "file's type and treat uploaded content as a script."
                ),
            )
        )

    if not headers.get("referrer-policy"):
        findings.append(
            RawFinding(
                vuln_type="Missing Referrer-Policy",
                severity="low",
                location=base,
                description=(
                    "No Referrer-Policy header was sent, so full URLs may leak to other "
                    "sites through the Referer header."
                ),
            )
        )

    if scheme == "https" and not headers.get("strict-transport-security"):
        findings.append(
            RawFinding(
                vuln_type="Missing Strict-Transport-Security",
                severity="medium",
                location=base,
                description=(
                    "HSTS is missing, so a browser could be downgraded from HTTPS to "
                    "HTTP on a hostile network."
                ),
            )
        )

    reported_cookies: set[str] = set()
    for raw in page.set_cookie:
        name, attributes = _cookie_flags(raw)
        missing = []
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if "samesite" not in {a.split("=")[0] for a in attributes}:
            missing.append("SameSite")
        if scheme == "https" and "secure" not in attributes:
            missing.append("Secure")
        if missing and name not in reported_cookies:
            reported_cookies.add(name)
            findings.append(
                RawFinding(
                    vuln_type="Insecure Cookie Flags",
                    severity="medium",
                    location=f"{base} (cookie: {name})",
                    description=(
                        f"The cookie '{name}' is missing these flags: "
                        f"{', '.join(missing)}. That makes it easier to steal or send "
                        "from another site."
                    ),
                )
            )

    server = headers.get("server", "")
    if headers.get("x-powered-by") or re.search(r"\d", server):
        findings.append(
            RawFinding(
                vuln_type="Server Version Disclosure",
                severity="low",
                location=base,
                description=(
                    "The response exposes server or framework version information "
                    "(Server or X-Powered-By header), which helps an attacker match "
                    "known vulnerabilities."
                ),
            )
        )

    return findings
