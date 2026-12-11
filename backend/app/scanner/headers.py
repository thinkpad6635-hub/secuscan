"""Security header and cookie checks.

We inspect the response headers from the site's start page once and report
missing protections per site rather than per page. Beyond "is the header
there?", we also grade headers that *are* sent: a CSP that allows
unsafe-inline/unsafe-eval barely protects anything, a one-hour HSTS
max-age is effectively no HSTS, session-like cookies get stricter flag
rules (including the `__Host-`/`__Secure-` prefixes and `SameSite=None`
without `Secure`), and HTTPS pages loading HTTP subresources are flagged
as mixed content.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

# Cookie names that look like session/auth tokens and deserve strict flags.
SESSION_LIKE = re.compile(
    r"(session|sess|sid|auth|token|jwt|csrf|remember|login)", re.IGNORECASE
)
HSTS_MIN_MAX_AGE = 31536000  # one year, the value security guides recommend

from .base import RawFinding
from .crawler import ScanContext


def _cookie_flags(raw: str) -> tuple[str, set[str]]:
    """Return (cookie name, lower-cased attribute flags) for a Set-Cookie value."""
    name = raw.split("=", 1)[0].strip()
    attributes = {part.strip().lower() for part in raw.split(";") if part.strip()}
    return name, attributes


def _csp_directives(csp: str) -> dict[str, str]:
    """Parse a CSP header into {directive: value}."""
    directives: dict[str, str] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = " ".join(tokens[1:]).lower()
    return directives


def _weak_csp_tokens(csp: str) -> list[str]:
    """Dangerous script-source keywords in the effective script policy."""
    directives = _csp_directives(csp)
    script_src = directives.get("script-src", directives.get("default-src", ""))
    weak = []
    for token in ("'unsafe-inline'", "'unsafe-eval'", "*"):
        if token == "*" and "*" in script_src.split():
            weak.append("a wildcard (*) source")
        elif token in script_src:
            weak.append(token)
    return weak


def _mixed_content_urls(page) -> list[str]:
    """HTTP subresource URLs loaded by an HTTPS page."""
    soup = BeautifulSoup(page.text or "", "html.parser")
    urls: list[str] = []
    for tag, attr in (("script", "src"), ("link", "href"), ("img", "src"), ("iframe", "src")):
        for element in soup.find_all(tag, **{attr: True}):
            url = element.get(attr) or ""
            if url.lower().startswith("http://"):
                urls.append(url)
    return urls


def _hsts_max_age(value: str) -> int | None:
    match = re.search(r"max-age\s*=\s*(\d+)", value or "", re.IGNORECASE)
    return int(match.group(1)) if match else None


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
    else:
        weak = _weak_csp_tokens(csp)
        if weak:
            findings.append(
                RawFinding(
                    vuln_type="Weak Content-Security-Policy",
                    severity="medium",
                    location=base,
                    description=(
                        "A Content-Security-Policy is sent, but it allows "
                        f"{', '.join(weak)} in script sources. Those keywords switch "
                        "off much of the protection a CSP is meant to give against "
                        "injected script."
                    ),
                )
            )

    if not headers.get("permissions-policy") and not headers.get(
        "feature-policy"
    ):
        findings.append(
            RawFinding(
                vuln_type="Missing Permissions-Policy",
                severity="low",
                location=base,
                description=(
                    "No Permissions-Policy header was sent, so powerful browser "
                    "features (camera, microphone, geolocation, payments) are not "
                    "explicitly restricted for this site or its embedded frames."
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

    hsts = headers.get("strict-transport-security", "")
    if scheme == "https" and not hsts:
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
    elif scheme == "https" and hsts:
        max_age = _hsts_max_age(hsts)
        problems = []
        if max_age is None:
            problems.append("it has no max-age value")
        elif max_age < HSTS_MIN_MAX_AGE:
            problems.append(
                f"its max-age is only {max_age} seconds (a year or more is recommended)"
            )
        if "includesubdomains" not in hsts.replace(" ", "").lower():
            problems.append("it does not include subdomains (includeSubDomains)")
        if problems:
            findings.append(
                RawFinding(
                    vuln_type="Weak Strict-Transport-Security",
                    severity="low",
                    location=base,
                    description=(
                        "HSTS is sent but is too weak to rely on: "
                        + "; ".join(problems)
                        + ". Browsers can be downgraded to HTTP again once the "
                        "short policy expires."
                    ),
                )
            )

    xcto = headers.get("x-content-type-options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        findings.append(
            RawFinding(
                vuln_type="Missing X-Content-Type-Options",
                severity="low",
                location=base,
                description=(
                    f"X-Content-Type-Options is sent as '{xcto.strip()}' instead of "
                    "'nosniff', so browsers may still MIME-sniff responses."
                ),
            )
        )

    referrer = headers.get("referrer-policy", "")
    if referrer and referrer.strip().lower() == "unsafe-url":
        findings.append(
            RawFinding(
                vuln_type="Missing Referrer-Policy",
                severity="low",
                location=base,
                description=(
                    "Referrer-Policy is set to 'unsafe-url', which sends the full "
                    "page URL (including query strings) to other sites. Use "
                    "no-referrer or strict-origin-when-cross-origin instead."
                ),
            )
        )

    if scheme == "https":
        mixed = _mixed_content_urls(page)
        for url in mixed[:3]:
            findings.append(
                RawFinding(
                    vuln_type="Mixed Content",
                    severity="medium",
                    location=url,
                    description=(
                        "This HTTPS page loads a resource over plain HTTP. Browsers "
                        "may block it or warn users, and the HTTP resource can be "
                        "tampered with on the network."
                    ),
                )
            )

    reported_cookies: set[str] = set()
    for raw in page.set_cookie:
        name, attributes = _cookie_flags(raw)
        attr_names = {a.split("=")[0] for a in attributes}
        missing = []
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if "samesite" not in attr_names:
            missing.append("SameSite")
        if scheme == "https" and "secure" not in attributes:
            missing.append("Secure")
        # SameSite=None is only valid together with Secure; without it
        # browsers reject the cookie and it gives a false sense of safety.
        samesite_value = next(
            (a.split("=", 1)[1] for a in attributes if a.startswith("samesite=")),
            "",
        )
        if samesite_value.strip('"').lower() == "none" and "secure" not in attributes:
            missing.append("Secure (required with SameSite=None)")
        # Prefix promises: __Secure- needs Secure, __Host- also needs
        # Path=/ and no Domain attribute.
        lowered_name = name.lower()
        if lowered_name.startswith("__secure-") and "secure" not in attributes:
            missing.append("Secure (promised by the __Secure- prefix)")
        if lowered_name.startswith("__host-"):
            if "secure" not in attributes:
                missing.append("Secure (promised by the __Host- prefix)")
            if "domain" in attr_names:
                missing.append("no Domain attribute (promised by the __Host- prefix)")
            if not any(a.replace(" ", "") == "path=/" for a in attributes):
                missing.append("Path=/ (promised by the __Host- prefix)")
        if SESSION_LIKE.search(name) and "httponly" not in attributes:
            missing.append("HttpOnly (important for a session-like cookie)")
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
    powered_by = headers.get("x-powered-by", "")
    if powered_by or re.search(r"\d", server):
        exposed = []
        if server:
            exposed.append(f"Server: {server.strip()[:60]}")
        if powered_by:
            exposed.append(f"X-Powered-By: {powered_by.strip()[:60]}")
        findings.append(
            RawFinding(
                vuln_type="Server Version Disclosure",
                severity="low",
                location=base,
                description=(
                    "The response exposes server or framework version information "
                    f"({'; '.join(exposed)}), which helps an attacker match known "
                    "vulnerabilities to this exact software."
                ),
            )
        )

    return findings
