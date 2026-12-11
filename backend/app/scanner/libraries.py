"""Outdated JavaScript library detection.

The scanner looks at `<script src="...">` file names and inline version
comments, then compares the version with a small offline database
(`vuln_db.json`). Versions are compared numerically, never as strings.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from bs4 import BeautifulSoup

from .base import RawFinding, severity_rank
from .crawler import ScanContext

DB_PATH = Path(__file__).with_name("vuln_db.json")

VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


@lru_cache(maxsize=1)
def load_database() -> dict:
    """Read the offline vulnerability database from disk (cached after first read)."""
    with DB_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def parse_version(text: str) -> tuple[int, int, int] | None:
    """Turn a version string such as '1.8.3' (or '1.8') into a comparable tuple."""
    match = VERSION_RE.search(text or "")
    if match:
        return tuple(int(part) for part in match.groups())
    short = re.search(r"\b(\d+)\.(\d+)\b", text or "")
    if short:
        return (int(short.group(1)), int(short.group(2)), 0)
    return None


def compare_versions(a: tuple[int, int, int], b: tuple[int, int, int]) -> int:
    """Return -1 if a < b, 0 if equal, 1 if a > b."""
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def _extract_version(name: str, text: str) -> str | None:
    """Find a version for a library in a URL or inline script text."""
    patterns = {
        "jquery": [
            r"jquery[-.v/]?(\d+\.\d+\.\d+)",
            r"jquery(?:\s+javascript\s+library)?\s+v(\d+\.\d+\.\d+)",
            r"jquery[/@](\d+\.\d+\.\d+)",
            r"jquery(?:\.min)?\.js\?v=(\d+\.\d+\.\d+)",
            r"jquery[-._](\d+\.\d+)(?![\d.])",
        ],
        "bootstrap": [
            r"bootstrap[-.v/]?(\d+\.\d+\.\d+)",
            r"bootstrap\s+v(\d+\.\d+\.\d+)",
            r"bootstrap[/@](\d+\.\d+\.\d+)",
            r"bootstrap(?:\.min)?\.js\?v=(\d+\.\d+\.\d+)",
            r"bootstrap[-._](\d+\.\d+)(?![\d.])",
        ],
        "lodash": [
            r"lodash[-.v/]?(\d+\.\d+\.\d+)",
            r"lodash\s+v(\d+\.\d+\.\d+)",
            r"lodash[/@](\d+\.\d+\.\d+)",
            r"lodash(?:\.min)?\.js\?v=(\d+\.\d+\.\d+)",
        ],
        "moment": [
            r"moment[-.v/]?(\d+\.\d+\.\d+)",
            r"moment\.js\s+(\d+\.\d+\.\d+)",
            r"moment[/@](\d+\.\d+\.\d+)",
            r"moment(?:\.min)?\.js\?v=(\d+\.\d+\.\d+)",
        ],
        "angularjs": [
            r"angular(?:js)?[-.v/]?(\d+\.\d+\.\d+)",
            r"angular\s+v(\d+\.\d+\.\d+)",
            r"angular(?:js)?[/@](\d+\.\d+\.\d+)",
            r"angular(?:js)?(?:\.min)?\.js\?v=(\d+\.\d+\.\d+)",
            r"angular(?:js)?[-._](\d+\.\d+)(?![\d.])",
        ],
    }
    for pattern in patterns.get(name, []):
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def detect_libraries(page_text: str, page_url: str) -> dict[str, str]:
    """Return {library_name: version} found on one page."""
    soup = BeautifulSoup(page_text, "html.parser")
    found: dict[str, str] = {}
    db_names = {lib["name"] for lib in load_database()["libraries"]}

    candidates = []
    for script in soup.find_all("script"):
        inline = script.string or ""
        candidates.append(f"{script.get('src') or ''} {inline}")
    for link in soup.find_all("link", href=True):
        candidates.append(link.get("href") or "")
    for haystack in candidates:
        haystack = f"{haystack} {page_url}"
        lowered = haystack.lower()
        for name in db_names:
            if name not in lowered and not (
                name == "angularjs" and "angular" in lowered
            ):
                continue
            version = _extract_version(name, haystack)
            if version and name not in found:
                found[name] = version
    return found


def _matching_rule(rules: list[dict], version: tuple[int, int, int]):
    matches = []
    for rule in rules:
        below = parse_version(rule.get("below", "")) if rule.get("below") else None
        minimum = parse_version(rule.get("min", "")) if rule.get("min") else None
        if below is not None and compare_versions(version, below) >= 0:
            continue
        if minimum is not None and compare_versions(version, minimum) < 0:
            continue
        matches.append(rule)
    if not matches:
        return None
    matches.sort(key=lambda r: severity_rank(r.get("severity", "low")))
    return matches[0]


def check(ctx: ScanContext) -> list[RawFinding]:
    """Report one finding per outdated library/version combination."""
    database = load_database()
    by_name = {lib["name"]: lib for lib in database["libraries"]}
    findings: list[RawFinding] = []
    seen: set[tuple[str, str]] = set()

    for page in ctx.pages:
        for name, version_text in detect_libraries(page.text, page.url).items():
            library = by_name.get(name)
            if library is None:
                continue
            version = parse_version(version_text)
            if version is None:
                continue
            rule = _matching_rule(library["rules"], version)
            if rule is None:
                continue
            key = (library["display"], version_text)
            if key in seen:
                continue
            seen.add(key)

            cve_text = ", ".join(rule.get("cve", [])) or "no CVE (end-of-life software)"
            findings.append(
                RawFinding(
                    vuln_type="Outdated Library",
                    severity=rule.get("severity", "medium"),
                    location=page.url,
                    description=(
                        f"{library['display']} {version_text} is outdated. Known risk: "
                        f"{rule.get('class', 'security issue')} ({cve_text}). "
                        f"Verify at {rule.get('verify_at', 'NVD')} and upgrade."
                    ),
                )
            )
    return findings
