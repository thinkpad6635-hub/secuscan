# Phase 3 — The scanning engine (the core of the project)

## Interfaces
```python
@dataclass
class RawFinding:
    vuln_type: str   # canonical string from AGENTS.md
    severity: str    # critical|high|medium|low
    location: str
    description: str

class ScanContext:   # built by the crawler, shared by all modules
    base_url: str; session: requests.Session; pages: list   # url, status, headers, text, cookies
    forms: list; params: list; budget: RequestBudget

def run_scan(target_url: str, on_progress: Callable[[str, int, str], None]) -> list[RawFinding]
```
`on_progress(module_key, percent, message)` is called as each module starts and finishes, with
keys `crawl`, `sqli`, `xss`, `headers`, `cve`. Every module exposes `check(ctx) -> list[RawFinding]`.

## Tasks
1. `scanner/targets.py`: SSRF guard exactly as in AGENTS.md. `validate_target(url) -> normalized url`
   raises `TargetNotAllowed` with a human-readable reason. Re-validate on every redirect.
2. `scanner/crawler.py`: fetch the start page, collect same-origin links (depth 1, max 15 pages),
   forms (action, method, input names) and URL query parameters. Enforce the request budget,
   timeout, size cap, User-Agent and delay from AGENTS.md. Never follow redirects off-origin.
3. `scanner/sqli.py`: for each GET parameter and form field, send a single-quote and a
   double-quote probe and look for database error signatures (MySQL, PostgreSQL, SQLite, MSSQL,
   Oracle: e.g. "You have an error in your SQL syntax", "SQLSTATE[", "sqlite3.OperationalError",
   "ORA-" followed by 5 digits, "Unclosed quotation mark", "pg_query()"). Also a boolean
   differential: compare responses for `AND 1=1` vs `AND 1=2` and flag only when the 1=1 response
   matches the baseline and the 1=2 response differs materially. Report once per (url, param).
   No UNION, no sleeps, no data extraction.
4. `scanner/xss.py`: inject an inert unique marker such as `secuscan<random8>"'<x>` into each
   parameter and field and check whether it is reflected with `<` or the quote unescaped. Flag
   "Reflected XSS" with the exact parameter in `location`. Never inject a real script.
5. `scanner/headers.py`: check CSP, X-Frame-Options (or CSP `frame-ancestors`),
   X-Content-Type-Options, Referrer-Policy, HSTS (only when the site is https), cookie flags
   (Secure when https, HttpOnly, SameSite) and server/X-Powered-By version disclosure.
   Aggregate per site, not per page.
6. `scanner/vuln_db.json` and `scanner/libraries.py`: detect libraries from `<script src>`
   filenames and in-file version comments/constants. Seed the offline database with ONLY these
   entries (add a `verify_at` NVD link per entry and a top-level note telling humans to verify
   against NVD before relying on it):
   - jQuery < 3.5.0: CVE-2020-11022 / CVE-2020-11023 (XSS), severity medium
   - jQuery < 3.0.0: CVE-2015-9251 (XSS), severity medium
   - Bootstrap < 3.4.1 and 4.0.0 <= v < 4.3.1: CVE-2019-8331 (XSS in tooltip/popover), severity medium
   - lodash < 4.17.21: CVE-2021-23337 (command injection via template), severity high
   - moment < 2.29.4: CVE-2022-31129 (ReDoS), severity medium
   - AngularJS 1.x: end-of-life, no longer patched, severity medium
   Compare versions with a small, tested semantic-version helper (no regex guesswork).
7. `scanner/engine.py`: `run_scan` ties it together, de-duplicates findings, sorts by severity,
   and never raises on a network error: it records a clear failure message instead.
8. `tests/vulnerable_app.py`: a tiny Flask app with intentionally vulnerable routes (a route that
   echoes a MySQL-style error when it sees a quote, a route that reflects input unescaped, a page
   with no security headers and insecure cookies, a page loading `jquery-1.8.3.js`). Run it in a
   background thread on a random free port via a pytest fixture. Tests set `ALLOW_LOCAL_TARGETS=true`.
9. Tests: one per module against the fixture (positive) and against a safe route (no false
   positive), SSRF guard (blocks 169.254.169.254, 10.0.0.1, `http://user:pw@host`, `file://`, and
   a redirect to a private IP), version comparison helper, budget enforcement stops the crawl.

Finish: pytest green, commit `phase 3: scanning engine`. Do not start Phase 4.
