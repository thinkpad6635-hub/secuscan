# Architecture

SecuScan is one Flask process with a plain HTML/CSS/JavaScript frontend. It uses
SQLite by default (PostgreSQL is supported through `DATABASE_URL`) and keeps
live scan progress in memory while storing results in the database.

## Components

| Component | Files | Responsibility |
|---|---|---|
| App factory | `backend/app/__init__.py` | Loads config, creates tables, seeds remediations in development, serves the frontend, adds security headers, marks stale scans failed, registers blueprints. |
| Configuration | `backend/app/config.py` | Development, testing and production settings; secret-key check; database URL; cookie flags; target policy. |
| Auth | `auth/routes.py`, `security.py` | Register, login, logout, profile changes, CSRF-style header checks, login throttle, admin decorator. |
| Scan API | `scans/routes.py` | Create/list/read/delete scans, per-user rate limits, polling payload, PDF download. |
| Background runner | `scans/runner.py` | Four-worker thread pool; each job opens an app context, runs the scanner and saves findings. |
| Live registry | `scans/registry.py` | Thread-safe in-memory percent, module and log lines for polling. |
| Scanner | `scanner/engine.py` | Crawl once, then run SQLi, XSS, header/cookie and library modules; de-duplicate and sort. |
| Crawler | `scanner/crawler.py` | Same-origin depth-1 crawl, request budget, timeout and size limits, redirect revalidation. |
| SSRF guard | `scanner/targets.py` | URL parsing, DNS resolution, private/loopback blocking, URL normalisation. |
| Remediation | `remediation/seed_data.py`, `service.py` | Canonical fix summaries, code examples and references keyed by `vuln_type`. |
| Reports | `reports/pdf.py` | XML-escaped ReportLab PDFs for one scan and for one user's full stored activity. |
| Admin | `admin/routes.py` | Aggregate stats, user list, all-scan list, role/active updates with self-protection, full user report. |
| Frontend | `frontend/` | Hash-routed SPA, API client, polling, forms, tables and PDF links. |
| Data | `models.py` | `users`, `scans`, `findings`, `remediations`. |

## Request flow for one scan

1. The browser sends `POST /api/scans` with `{target_url, authorized:true}`,
   `Content-Type: application/json`, and `X-Requested-With: SecuScan`.
2. Decorators require a logged-in user, JSON and the custom header.
3. `validate_target()` normalises the URL, checks the scheme, credentials and
   length, resolves DNS, and blocks private addresses unless local targets are
   enabled. The outgoing crawler repeats validation for every redirect.
4. The route checks the user's 3-concurrent and 10-per-hour limits, stores a
   `queued` scan and returns `202 {scan_id}`.
5. `submit_scan()` puts the scan ID on a four-worker executor. The request thread
   does not wait for the scan.
6. The worker opens its own application context, changes the scan to `running`,
   starts the registry entry, and calls `run_scan()`.
7. The crawler fetches the start page and same-origin links. It records pages,
   query parameters, forms and cookies while consuming the shared 150-request
   budget.
8. The SQLi, XSS, header/cookie and library modules run in order. Modules may
   stop early when the budget is exhausted; one module error is logged and does
   not kill the whole scan.
9. Findings are de-duplicated, sorted by severity, converted to `Finding` rows and
   committed together with `status="completed"` and `completed_at`.
10. The browser polls `GET /api/scans/<id>` every second. The response merges the
    database scan/finding data with the in-memory progress and log.
11. `GET /api/scans/<id>/report.pdf` rebuilds the report from the database and
    returns it with `Content-Disposition: attachment`.

## Admin user report

1. An admin opens **All users** and clicks **Download PDF** in a user's row.
2. `GET /api/admin/users/<id>/report.pdf` checks admin access and loads every
   stored scan for that user.
3. `build_user_report()` writes the account fields, severity and status
   summaries, a table of all scans and every finding with its remediation.
4. Password hashes and in-memory progress logs are never included. The PDF is
   built in memory and returned as an attachment.

```mermaid
flowchart TD
    B["Browser SPA"] -->|"POST /api/scans + JSON + header"| R["Flask scan route"]
    R --> V["SSRF guard: validate_target"]
    V -->|"allowed"| L["Per-user limits"]
    L -->|"ok"| Q["Scan row: queued"]
    Q --> E["ThreadPoolExecutor"]
    E --> W["Worker: app context + running"]
    W --> C["Crawler: same-origin, budget"]
    C --> M1["SQL injection module"]
    C --> M2["Reflected XSS module"]
    C --> M3["Headers and cookies module"]
    C --> M4["Outdated libraries module"]
    M1 --> F["Findings saved; scan completed"]
    M2 --> F
    M3 --> F
    M4 --> F
    F --> D[("SQLite / PostgreSQL")]
    B -->|"GET /api/scans/id (poll)"| P["Registry + database"]
    P --> B
    B -->|"GET report.pdf"| PDF["ReportLab PDF"]
    PDF --> D
```

## Why the design looks like this

- **One crawl, many checks.** Modules receive the same `ScanContext`, so the
  site is not crawled four times and the request budget covers all checks.
- **Database for truth, registry for speed.** Results survive a restart; polling
  is cheap; the registry can be lost without losing findings.
- **Background thread pool.** A scan can take tens of seconds. A normal Flask
  request returns immediately, and the UI polls for progress.
- **Same-origin depth-1 crawl.** It keeps the tool predictable and avoids
  wandering across unrelated sites.
- **Offline library data.** `vuln_db.json` is small, reviewable and needs no
  network access or API key. It is not a live CVE feed.

## Security boundaries

- The browser never runs scan requests directly; the backend performs them.
- The SSRF guard is the boundary between user input and outbound requests.
- API errors are JSON `{"error": "..."}`; non-test production errors do not
  include tracebacks.
- The frontend is served with CSP, `X-Frame-Options: DENY`, `nosniff`, a strict
  referrer policy and a `Server: SecuScan` header from the development server.
- Session cookies are HttpOnly, SameSite=Lax and Secure outside development.
- The scan worker and request handlers share the database; SQLite is configured
  with WAL and a longer busy timeout so short writes do not fail under polling.
- On startup, scans left `queued`/`running` by a previous process are marked
  failed so the UI does not poll forever.

## Deployment notes

- `python run.py` is for development and demos.
- A production deployment should use a real WSGI server, terminate TLS at a
  reverse proxy, add HSTS there, keep `SECRET_KEY` in the environment, set
  `ALLOW_LOCAL_TARGETS=false`, and use PostgreSQL or a backed-up SQLite file.
- The in-memory registry, login throttle and thread pool assume one process.
  Multiple worker processes need a shared progress store and shared throttle.
