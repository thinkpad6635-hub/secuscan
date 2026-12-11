# SecuScan — rules for the AI coding agent

## What we are building
SecuScan is a web application vulnerability scanner with user accounts, an admin panel and a
remediation engine. A logged-in user submits a URL they are authorized to test. The backend runs
four non-destructive checks (SQL injection, reflected XSS, security headers + cookies, outdated JS
libraries), stores the findings, attaches a plain-language fix to every finding, shows everything in
a web dashboard and exports a PDF report.

Team: 3 IMCA students (LJ University, UDP subject). This is a learning project. Prefer clear,
readable, well-commented code over clever code. The students must be able to explain every file in
a viva, so every module starts with a short plain-English docstring saying what it is for.

## Non-negotiable rules
1. During development and tests, only contact localhost practice targets or the test fixture app
   (DVWA, Juice Shop, tests/vulnerable_app.py). Never contact any other third-party website.
2. Scanner checks must be non-destructive: GET requests, plus POSTs of benign probe strings to
   forms. No data extraction, no exploit chains, no brute force, no flooding. Hard request budget.
3. No destructive shell commands. Stay inside the project folder. No `git push`. Install Python
   packages only into `.venv`. Do not install anything globally.
4. No secrets in code. Read config from environment via python-dotenv. `.env` is git-ignored,
   `.env.example` is committed.
5. Never delete or weaken a test to make it pass. Fix the code.
6. Do not invent CVE IDs, library versions or URLs. Use only the seed data given in the phase
   files. If something is not given, say so in your summary instead of guessing.
7. Keep Windows and Linux both working: use `pathlib`, never hardcode path separators. Venv
   python is `.venv\Scripts\python.exe` on Windows and `.venv/bin/python` elsewhere.

## Tech stack (do not substitute)
- Python 3.11+, Flask (app factory + blueprints), Flask-SQLAlchemy, Flask-Login
- SQLite by default; `DATABASE_URL` env var must let PostgreSQL work with no code change
- `requests` + `beautifulsoup4` for scanning, `reportlab` for PDF, `pytest` for tests
- Frontend: plain HTML + CSS + vanilla JS in `frontend/`, served by Flask. No npm, no build step,
  no framework.
- Docker Compose is only for the practice targets (DVWA, Juice Shop).

## Project layout
```
secuscan/
  AGENTS.md  README.md  requirements.txt  .env.example  .gitignore  run.py  docker-compose.yml
  backend/app/
    __init__.py            # create_app()
    config.py  extensions.py  models.py  errors.py  security.py
    auth/routes.py         # /api/auth/*
    scans/routes.py        # /api/scans/*
    admin/routes.py        # /api/admin/*
    scanner/               # engine.py crawler.py sqli.py xss.py headers.py libraries.py
                           # targets.py (SSRF guard) vuln_db.json
    remediation/seed_data.py  remediation/service.py
    reports/pdf.py
  frontend/                # index.html, css/app.css, js/*.js
  tests/                   # pytest + vulnerable_app.py fixture
  scripts/                 # create_admin.py seed_demo_data.py smoke_test.py
  docs/                    # ARCHITECTURE.md DATA_DICTIONARY.md VIVA_GUIDE.md
```

## Database (matches the college data dictionary, keep the names exactly)
- users: user_id PK, username unique (50), email unique (100), password_hash (255),
  role ('user'|'admin'), created_at. Extra allowed column: is_active (bool, default true).
- scans: scan_id PK, user_id FK, target_url (255), status ('queued'|'running'|'completed'|'failed'),
  started_at, completed_at
- findings: finding_id PK, scan_id FK (cascade delete), vuln_type (50), severity
  ('critical'|'high'|'medium'|'low', stored lowercase), location (255), description (text)
- remediations: remediation_id PK, vuln_type (50, unique), fix_summary (255), code_example (text),
  reference_link (255)

## API contract
All JSON. Errors are always `{"error": "<message>"}` with the right HTTP status.
- GET  /api/health
- POST /api/auth/register {username,email,password} -> 201 {user}
- POST /api/auth/login {email,password} -> 200 {user}
- POST /api/auth/logout -> 204
- GET  /api/auth/me -> 200 {user} | 401
- PATCH /api/auth/me {username?,email?,current_password?,new_password?}
- POST /api/scans {target_url, authorized:true} -> 202 {scan_id}
- GET  /api/scans -> own scan history (newest first, paginated ?page=&per_page=)
- GET  /api/scans/<id> -> {scan, progress, current_module, log[], findings[] with remediation}
  (owner or admin only; anyone else gets 404)
- DELETE /api/scans/<id> (owner or admin)
- GET  /api/scans/<id>/report.pdf
- GET  /api/admin/stats | /api/admin/users | /api/admin/scans   (admin only, else 403)
- GET  /api/admin/users/<id>/report.pdf  (admin only; full stored activity, no password hash)
- PATCH /api/admin/users/<id> {role?,is_active?}

## Scanner rules
- Modules: SQL injection (error-based + boolean differential), reflected XSS (inert marker),
  security headers + cookie flags, outdated JS libraries (offline `vuln_db.json`).
- Crawl: same-origin only, depth 1, max 15 pages, max 150 total requests, 8s timeout, 2 MB max
  response, User-Agent `SecuScan/1.0 (educational scanner)`, 100 ms delay between requests.
- Canonical `vuln_type` strings (must match remediations): "SQL Injection", "Reflected XSS",
  "Missing Content-Security-Policy", "Missing X-Frame-Options", "Missing Strict-Transport-Security",
  "Missing X-Content-Type-Options", "Missing Referrer-Policy", "Insecure Cookie Flags",
  "Server Version Disclosure", "Outdated Library".
- Severity: SQL Injection critical; Reflected XSS high; Missing CSP medium; Missing
  X-Frame-Options medium; Missing HSTS medium (https only); Insecure Cookie Flags medium;
  Missing X-Content-Type-Options / Referrer-Policy / Server Version Disclosure low; Outdated
  Library high if the CVE is XSS/RCE class, otherwise medium or low as defined in vuln_db.json.
- SSRF guard (`targets.py`): only http/https; resolve the host; block loopback, private,
  link-local and cloud-metadata ranges unless `ALLOW_LOCAL_TARGETS=true` (dev default). Re-check
  every redirect target. Block credentials in URLs (user:pass@host).
- Limits per user: 3 concurrent scans, 10 scans per hour.
- Progress lives in an in-memory registry (thread-safe); results live in the database.
  On startup, any scan still `running` is marked `failed`.

## Security rules for SecuScan itself
Passwords hashed with werkzeug (never plain text), minimum 8 characters. Session cookie:
HttpOnly, SameSite=Lax, Secure when not in dev. State-changing requests must be JSON and carry the
header `X-Requested-With: SecuScan`. Login throttle: 5 failures per 15 minutes per email+IP ->
429. Generic login error (never say which of email/password was wrong). Own responses carry CSP,
X-Frame-Options, X-Content-Type-Options, Referrer-Policy. SecuScan should pass its own scan.

## Frontend design system
- Mood: calm security-operations tool for students, not hacker cosplay. Dark, precise, readable.
- Colors: bg #0A0F1E, panel #121A2E, raised #182140, border #263252, text #EAF0FB,
  muted #8592B0, signal (primary accent) #2DD4BF. Severity colors are functional only:
  critical #F0465A, high #F5883E, medium #F0C94A, low #5B8DEF.
- Fonts (Google Fonts): Space Grotesk for headings, Inter for body, JetBrains Mono for URLs,
  logs and code.
- Signature element: a thin teal "scan beam" that sweeps across whatever is being scanned (hero
  terminal on the landing page, URL chip + progress bar during a live scan). Use it nowhere else.
- Radius 8px on controls and panels, 4px on tables and code blocks. Flat panels with 1px borders,
  no glassmorphism, no heavy shadows.
- Copy: sentence case, active voice, buttons say exactly what happens ("Start scan", "Download PDF
  report"). Errors say what went wrong and how to fix it. Empty states invite an action.
- Quality floor: responsive from 360px up, visible keyboard focus, `prefers-reduced-motion`
  respected, labels on every input, no console errors.

## Workflow rules
- Work only on the phase you are given. Read the whole phase file first, plan briefly, implement.
- Run `pytest -q` after each meaningful change. It must be green at the end of every phase.
- At the end of each phase: `git add -A` then `git commit -m "phase N: <summary>"`.
- Finish with a short summary: files created, how to verify, anything left undone or uncertain.
  Be honest about gaps.
