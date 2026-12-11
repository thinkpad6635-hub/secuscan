# SecuScan

SecuScan is a small web-application vulnerability scanner built as a Flask
teaching project. A logged-in user submits a URL they are authorized to test.
The backend crawls the page, runs four non-destructive checks, saves the
findings, attaches plain-English remediation advice, and produces a PDF report.
A dark operations-style dashboard shows scan progress, results, history and an
admin view.

## Legal and ethical notice

**Only scan systems you own or have written permission to test.** Unauthorized
scanning can break laws and university rules. SecuScan sends harmless probe
strings (quotes, an inert `<x>` marker, and common header requests); it does not
exploit, extract data, brute force or flood a target. That does not make an
unauthorized scan acceptable. The bundled Docker targets are intentionally
vulnerable and must stay on localhost.

## Features

- Accounts with registration, login, profile update and admin roles.
- SSRF guard: only `http`/`https`, with private and loopback targets blocked
  unless `ALLOW_LOCAL_TARGETS=true`.
- Four scanner modules: SQL injection (error-based and boolean differential),
  reflected XSS (inert marker), security headers/cookies, and outdated JavaScript
  libraries from an offline database.
- Same-origin crawl limited to 15 pages, 150 requests, 8-second timeouts and a
  2 MB response cap.
- Live progress through polling, scan history, severity summaries and filters.
- Plain-language remediation for every finding.
- PDF report with escaped content.
- Admin statistics and user/scan management.
- Admin PDF report with one user's account details, every stored scan, finding and fix.
- Responsive plain HTML/CSS/JavaScript frontend with CSP and no build step.

## Requirements

- Python 3.11 or newer (the project was tested with 3.13).
- Docker Desktop or Docker Engine, only for the optional practice targets.
- A modern browser (Edge, Chrome or Firefox).

## Setup on Windows (PowerShell)

```powershell
cd F:\secuscan-opencode-kit
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

If PowerShell blocks activation, run this once for the current terminal:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Setup on Linux or macOS

```bash
cd secuscan-opencode-kit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

## Configure `.env`

`.env` is git-ignored. Start from `.env.example` and change at least these:

```dotenv
FLASK_ENV=development
SECRET_KEY=replace-with-a-long-random-string
DATABASE_URL=sqlite:///instance/secuscan.db
ALLOW_LOCAL_TARGETS=true
```

Generate a real secret with:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

- SQLite is the default and needs no server.
- Set `DATABASE_URL=postgresql://user:password@host:5432/dbname` to use
  PostgreSQL without code changes.
- `ALLOW_LOCAL_TARGETS=true` is for local practice only. It defaults to `false`
  in production. Never enable it on a public deployment.
- Production refuses to start without `SECRET_KEY` and uses a Secure session
  cookie.

## Optional practice targets with Docker

```powershell
docker compose up -d
```

- DVWA: <http://127.0.0.1:8080> - complete its first-run setup, then log in with
  the default DVWA credentials shown on its setup page.
- OWASP Juice Shop: <http://127.0.0.1:3000>

Stop them with `docker compose down`. These containers are deliberately
insecure; do not expose their ports to the internet.

## Add demo accounts

Development only:

```powershell
python scripts/seed_demo_data.py
```

This creates three sample scans and these public local accounts:

| Role | Email | Password |
|---|---|---|
| Admin | `admin@secuscan.dev` | `Admin@12345` |
| User | `user@student.com` | `Demo@12345` |

Never use these credentials in production. To create a different admin from
`.env`, set `ADMIN_EMAIL`, `ADMIN_PASSWORD` and optionally `ADMIN_USERNAME`, then
run `python scripts/create_admin.py`.

## Run the app

```powershell
python run.py
```

Open <http://127.0.0.1:5000>. To use a different address or port, set `HOST` and
`PORT` in `.env` (for example `PORT=8080`) and restart. The development entry
point uses a request handler that sends `Server: SecuScan` instead of
advertising Werkzeug's version.

On Linux, use the same command with the activated virtual environment. For a
production-style deployment, run the Flask app behind a real WSGI server and a
TLS-terminating reverse proxy; this repository intentionally has no production
WSGI or container setup.

## Tests and release checks

```powershell
# Unit and integration tests
.\.venv\Scripts\python.exe -m pytest -q

# End-to-end smoke test: boots both apps, registers, scans, downloads a PDF
.\.venv\Scripts\python.exe scripts\smoke_test.py
```

On Linux, replace `.\.venv\Scripts\python.exe` with `.venv/bin/python` and use
forward slashes in the script path.

At the v1.0.0 release, the suite contained 85 passing tests. The smoke test
prints `SMOKE TEST PASSED` and exits non-zero on any failure.

## Project structure

```text
secuscan-opencode-kit/
  run.py                     development entry point
  AGENTS.md                  project rules used while building
  requirements.txt           pinned Python dependencies
  .env.example               configuration template
  docker-compose.yml         DVWA and Juice Shop practice targets
  backend/app/
    __init__.py              app factory, frontend serving, security headers
    config.py                Development/Testing/Production settings
    extensions.py            SQLAlchemy and Flask-Login objects
    models.py                users, scans, findings, remediations
    errors.py                JSON error handlers, no stack traces
    security.py              login/CSRF/admin decorators and throttle
    serving.py               version-free development WSGI handler
    auth/routes.py           /api/auth/*
    scans/routes.py          /api/scans/*
    admin/routes.py          /api/admin/*
    scanner/                 crawler, SSRF guard, SQLi, XSS, headers, libraries
    remediation/             canonical fix text and service
    reports/pdf.py           PDF report builder
  frontend/                  index.html, css/app.css, js/*.js
  tests/                     pytest suite and vulnerable fixture app
  scripts/                   demo data, admin creation, smoke test
  docs/                      architecture, data dictionary, viva guide, self-scan
```

## How a scan works

1. The browser sends `POST /api/scans` with the URL and an authorization
   checkbox.
2. The backend validates the target, checks per-user limits, stores a queued
   scan, and hands it to a background thread.
3. The crawler fetches the start page and same-origin links, keeping every
   request inside the hard budget.
4. The four modules add findings; the runner saves them and marks the scan
   complete.
5. The browser polls the scan endpoint for live progress, then renders results
   and offers the PDF.

See `docs/ARCHITECTURE.md` for the full flow and `docs/VIVA_GUIDE.md` for a
presentation walkthrough.

## Documentation

- `docs/ARCHITECTURE.md` - components, request flow and Mermaid diagram.
- `docs/DATA_DICTIONARY.md` - implemented tables and columns.
- `docs/VIVA_GUIDE.md` - module explanations, examiner questions and demo script.
- `docs/SELF_SCAN.md` - Phase 8 before/after self-scan and residual risks.

## Limitations

- The checks are deliberately shallow and non-destructive. A clean scan is not
  proof that an application is secure.
- The scanner does not log in, execute JavaScript, crawl a JavaScript-rendered
  single-page app deeply, or test APIs that are not linked from HTML.
- SQL injection detection uses error strings and response-size differences; it
  can miss blind or filtered injection and can produce false positives.
- XSS detection uses one inert marker and does not prove exploitability.
- The offline library database only covers the libraries and versions that were
  seeded in `vuln_db.json`; it does not fetch live CVE data.
- One scan runs synchronously inside a worker thread. The progress registry and
  login throttle are in-memory and reset when the process restarts.
- No scheduled scans, email alerts, user deletion, multi-tenancy, or report
  formatting options.
- Development uses Flask's built-in server. Production TLS, HSTS, backups,
  logging and a production WSGI server are deployment responsibilities.
- The frontend uses Google Fonts; the CSP permits only those font/style origins
  in addition to the app's own assets.

## License and attribution

This is a student learning project. Third-party libraries keep their own
licenses. The vulnerable Docker images are separate projects and are used only
as local practice targets.
