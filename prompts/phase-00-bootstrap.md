# Phase 0 — Bootstrap the project

Goal: a clean, runnable skeleton with a green test suite. No features yet.

## Tasks
1. Run `git init` if there is no repo. Create `.gitignore` (Python, `.venv/`, `.env`, `*.db`,
   `__pycache__/`, `instance/`, `.pytest_cache/`).
2. Create a virtualenv at `.venv` (`python -m venv .venv`; on Windows fall back to `py -3 -m venv .venv`).
3. Write `requirements.txt` with these direct dependencies, pinned with `==` to the versions that
   actually installed: Flask, Flask-SQLAlchemy, Flask-Login, python-dotenv, requests,
   beautifulsoup4, reportlab, pytest. Install them into `.venv`.
4. Create the folder layout from AGENTS.md. Every package gets an `__init__.py`. Modules that
   later phases fill in may contain only a one-line docstring.
5. `backend/app/__init__.py`: `create_app(config_name=None)` app factory registering blueprints
   (auth, scans, admin as empty blueprints for now). `config.py` with Development, Testing
   (in-memory SQLite) and Production classes reading `SECRET_KEY`, `DATABASE_URL` and
   `ALLOW_LOCAL_TARGETS` from the environment. `extensions.py` holds `db` and `login_manager`.
6. `GET /api/health` returns `{"status": "ok"}`. `GET /` serves `frontend/index.html` (a simple
   placeholder page for now). Unknown `/api/*` routes return JSON 404 `{"error": "Not found"}`.
7. `run.py` starts the dev server on 127.0.0.1:5000. `.env.example` lists every variable with a
   safe dummy value and a comment.
8. `docker-compose.yml` defines two practice targets and nothing else: DVWA
   (`vulnerables/web-dvwa`, host port 8080 -> 80) and OWASP Juice Shop
   (`bkimminich/juice-shop`, host port 3000 -> 3000). Do NOT start them.
9. `tests/conftest.py` with `app` and `client` fixtures (Testing config). `tests/test_health.py`.

## Acceptance criteria
- `python -m pytest -q` (venv python) is green.
- Start `run.py` in the background, request `/api/health`, confirm `{"status":"ok"}`, stop it.
- The folder tree matches AGENTS.md.

Finish: commit with `phase 0: project skeleton`. Do not start Phase 1.
