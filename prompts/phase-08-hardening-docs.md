# Phase 8 — Hardening, documentation, self-scan, release

## Tasks
1. Security review of the whole codebase against AGENTS.md "Security rules for SecuScan itself".
   Fix anything missing: security headers on every response, cookie flags, login throttle,
   input validation sweep, no stack traces in responses, no secrets in the repo (grep for them),
   `SECRET_KEY` must be set when not in Development (refuse to start otherwise).
2. Self-scan: start SecuScan with `ALLOW_LOCAL_TARGETS=true`, scan `http://127.0.0.1:5000`
   with its own scanner through the API, and fix every finding that is a real issue in our own
   code. Record before/after results in `docs/SELF_SCAN.md`.
3. `scripts/smoke_test.py`: boots the app on a free port with a temp database, starts the test
   fixture app, registers a user, runs a scan, waits for completion, downloads the PDF, checks it
   starts with `%PDF`, then exits non-zero on any failure.
4. Documentation (plain English, written for students who must present it):
   - `README.md`: what it is, legal/ethical notice, setup for Windows (PowerShell) and Linux,
     `.env` setup, how to start practice targets with Docker, how to run the app, demo accounts,
     how to run tests, project structure, limitations.
   - `docs/ARCHITECTURE.md`: components, request flow of one scan, a Mermaid diagram.
   - `docs/DATA_DICTIONARY.md`: tables exactly as implemented (flag the extra `is_active` column).
   - `docs/VIVA_GUIDE.md`: for each module (auth, crawler, SQLi, XSS, headers, libraries, SSRF
     guard, remediation, PDF, admin) a 5-sentence explanation in simple English, one thing that
     could go wrong, and 3 likely examiner questions with short model answers. Also a section
     "What this tool cannot do" and a 3-minute demo script.
5. Final gate: full `pytest -q` green, `scripts/smoke_test.py` passes, `git status` clean after
   commit. Tag `v1.0.0` locally (do not push).

Finish: commit `phase 8: hardening, docs, release`. Print a final report listing every
feature, every known limitation and the exact commands to run the demo.
