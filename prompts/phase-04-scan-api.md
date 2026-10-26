# Phase 4 — Scan API, background execution and progress

## Tasks
1. `backend/app/scans/registry.py`: thread-safe in-memory `ScanRegistry` holding, per scan_id:
   percent, current_module, log lines (timestamped, max 200). Methods: `start`, `update`, `log`,
   `get`, `finish`.
2. `backend/app/scans/runner.py`: a `ThreadPoolExecutor(max_workers=4)`. `submit_scan(app, scan_id)`
   runs inside `app.app_context()`: set status `running` and `started_at`, call
   `engine.run_scan` with a progress callback feeding the registry, save each RawFinding as a
   `Finding`, set `completed` + `completed_at`, or `failed` with the reason logged. Nothing may
   crash the worker thread silently.
3. `backend/app/scans/routes.py` implements the scan endpoints from AGENTS.md:
   - `POST /api/scans` requires login, JSON + CSRF header, `authorized: true` (otherwise 400
     "Confirm you are authorized to test this target."), runs `validate_target`, enforces the
     per-user limits (3 concurrent, 10 per hour -> 429), creates the Scan (`queued`), submits it
     and returns 202 `{scan_id}`.
   - `GET /api/scans` newest first, paginated (`page`, `per_page` max 50), each item has
     counts per severity and the highest severity.
   - `GET /api/scans/<id>` returns scan, progress, current_module, log and findings sorted by
     severity, each finding joined with its remediation (`fix_summary`, `code_example`,
     `reference_link`). Another user's scan returns 404 (not 403). Admin can read any scan.
   - `DELETE /api/scans/<id>` for owner or admin.
4. On app startup mark leftover `running`/`queued` scans as `failed`.
5. Tests (use the fixture app from Phase 3): full flow register -> login -> POST scan ->
   poll until completed -> findings include SQL Injection, Reflected XSS, header issues and an
   outdated jQuery; every finding has a remediation; user B cannot see user A's scan (404);
   `authorized` missing -> 400; SSRF target -> 400; 11th scan in an hour -> 429; delete works;
   progress is monotonic and ends at 100.

Finish: pytest green, commit `phase 4: scan api`. Do not start Phase 5.
