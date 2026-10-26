# Phase 6 — Admin API, demo data and consistent list endpoints

## Tasks
1. `backend/app/admin/routes.py` (all `admin_required`):
   - `GET /api/admin/stats`: total users, total scans, scans per severity, scans in the last 7 days.
   - `GET /api/admin/users`: paginated, includes scan counts, never the hash.
   - `GET /api/admin/scans`: paginated, includes the owner's username, filter `?user_id=`.
   - `PATCH /api/admin/users/<id>` `{role?, is_active?}`: validates values; an admin cannot
     demote or deactivate themselves (400 with a clear message).
2. `scripts/seed_demo_data.py` (dev only, refuses to run when `FLASK_ENV=production`): creates
   `admin@secuscan.dev` / `Admin@12345` and `user@student.com` / `Demo@12345` plus a few finished
   sample scans so the history and admin pages are not empty for a demo. Print a loud warning
   that these credentials are for local demos only.
3. Make list endpoints consistent: `{items, page, per_page, total}`.
4. No frontend work in this phase (the UI comes in Phase 7 and will use exactly these endpoints).
5. Tests: non-admin gets 403 on every admin route, anonymous gets 401, stats numbers are
   correct for a known dataset, self-demotion blocked, deactivated user cannot log in, pagination
   shape.

Finish: pytest green, commit `phase 6: admin api and demo data`. Do not start Phase 7.
