# Phase 1 — Database models and the remediation knowledge base

## Tasks
1. `backend/app/models.py`: User, Scan, Finding, Remediation exactly as in AGENTS.md (table and
   column names, sizes, uniqueness, foreign keys, cascade delete scan -> findings, relationships
   with `back_populates`). Add `to_dict()` helpers. Never include `password_hash` in
   `User.to_dict()`. Use timezone-aware UTC timestamps.
2. `backend/app/remediation/seed_data.py`: one entry per canonical vuln_type listed in AGENTS.md
   (10 entries). Each has `fix_summary` (plain English, max 255 chars), `code_example`
   (practical snippet: Flask/Jinja2, parameterized SQL, nginx or Flask header code, `npm install`
   etc.) and `reference_link`, using EXACTLY these URLs:
   - SQL Injection: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
   - Reflected XSS: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
   - Missing Content-Security-Policy: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
   - Missing X-Frame-Options: https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html
   - Missing Strict-Transport-Security: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html
   - Missing X-Content-Type-Options, Missing Referrer-Policy, Server Version Disclosure:
     https://owasp.org/www-project-secure-headers/
   - Insecure Cookie Flags: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
   - Outdated Library: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
3. `backend/app/remediation/service.py`: `seed_remediations()` (idempotent upsert) and
   `get_remediation(vuln_type)` returning the row or a generic fallback object (never None).
   `create_app` creates tables and calls `seed_remediations()` for Development only. Add a CLI
   command `flask --app run seed-remediations` for other environments.
4. `scripts/create_admin.py`: creates an admin from `ADMIN_EMAIL` / `ADMIN_PASSWORD` env vars
   (refuses passwords shorter than 8 characters, refuses if the user exists).
5. Tests: model constraints (duplicate email/username rejected), cascade delete, seeding twice
   gives 10 rows, `get_remediation` fallback, `to_dict` hides the hash.

Finish: pytest green, commit `phase 1: models and remediation seed`. Do not start Phase 2.
