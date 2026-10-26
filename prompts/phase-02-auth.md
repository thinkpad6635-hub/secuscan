# Phase 2 — Authentication, roles and request security

## Tasks
1. `backend/app/security.py`: `json_required` and `csrf_header_required` decorators (state-changing
   requests must be `application/json` and carry `X-Requested-With: SecuScan`, else 400/403 JSON),
   `login_required_json` (401 JSON, never a redirect) and `admin_required` (403 JSON).
2. `backend/app/auth/routes.py` implements register, login, logout, me (GET + PATCH) from the API
   contract. Validation: username 3-50 chars `[A-Za-z0-9_.-]`, valid email, password >= 8 chars
   with at least one letter and one digit. Duplicate email or username returns 409. Hash with
   `werkzeug.security`. PATCH with `new_password` requires a correct `current_password`.
3. Login throttle: 5 failed attempts per 15 minutes per (email + IP) returns 429 with a clear
   message. In-memory is fine; keep it in its own small class so it is easy to explain.
4. Login failures always return the same generic message ("Incorrect email or password.").
5. Session cookie config in `config.py`: HttpOnly, SameSite=Lax, Secure when not Development.
   Inactive users (`is_active=False`) cannot log in.
6. Global JSON error handlers in `backend/app/errors.py` for 400/401/403/404/405/429/500. A 500
   never leaks a stack trace to the client.
7. Tests: register ok, weak password rejected, duplicate 409, wrong password 401 generic, correct
   login sets a session, `/me` 401 when anonymous, logout works, PATCH password flow, missing CSRF
   header rejected, throttle triggers on the 6th failure, hash is not the raw password, inactive
   user blocked, admin decorator blocks a normal user.

Finish: pytest green, commit `phase 2: auth and security`. Do not start Phase 3.
