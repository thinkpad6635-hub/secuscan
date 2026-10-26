# SecuScan self-scan report

Date: 27 October 2026  
Environment: Windows, Python 3.13.14, Flask 3.1.3, Werkzeug 3.1.9  
Target: `http://127.0.0.1:5000/` (SecuScan itself)  
Scanner: SecuScan's own four modules, run through `POST /api/scans` with
`ALLOW_LOCAL_TARGETS=true`.

## Method

1. Start the app on `127.0.0.1:5000` with the version-free request handler from
   `backend/app/serving.py`.
2. Register a temporary user, submit the app's own URL through the API, and wait
   for the background scan to finish.
3. Read the stored findings and download the PDF report.
4. Fix every real issue, restart, and repeat the same scan.

The scan is anonymous and same-origin. It crawls the start page and linked
pages. The frontend is a single-page app, so its forms are controlled by
JavaScript rather than normal HTML `action` URLs. The crawler still tests the
six form definitions it can see, but their probes go to `/` and do not call the
JSON API. This limitation is recorded below.

## Before hardening

Result: **1 finding (low)**.

| Severity | Finding | Location | Evidence |
|---|---|---|---|
| Low | Server Version Disclosure | `http://127.0.0.1:5000/` | `Server: Werkzeug/3.1.9 Python/3.13.14` |

The scanner crawled one page and found six form definitions. No SQL injection,
reflected XSS, missing header, cookie or outdated-library finding was reported.

## Security review checklist

| Rule from `AGENTS.md` | Result |
|---|---|
| Security headers on every response | CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy are added in `after_request`. |
| Session cookie flags | HttpOnly and SameSite=Lax everywhere; Secure in production. |
| State-changing requests are JSON + `X-Requested-With: SecuScan` | Applied to register, login, logout, profile update, scan creation/deletion and admin updates. |
| Login throttle | Five failures per email+IP in 15 minutes; in-memory by design. |
| Input validation sweep | Username/email format, password length 8-128, target 255-character limit, URL/scheme/DNS checks, role/active/severity validation. |
| No stack traces in responses | HTTP errors are JSON; unexpected exceptions return a generic 500 outside tests. |
| No secrets in the repository | Pattern grep for private keys, AWS keys, GitHub tokens and `sk-` keys found nothing; `.env`, databases and `instance/` are ignored. |
| `SECRET_KEY` outside development | Production refuses to start without the environment variable. |
| Local/private scan policy | Development allows local targets for practice; production defaults to blocking them. |

## Fixes made

| Issue | Fix |
|---|---|
| `Server` header exposed Werkzeug and Python versions | Added `SecuScanRequestHandler` in `backend/app/serving.py`; `run.py` and the smoke test use it. The header is now `Server: SecuScan`. |
| Frontend traversal check used `str.startswith`, so a sibling such as `frontend_evil/` could pass | Replaced it with `Path.is_relative_to()` and return 404 for `/api` as well as `/api/...`. |
| `ProductionConfig.__init__` never ran because Flask loads config classes without instantiating them | Added `REQUIRE_SECRET_KEY` and an explicit `create_app()` check that refuses to start in production without `SECRET_KEY`. |
| Production allowed local/private scan targets by default | `ProductionConfig` now defaults `ALLOW_LOCAL_TARGETS` to `false`; deployment must opt in explicitly. |
| Target URLs had no length limit and IPv6 hosts lost their brackets | Added a 255-character limit and correct IPv6 netloc formatting in `scanner/targets.py`. |
| No maximum password length | Registration/change now rejects passwords over 128 characters; login rejects them before hashing. |
| Unused `_wants_json` helper in `security.py` | Removed. |

The self-scan itself only found the `Server` disclosure; the other items came
from the Phase 8 code review against `AGENTS.md`.

## After hardening

Result: **0 findings**.

```text
Server header: SecuScan
Content-Security-Policy: default-src 'self'; style-src 'self' https://fonts.googleapis.com;
  font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; script-src 'self';
  connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
scan status: completed
findings: 0
PDF: 200 application/pdf, 4360 bytes, starts with %PDF-
```

The PDF is small because the report contains no finding sections. This is the
expected output for a clean scan.

## Residual risks and honest limitations

- The app does not send HSTS itself. A real deployment should terminate TLS at a
  reverse proxy and add `Strict-Transport-Security`. The check only applies to
  HTTPS targets; this self-scan used HTTP.
- The scanner does not execute JavaScript or authenticate. It cannot discover
  API-only inputs in the single-page frontend, so its coverage of SecuScan's own
  API is limited.
- The login throttle and progress registry are in-memory. They work for this
  single-process teaching app but would need Redis or a database in production.
- A clean self-scan is not a penetration test. It only proves that the four
  implemented checks found nothing on the anonymously reachable start page.
- Hiding the `Server` version in the development server is defence in depth, not
  a replacement for keeping Werkzeug and Flask patched.
