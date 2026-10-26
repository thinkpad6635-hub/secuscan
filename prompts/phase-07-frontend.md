# Phase 7 — Frontend (this is what the teacher sees, make it excellent)

Follow the "Frontend design system" section of AGENTS.md exactly. Plain HTML/CSS/vanilla JS in
`frontend/`, served by Flask. Files: `index.html`, `css/app.css`, and ES-module-free scripts in
`js/` (`api.js`, `ui.js`, `landing.js`, `auth.js`, `scan.js`, `results.js`, `history.js`,
`settings.js`, `admin.js`, `main.js`). All icons are inline SVG. Fonts from Google Fonts.

## Views
1. Landing: sticky top bar (Log in, Get started), hero with a looping terminal that plays a mock
   scan (this is where the scan beam appears), a "Four checks, one report" section, a 4-step
   workflow, a closing call to action, footer crediting Raj Gondaliya, Prathamesh Patil and
   Abhishek Kava, LJ University, IMCA Semester 5.
2. Auth: login and sign up tabs, inline field errors, a banner for server errors, password rules
   hint, loading state on the button.
3. App shell: left sidebar (New scan, Scan history, Account settings, and Admin panel only for
   admins), user chip with logout, top bar with the view title. Collapses to a top strip under 720px.
4. New scan: URL input, three quick-fill chips for practice targets, a mandatory "I am authorized
   to test this target" checkbox (button disabled until checked), warning note. Starting a scan
   switches to a live view: URL chip with the scan beam, progress bar, four module chips
   (queued / running / done), streaming log. Poll `GET /api/scans/<id>` every 1000 ms; stop on
   completed or failed; show a clear error with a retry action when failed.
5. Results: severity summary cards, findings list as accordions sorted by severity; each opens to
   "What this means", "How to fix", code block with a Copy button, and the reference link
   (opens in a new tab with `rel="noopener noreferrer"`). Buttons: New scan, Download PDF report.
6. History: paginated table of the user's scans (target, date, findings, highest severity,
   delete action with confirm). Row click opens its results. Empty state invites a first scan.
7. Settings: change username/email, change password (current + new), clear success/error toasts.
8. Admin (admins only): stat cards, tabs for All scans and All users, role toggle and
   activate/deactivate with confirmation. The admin API already exists (Phase 6): use it exactly
   as defined in AGENTS.md and the list shape `{items, page, per_page, total}`.

## Technical rules
- `api.js`: one `request()` helper that sends JSON, adds `X-Requested-With: SecuScan`, parses
  `{error}` responses into thrown `ApiError`s, and on 401 returns the user to the login view.
- Escape all server data before inserting into the DOM (never `innerHTML` with raw API strings;
  use `textContent` or an `esc()` helper).
- No localStorage for auth: the session cookie is the source of truth. Call `/api/auth/me` on load.
- Every async action shows a loading state and handles failure. No unhandled promise rejections.
- Add the CSP and other security headers for this frontend in Flask (allow `fonts.googleapis.com`
  and `fonts.gstatic.com` only; no inline scripts, so keep JS in files).

## Verify
- Flask serves `/`, `/css/app.css` and every `/js/*.js` with 200 (write a pytest for this).
- Walk the full flow against the running app with the fixture app as the target. If `playwright`
  is installed, write `scripts/ui_smoke_test.py` that does register -> scan -> open a finding ->
  download PDF and fails on any console error; if it is not installed, skip it and say so.
- Re-read your own HTML/CSS/JS once for broken selectors, missing labels and layout issues at 360px.

Finish: pytest green, commit `phase 7: frontend`. Do not start Phase 8.
