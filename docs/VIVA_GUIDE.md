# Viva guide

This guide is for explaining SecuScan in a viva. It uses short sentences and
avoids jargon where possible. Each module has a five-sentence explanation, one
realistic failure mode, and three likely examiner questions.

## 1. Authentication (`auth/routes.py`, `security.py`)

**Five-sentence explanation.** The authentication module lets a person register,
log in, log out and update their own profile. Passwords are hashed with
Werkzeug's scrypt-based hasher, so the database never stores the real password.
Every state-changing request must be JSON and must include the header
`X-Requested-With: SecuScan`, which a normal cross-site HTML form cannot set.
Failed logins are counted per email and IP address, and after five failures in
fifteen minutes that pair receives a 429 response. Login errors always say
"Incorrect email or password", so an attacker cannot learn whether the email or
the password was wrong.

**What could go wrong.** The failed-login counters live in memory, so they reset
when the process restarts and are not shared between multiple worker processes.

**Examiner questions**

1. *Why not store passwords as plain text?* A database leak would expose every
   real password, and people reuse passwords. A one-way hash means the attacker
   must guess each password.
2. *Why require both JSON and a custom header?* A malicious website can make a
   browser send a normal form POST, but it cannot set JSON plus a custom header
   without CORS permission. The server rejects the request before changing data.
3. *What does the login throttle protect against?* Password guessing. After five
   failures for the same email and IP in fifteen minutes, further attempts get
   HTTP 429 until the window expires.

## 2. Crawler (`scanner/crawler.py`)

**Five-sentence explanation.** The crawler starts at the URL the user submitted
and downloads that page. It follows only links on the same scheme and host, and
only one level deep. While crawling, it records pages, query parameters, forms
and `Set-Cookie` values for the scanner modules. Every request counts against a
budget of 150 requests, with limits of 15 pages, an 8-second timeout, a 2 MB
response cap and a 100 ms delay. Redirects are checked again by the SSRF guard
before they are followed.

**What could go wrong.** The crawler cannot see links or forms that JavaScript
creates after the page loads, so a JavaScript-heavy single-page app gets much
less coverage.

**Examiner questions**

1. *What are the crawl limits?* At most 15 pages and 150 requests, 8 seconds per
   request, 2 MB per response, and a 100 ms delay between requests.
2. *Why crawl only the same origin?* The user authorized one target. Following
   other domains would scan systems they may not own and would make the request
   budget unpredictable.
3. *How is a redirect handled?* The redirect target is validated by the SSRF
   guard again and is only followed when it stays within the same origin.

## 3. SQL injection (`scanner/sqli.py`)

**Five-sentence explanation.** The SQL injection module tests query parameters
and form fields with two non-destructive methods. First, it sends a single quote
and a double quote and looks for known database error text in the response.
Second, it compares an `AND 1=1` response with an `AND 1=2` response; a response
that looks normal for true and different for false suggests the input reaches a
SQL query. It never uses `UNION`, time delays or data extraction. A suspected
injection is saved as a critical finding with the URL and field name.

**What could go wrong.** Pages whose content changes slightly on every request
can produce false positives, while filtered or fully blind injection can be
missed.

**Examiner questions**

1. *Why is this scan safe?* It only sends short probe strings and compares
   responses. It does not read data, change data, guess passwords or flood the
   target.
2. *Why compare `1=1` and `1=2`?* If the input is part of a SQL condition, the
   true condition should behave like the normal page and the false one should
   not. A clear difference is evidence that the input reaches the query.
3. *Can it detect every SQL injection?* No. It only covers the parameters and
   forms it found, and it uses error strings and response sizes rather than
   exploiting the database.

## 4. Reflected XSS (`scanner/xss.py`)

**Five-sentence explanation.** The reflected XSS module creates a random marker
containing a quote, an apostrophe and an inert `<x>` tag. It sends that marker
into every query parameter and form field it found. If the exact marker comes
back unchanged in the HTML, the page reflected the characters without escaping
them. The marker is not executable script, so the test does not harm the target
or the browser. A confirmed reflection is stored as a high-severity Reflected
XSS finding.

**What could go wrong.** The module detects raw reflection, not whether a browser
can actually execute a payload, and encoding or filtering can hide a real issue
or create a false positive.

**Examiner questions**

1. *Why use a random token?* It makes the marker unique, so a match in the page
   is almost certainly our input and not text that was already there.
2. *Why is `<x>` used instead of `<script>`?* `<x>` is not a real HTML tag, so it
   cannot run code if the target reflects it. We only need to see whether the
   characters were escaped.
3. *What does a finding mean?* The application copied user input into the page
   without escaping. An attacker could try to craft a link that executes script
   in a victim's browser, so the page needs output encoding.

## 5. Security headers and cookies (`scanner/headers.py`)

**Five-sentence explanation.** The header module reads the start page's response
headers and cookies. It checks for CSP, X-Frame-Options, X-Content-Type-Options,
Referrer-Policy and, on HTTPS only, HSTS. It also checks that cookies have
HttpOnly, SameSite and, on HTTPS, Secure. Missing protections become low or
medium findings with a plain explanation. A `Server` value containing a digit,
or an `X-Powered-By` header, produces a low-severity version-disclosure finding.

**What could go wrong.** It inspects only the start page, so another page or API
response may have different headers or cookies.

**Examiner questions**

1. *Why check HSTS only on HTTPS?* HSTS tells a browser to use HTTPS in future.
   Sending it over plain HTTP is meaningless and can be stripped.
2. *Why is missing CSP a medium finding, not critical?* CSP does not create a
   vulnerability, but it limits the damage if XSS occurs. Its absence weakens
   defence in depth.
3. *Why check cookie flags?* HttpOnly blocks JavaScript access, SameSite limits
   cross-site sending, and Secure stops the cookie going over plain HTTP. Missing
   flags make session theft easier.

## 6. Outdated JavaScript libraries (`scanner/libraries.py`)

**Five-sentence explanation.** The library module looks at script URLs and inline
version comments to identify common JavaScript libraries. It compares the
detected version with an offline JSON database of risky version ranges. A
matching rule supplies the severity and any CVE references that were seeded in
the database. Versions are compared as numeric tuples, so version 1.10 is
correctly treated as newer than 1.9. The scan reports one finding per library and
version combination.

**What could go wrong.** A filename or comment can contain a misleading version,
and the offline database becomes stale as new vulnerabilities are published.

**Examiner questions**

1. *Why use an offline database?* It is small, repeatable, needs no network or
   API key, and prevents the tool from inventing CVE data at runtime.
2. *Does a version match prove the site is exploitable?* No. It shows that an
   outdated library is present. The site may not use the vulnerable feature, and
   the rule should be verified against the vendor or NVD.
3. *Why not compare versions as text?* Text comparison says "1.9" is greater
   than "1.10" because "9" comes after "1". Parsing the numbers gives the correct
   order.

## 7. SSRF guard (`scanner/targets.py`)

**Five-sentence explanation.** The SSRF guard is the checkpoint before SecuScan
makes any outbound request. It accepts only HTTP and HTTPS, rejects usernames or
passwords in the URL, and enforces the 255-character limit. It resolves the
hostname and, unless local targets are explicitly enabled, blocks loopback,
private, link-local, reserved and multicast addresses. It runs again for every
redirect, so a public URL cannot redirect the scanner into an internal network.
It also keeps the brackets on IPv6 hosts so the normalised URL stays valid.

**What could go wrong.** DNS can change between the guard's lookup and the
scanner's request (DNS rebinding), and enabling `ALLOW_LOCAL_TARGETS` deliberately
removes the private-network protection.

**Examiner questions**

1. *What is SSRF?* Server-side request forgery. An attacker makes the server
   request an internal address, such as a cloud metadata endpoint, instead of the
   public site they claimed to submit.
2. *Why validate redirects as well as the first URL?* A public URL can answer
   with a redirect to `http://127.0.0.1` or a private address. The check must
   happen again at each hop.
3. *Why allow local targets at all?* Students need to scan DVWA, Juice Shop and
   the test fixture on localhost. Local access is a development setting and
   defaults to off in production.

## 8. Remediation (`remediation/seed_data.py`, `service.py`)

**Five-sentence explanation.** The remediation module stores one plain-English
fix for each canonical vulnerability type. The seed data contains a short
summary, an illustrative code example and a reference link. When a scan is
displayed, the service looks up advice by the finding's `vuln_type`. If no row
exists, it returns a safe generic fallback instead of crashing. Keeping the text
in one place means the dashboard and the PDF report give the same advice.

**What could go wrong.** A typo in a finding's `vuln_type` silently gets the
generic fallback, so a missing or mismatched remediation can look valid at first
glance.

**Examiner questions**

1. *How is advice connected to a finding?* Both use the same canonical
   `vuln_type` string. There is no database foreign key, so the service performs
   the lookup by value.
2. *Why have a fallback?* The API and PDF must always produce useful output, even
   for a new finding type that has no seed row yet.
3. *Where is the code example used?* It is stored as text and displayed in the
   UI and PDF. ReportLab escapes it before rendering so it cannot break the PDF
   markup.

## 9. PDF report (`reports/pdf.py`)

**Five-sentence explanation.** The PDF module uses ReportLab to turn one completed
scan and its findings into an A4 report. It includes the target, scan date, user,
severity summary and one block per finding. Every URL, description and fix is
XML-escaped before ReportLab parses it. The report is built in memory and sent as
an attachment, so no temporary file is left on the server. An incomplete scan
gets HTTP 409 instead of an empty report.

**What could go wrong.** ReportLab's built-in Helvetica fonts do not contain every
Unicode glyph, so non-Latin characters in a target URL or description may not
render correctly.

**Examiner questions**

1. *Why escape the text?* ReportLab's Paragraph parser treats `<`, `>` and `&`
   as markup. Escaping prevents a finding from injecting markup or breaking the
   document.
2. *Why build the PDF in memory?* It avoids temporary files, cleanup problems and
   leaking reports between users. The finished bytes go straight into the HTTP
   response.
3. *Why require a completed scan?* A partial report would be misleading. The API
   returns 409 and tells the user to wait until the scan has finished.

## 10. Admin (`admin/routes.py`)

**Five-sentence explanation.** The admin module exposes statistics, a paginated
user list, a paginated list of all scans and a full PDF report for one user.
Every route uses `admin_required`, which returns 401 for anonymous users and 403
for normal users. An admin can change another account's role or active flag with
a JSON PATCH request, and the route refuses self-demotion or self-deactivation.
The statistics include total users/scans, scans in the last seven days and
counts by severity. The user report combines account fields, every stored scan,
every finding and its remediation, while never exposing password hashes or
in-memory progress logs.

**What could go wrong.** The self-protection applies only to the acting admin, so
an admin can still demote or deactivate every other admin and must do role
changes carefully.

**Examiner questions**

1. *How is admin access enforced?* A decorator checks that the session belongs to
   a logged-in user whose `role` is `admin`; otherwise it returns JSON 401 or 403
   before the route runs.
2. *Why prevent self-demotion?* If the only admin removed their own role, nobody
   could manage users or view the admin panel without direct database access.
3. *Can an admin see other users' scan details?* Yes. Admin routes list all scans,
   and the normal scan-detail route allows the owner or an admin; other users get
   404 so they cannot confirm a scan exists.
4. *What is in the full user report?* Account fields, status and severity
   summaries, every stored scan and every finding with its fix. It is built from
   database rows, so password hashes and short-lived progress logs are excluded.

## What this tool cannot do

- It cannot prove an application is secure. It only runs four shallow,
  non-destructive checks.
- It does not log in, handle MFA, execute JavaScript, or deeply crawl a
  JavaScript-rendered single-page app or an unlinked API.
- It does not exploit SQL injection or XSS, extract data, bypass filters, or test
  business logic, access control, file upload, CSRF, or server-side template
  injection.
- It does not fetch live CVE data or scan entire dependency trees; its library
  database only contains seeded names and version rules.
- It does not schedule scans, send alerts, run in a distributed cluster, or
  provide production-grade monitoring, backups or TLS termination.
- It is not a replacement for a professional penetration test or a code review.

## Three-minute demo script

**0:00-0:20 - Introduce the problem.** "SecuScan is a teaching vulnerability
scanner. A user confirms they are authorized, submits a URL, and gets findings
with fixes and a PDF. It is deliberately non-destructive and only scans local
practice targets during development."

**0:20-0:40 - Show the landing page.** Point out the calm security-operations
look, the scan beam, the four checks, and the ethical-use notice. Click **Create
account** or log in with the demo user.

**0:40-1:00 - Log in.** Use `user@student.com` / `Demo@12345` from the seeded
demo data. Show the empty state and the new-scan form.

**1:00-1:30 - Start a scan.** Enter `http://127.0.0.1:8080/` for DVWA (or the
fixture URL supplied by the examiner), tick the authorization box, and click
**Start scan**. Point out the live progress bar, module label and scrolling log.

**1:30-2:10 - Explain the findings.** When the scan completes, show the four
severity cards and the accordion rows. Open one finding: "What this means" and
"How to fix" come from the remediation table. Mention that headings and URLs are
set with `textContent`, not injected as HTML.

**2:10-2:30 - Show history and PDF.** Open **History**, show status and severity
chips, then click **Download PDF report**. Open the PDF and show the summary and
one finding block.

**2:30-2:50 - Show admin and safety.** Log out, log in as
`admin@secuscan.dev` / `Admin@12345`, open **Admin**, and show user/scan counts
and role controls. Click **Download PDF** on a user row and show the full report.
Point out the self-demotion guard.

**2:50-3:00 - Close with honesty.** "The tool covers four checks, not everything.
The login throttle and live progress are in memory, and it does not execute
JavaScript. A clean scan is a starting point, not proof of security."
