"""The built-in remediation knowledge base.

One entry per canonical `vuln_type` used by the scanner. Each entry explains
the fix in plain English, shows a practical code snippet and links to the
official guidance. These are teaching examples, not a substitute for reading
the linked OWASP pages.
"""

REMEDIATIONS = [
    {
        "vuln_type": "SQL Injection",
        "fix_summary": (
            "Use parameterised queries so user input is always treated as data. "
            "Validate input on the server and give the database account only the "
            "permissions it needs."
        ),
        "code_example": """# Python sqlite3 - the ? placeholder keeps input as data
cursor.execute("SELECT id, name FROM products WHERE id = ?", (product_id,))

# SQLAlchemy ORM equivalent
product = db.session.execute(
    db.select(Product).where(Product.id == product_id)
).scalar_one_or_none()

# Never build SQL by pasting strings together:
# cursor.execute(f"SELECT * FROM products WHERE id = {product_id}")""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "SQL_Injection_Prevention_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Reflected XSS",
        "fix_summary": (
            "Escape every value you render, keep the template engine's autoescaping "
            "on, and add a Content-Security-Policy. In JavaScript use textContent, "
            "not innerHTML, for untrusted data."
        ),
        "code_example": """# Jinja2 autoescapes by default. Leave autoescape enabled.
return render_template("search.html", query=request.args.get("q", ""))

// In the browser, prefer textContent over innerHTML
el.textContent = value;

// If you really must insert HTML, sanitise it first (DOMPurify example)
el.innerHTML = DOMPurify.sanitize(value);""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Missing Content-Security-Policy",
        "fix_summary": (
            "Send a Content-Security-Policy header that only allows the sources "
            "you actually use. Start strict (default-src 'self') and widen it only "
            "when a feature really needs another origin."
        ),
        "code_example": """# Flask - add the header to every response
@app.after_request
def add_csp(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'"
    )
    return response

# nginx
# add_header Content-Security-Policy "default-src 'self'; object-src 'none'" always;""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Content_Security_Policy_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Weak Content-Security-Policy",
        "fix_summary": (
            "Remove 'unsafe-inline' and 'unsafe-eval' from script sources and avoid "
            "wildcard sources. Move inline scripts into external files and, where "
            "you must keep them, use nonces or hashes instead."
        ),
        "code_example": """# Stricter script policy (Flask example)
response.headers["Content-Security-Policy"] = (
    "default-src 'self'; script-src 'self' 'nonce-RANDOM_VALUE'; "
    "object-src 'none'; base-uri 'self'"
)
# Generate a fresh nonce per response and put it on your script tags:
# <script nonce="{{ nonce }}">""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Content_Security_Policy_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Missing Permissions-Policy",
        "fix_summary": (
            "Send a Permissions-Policy header that disables powerful features your "
            "site does not need (camera, microphone, geolocation, payments) and "
            "limits the rest to your own origin."
        ),
        "code_example": """# Flask
response.headers["Permissions-Policy"] = (
    "camera=(), microphone=(), geolocation=(), payment=()"
)
# nginx
# add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;""",
        "reference_link": "https://owasp.org/www-project-secure-headers/",
    },
    {
        "vuln_type": "Weak Strict-Transport-Security",
        "fix_summary": (
            "Use an HSTS max-age of at least one year (31536000) and add "
            "includeSubDomains once every subdomain supports HTTPS, so browsers "
            "cannot be downgraded back to HTTP."
        ),
        "code_example": """# Flask - only meaningful over HTTPS
response.headers["Strict-Transport-Security"] = (
    "max-age=31536000; includeSubDomains"
)""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "HTTP_Strict_Transport_Security_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Mixed Content",
        "fix_summary": (
            "Load every script, stylesheet, image and frame over HTTPS on HTTPS "
            "pages. Replace http:// resource URLs with https:// (or the "
            "protocol-relative // form) and fix any hard-coded insecure URLs."
        ),
        "code_example": """<!-- Wrong: downgrades the page and can be tampered with -->
<script src="http://cdn.example.com/lib.js"></script>

<!-- Right -->
<script src="https://cdn.example.com/lib.js"></script>""",
        "reference_link": "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
    },
    {
        "vuln_type": "Missing X-Frame-Options",
        "fix_summary": (
            "Send X-Frame-Options: DENY (or SAMEORIGIN if you must be framed by "
            "your own site) to stop other sites from embedding your pages in a "
            "clickjacking attack."
        ),
        "code_example": """# Flask
response.headers["X-Frame-Options"] = "DENY"

# nginx
# add_header X-Frame-Options "DENY" always;

# The modern equivalent is the CSP directive:
# frame-ancestors 'none';""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Clickjacking_Defense_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Missing Strict-Transport-Security",
        "fix_summary": (
            "Serve the site over HTTPS only and send HSTS with a long max-age so "
            "browsers refuse to downgrade to HTTP. Add includeSubDomains once every "
            "subdomain supports HTTPS."
        ),
        "code_example": """# Flask - only meaningful over HTTPS
response.headers["Strict-Transport-Security"] = (
    "max-age=31536000; includeSubDomains"
)

# nginx
# add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "HTTP_Strict_Transport_Security_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Missing X-Content-Type-Options",
        "fix_summary": (
            "Send X-Content-Type-Options: nosniff so browsers do not guess a file's "
            "type. This stops uploaded or user-controlled files being treated as "
            "scripts or HTML."
        ),
        "code_example": """# Flask
response.headers["X-Content-Type-Options"] = "nosniff"

# nginx
# add_header X-Content-Type-Options "nosniff" always;""",
        "reference_link": "https://owasp.org/www-project-secure-headers/",
    },
    {
        "vuln_type": "Missing Referrer-Policy",
        "fix_summary": (
            "Send a Referrer-Policy such as no-referrer or strict-origin-when-cross-origin "
            "so URLs containing private data are not leaked to other sites through the "
            "Referer header."
        ),
        "code_example": """# Flask
response.headers["Referrer-Policy"] = "no-referrer"

# nginx
# add_header Referrer-Policy "no-referrer" always;""",
        "reference_link": "https://owasp.org/www-project-secure-headers/",
    },
    {
        "vuln_type": "Insecure Cookie Flags",
        "fix_summary": (
            "Mark session cookies HttpOnly so JavaScript cannot read them, Secure so "
            "they are only sent over HTTPS, and SameSite=Lax to reduce cross-site "
            "request attacks."
        ),
        "code_example": """# Flask session cookie settings
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,      # only when served over HTTPS
    SESSION_COOKIE_SAMESITE="Lax",
)

# Setting a cookie by hand
response.set_cookie(
    "session", value, httponly=True, secure=True, samesite="Lax"
)""",
        "reference_link": (
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Session_Management_Cheat_Sheet.html"
        ),
    },
    {
        "vuln_type": "Server Version Disclosure",
        "fix_summary": (
            "Hide the web server and framework version from responses. Remove Server "
            "and X-Powered-By headers so attackers cannot match your version against "
            "known vulnerabilities."
        ),
        "code_example": """# nginx
# server_tokens off;

# Flask behind a reverse proxy: strip identifying headers
response.headers.pop("Server", None)
response.headers.pop("X-Powered-By", None)""",
        "reference_link": "https://owasp.org/www-project-secure-headers/",
    },
    {
        "vuln_type": "Outdated Library",
        "fix_summary": (
            "Upgrade the JavaScript library to a maintained version, rebuild your "
            "lockfile and clear caches so browsers load the new file. Check the "
            "release notes for breaking changes."
        ),
        "code_example": """# Update the library and its lockfile
npm install jquery@latest
npm install bootstrap@latest
npm audit fix

# Then verify the new version is served (hard-refresh / clear CDN cache)""",
        "reference_link": (
            "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"
        ),
    },
]
