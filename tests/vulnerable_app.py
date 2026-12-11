"""Tiny intentionally vulnerable Flask apps used only by the tests.

There are two modes:

* vulnerable=True  - has SQL injection, reflected XSS, missing headers, an
                     insecure cookie and an old jQuery, so the scanner has
                     something to find.
* vulnerable=False - escapes output and sends the security headers, so tests
                     can prove the scanner does not raise false positives.

Both run on 127.0.0.1 only.
"""

from __future__ import annotations

from flask import Flask, Response, redirect, request
from markupsafe import escape
from werkzeug.serving import WSGIRequestHandler, make_server

HOME = """<!doctype html>
<html><head><title>Practice target</title></head><body>
<h1>Practice target</h1>
<a href="/search?q=hello">Search</a>
<a href="/item?id=1">Item</a>
<a href="/bool?id=1">Boolean page</a>
<a href="/safe">Safe page</a>
<form action="/search" method="get">
  <label for="q">Search</label>
  <input id="q" name="q" value="">
  <button type="submit">Go</button>
</form>
<script src="/jquery-1.8.3.js"></script>
</body></html>"""

HOME_SAFE = """<!doctype html>
<html><head><title>Hardened practice target</title></head><body>
<h1>Hardened practice target</h1>
<a href="/search?q=hello">Search</a>
<a href="/item?id=1">Item</a>
<form action="/search" method="get">
  <label for="q">Search</label>
  <input id="q" name="q" value="">
  <button type="submit">Go</button>
</form>
<script src="/jquery-3.6.0.js"></script>
</body></html>"""

JQUERY = "/*! jQuery v1.8.3 jquery.com | (c) jQuery Foundation */\nvar jQuery=function(){};"
JQUERY_SAFE = "/*! jQuery v3.6.0 jquery.com | (c) OpenJS Foundation */\nvar jQuery=function(){};"


class QuietRequestHandler(WSGIRequestHandler):
    """Stop Werkzeug from advertising its own version in the Server header."""

    def version_string(self) -> str:
        return "SecuScan"


def create_app(vulnerable: bool = True) -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def home():
        if vulnerable:
            response = Response(HOME, mimetype="text/html")
            response.set_cookie("sid", "insecure-value")
            return response
        return Response(HOME_SAFE, mimetype="text/html")

    @app.get("/search")
    def search():
        query = request.args.get("q", "")
        body = query if vulnerable else escape(query)
        return Response(f"<html><body>Results for {body}</body></html>", mimetype="text/html")

    @app.get("/item")
    def item():
        value = request.args.get("id", "1")
        if vulnerable and ("'" in value or '"' in value):
            return Response(
                "<html><body>You have an error in your SQL syntax; "
                "check the manual that corresponds to your MySQL server version"
                "</body></html>",
                mimetype="text/html",
            )
        return Response("<html><body>Item details</body></html>", mimetype="text/html")

    @app.get("/bool")
    def boolean_page():
        value = request.args.get("id", "1")
        if vulnerable and "1=2" in value:
            return Response("<html><body>No results</body></html>", mimetype="text/html")
        if vulnerable:
            rows = "<p>Result row: widget available in stock.</p>" * 30
            return Response(f"<html><body>{rows}</body></html>", mimetype="text/html")
        return Response("<html><body>Safe list page</body></html>", mimetype="text/html")

    @app.get("/safe")
    def safe_page():
        value = escape(request.args.get("q", "hello"))
        return Response(f"<html><body>Safe results for {value}</body></html>", mimetype="text/html")

    @app.get("/redirect")
    def redirect_route():
        target = request.args.get("to", "/")
        return redirect(target, code=302)

    @app.get("/jquery-1.8.3.js")
    def jquery():
        return Response(JQUERY, mimetype="application/javascript")

    @app.get("/jquery-3.6.0.js")
    def jquery_safe():
        return Response(JQUERY_SAFE, mimetype="application/javascript")

    @app.after_request
    def headers(response):
        if vulnerable:
            response.headers["X-Powered-By"] = "Flask/9.9.9"
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; frame-ancestors 'none'"
            )
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
            response.headers["Server"] = "SecuScan"
        return response

    return app


def run_in_thread(app: Flask):
    """Start the app on a random free port and yield its base URL."""
    server = make_server(
        "127.0.0.1", 0, app, threaded=True, request_handler=QuietRequestHandler
    )
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}/"
