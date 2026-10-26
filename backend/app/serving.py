"""WSGI serving helpers shared by the development entry point.

Werkzeug normally advertises its own version in the `Server` response header.
SecuScan replaces that value so the scanner does not flag its own server (and so
a deployed instance reveals less about its runtime).
"""

from werkzeug.serving import WSGIRequestHandler


class SecuScanRequestHandler(WSGIRequestHandler):
    """Send a product name without a version number in the Server header."""

    def version_string(self) -> str:
        return "SecuScan"
