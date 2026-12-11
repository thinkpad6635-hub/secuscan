"""JSON-friendly error handling.

Every API error is returned as `{"error": "<message>"}` with the correct HTTP
status. Server errors never leak a stack trace to the browser.
"""

import logging

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

logger = logging.getLogger("secuscan.errors")

DEFAULT_MESSAGES = {
    400: "Bad request.",
    401: "Authentication required.",
    403: "You do not have permission to do that.",
    404: "Not found",
    405: "Method not allowed.",
    409: "Conflict.",
    413: "Request body is too large.",
    429: "Too many requests. Please slow down.",
    500: "Something went wrong on our side. Please try again.",
}


def api_error(message: str, status: int, extra: dict | None = None):
    """Build a standard JSON error response.

    `extra` merges additional machine-readable fields (for example
    `upgrade_required` on a 402) next to the always-present `error` key.
    """
    payload = {"error": message}
    if extra:
        payload.update(extra)
    return jsonify(payload), status


def _wants_json() -> bool:
    return request.path.startswith("/api/") or request.is_json


def register_error_handlers(app) -> None:
    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException):
        if _wants_json():
            message = error.description or DEFAULT_MESSAGES.get(
                error.code, "Request failed."
            )
            # Keep framework defaults that are useful, replace noisy ones.
            if error.code in DEFAULT_MESSAGES and not error.description:
                message = DEFAULT_MESSAGES[error.code]
            return jsonify({"error": message}), error.code
        return error

    if not app.config.get("TESTING"):
        # In tests we let unexpected exceptions propagate so pytest shows the
        # real traceback instead of a generic 500.
        @app.errorhandler(Exception)
        def handle_unexpected_error(error: Exception):
            logger.exception("Unhandled error on %s", request.path)
            if _wants_json():
                return jsonify({"error": DEFAULT_MESSAGES[500]}), 500
            return "Something went wrong on our side.", 500
