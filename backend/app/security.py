"""Request-level security helpers.

This module holds the decorators that protect API routes and the small
in-memory login throttle. Keeping them here makes the rules easy to explain.
"""

from __future__ import annotations

import threading
import time
from functools import wraps
from typing import Callable

from flask import request
from flask_login import current_user

from .errors import api_error

CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "SecuScan"


def _wants_json() -> bool:
    return request.path.startswith("/api/")


def json_required(view: Callable):
    """Reject state-changing requests that are not JSON."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if not request.is_json:
            return api_error("Content-Type must be application/json.", 400)
        return view(*args, **kwargs)

    return wrapper


def csrf_header_required(view: Callable):
    """Require the custom header that our own JavaScript always sends.

    A cross-site HTML form cannot set this header, so this blocks simple CSRF
    attempts without needing a token round-trip.
    """

    @wraps(view)
    def wrapper(*args, **kwargs):
        if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
            return api_error(
                f"Missing {CSRF_HEADER}: {CSRF_VALUE} header.", 403
            )
        return view(*args, **kwargs)

    return wrapper


def login_required_json(view: Callable):
    """Return 401 JSON instead of redirecting anonymous users to a login page."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return api_error("Authentication required.", 401)
        return view(*args, **kwargs)

    return wrapper


def admin_required(view: Callable):
    """Allow only logged-in administrators."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return api_error("Authentication required.", 401)
        if getattr(current_user, "role", None) != "admin":
            return api_error("Admin access required.", 403)
        return view(*args, **kwargs)

    return wrapper


class LoginThrottle:
    """Count failed logins per (email, IP) and temporarily block after 5.

    State lives in memory, which is fine for a single-process teaching app.
    A production system would use Redis or the database.
    """

    def __init__(self, max_attempts: int = 5, window_seconds: int = 15 * 60):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def _key(self, email: str) -> tuple[str, str]:
        ip = request.remote_addr or "unknown"
        return (email.strip().lower(), ip)

    def _prune(self, key: tuple[str, str], now: float) -> list[float]:
        cutoff = now - self.window_seconds
        recent = [t for t in self._attempts.get(key, []) if t > cutoff]
        if recent:
            self._attempts[key] = recent
        else:
            self._attempts.pop(key, None)
        return recent

    def is_blocked(self, email: str) -> bool:
        """True when this email+IP already has too many recent failures."""
        with self._lock:
            now = time.monotonic()
            return len(self._prune(self._key(email), now)) >= self.max_attempts

    def record_failure(self, email: str) -> None:
        with self._lock:
            now = time.monotonic()
            key = self._key(email)
            recent = self._prune(key, now)
            recent.append(now)
            self._attempts[key] = recent

    def reset(self, email: str) -> None:
        """Clear failures after a successful login."""
        with self._lock:
            self._attempts.pop(self._key(email), None)

    def reset_all(self) -> None:
        """Clear every counter (used between tests)."""
        with self._lock:
            self._attempts.clear()

    def retry_after_seconds(self, email: str) -> int:
        """Seconds until the oldest failure leaves the window."""
        with self._lock:
            now = time.monotonic()
            recent = self._prune(self._key(email), now)
            if not recent:
                return 0
            return max(1, int(self.window_seconds - (now - recent[0])))


# One shared throttle for the whole application.
login_throttle = LoginThrottle()
